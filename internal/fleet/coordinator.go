package fleet

import (
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/jasonachkar/lasa/internal/deviceprovider"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

type deviceRead func(context.Context, EnrolledDevice) (deviceprovider.Assessment, error)

type workItem struct {
	jobID, lease string
	device       EnrolledDevice
	deadline     time.Time
	freshness    time.Duration
}

type collectionResult struct {
	item   workItem
	host   hostReading
	device netsec.Asset
	failed bool
}

// RunCycle drains a bounded snapshot of due jobs. Registry transactions only
// schedule, lease and commit. Slow devices do not hold up revocation or keep a
// lock open. Persisted leases limit concurrent work across coordinator processes.
func RunCycle(ctx context.Context, path string) error {
	return runCycle(ctx, path, func(ctx context.Context, d EnrolledDevice) (deviceprovider.Assessment, error) {
		return deviceprovider.Assess(ctx, d.ProviderID, d.Target())
	})
}

func runCycle(ctx context.Context, path string, read deviceRead) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var results []collectionResult
	remaining := MaxQueueEntries
	var cutoff time.Time
	for {
		var batch []workItem
		// Release owned leases even on cancellation. A crash before commit is
		// equivalent to a dropped attempt, recoverable at the lease deadline.
		commitCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := Update(commitCtx, path, func(st *State) error {
			now := time.Now().UTC()
			if cutoff.IsZero() {
				if err := ctx.Err(); err != nil {
					return err
				}
				cutoff = now
				st.ScheduleDue(now)
				st.RunQueued(ctx, now)
			}
			st.finishBatch(results, now, ctx.Err() != nil)
			st.archiveJobs(now)
			if ctx.Err() == nil && remaining > 0 {
				batch = st.claim(now, cutoff, remaining)
			}
			return nil
		})
		stop()
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return ctx.Err()
		}
		remaining -= len(batch)
		results = make([]collectionResult, len(batch))
		var wg sync.WaitGroup
		for i, w := range batch {
			wg.Go(func() { results[i] = collectItem(ctx, w, read) })
		}
		wg.Wait()
	}
}

func (st *State) claim(now, cutoff time.Time, remaining int) []workItem {
	hosts, devices := st.Settings.MaxHostConcurrency, st.Settings.MaxDeviceConcurrency
	index := make(map[string]*EnrolledDevice, len(st.Devices))
	for i := range st.Devices {
		d := &st.Devices[i]
		index[d.AssetID] = d
	}
	for _, j := range st.Jobs {
		if j.Status == "running" {
			if hostClass(index[j.AssetID].Class) {
				hosts--
			} else {
				devices--
			}
		}
	}
	var out []workItem
	for i := range st.Jobs {
		j := &st.Jobs[i]
		if len(out) >= remaining || hosts <= 0 && devices <= 0 {
			break
		}
		if j.Status != "awaiting_collection" || j.Kind == "health" || j.DueAt.After(cutoff) {
			continue
		}
		d := index[j.AssetID]
		if !d.active(now) {
			j.transition(now, "rejected", "enrollment no longer active")
			continue
		}
		if d.ProviderID == "" || hostClass(d.Class) && d.ProviderID != "lasa-agent" {
			d.LastAttemptAt = now
			d.IntegrationOK = false
			j.transition(now, "awaiting_report", "no scheduled provider, waiting for authorized evidence")
			continue
		}
		slots := &devices
		if hostClass(d.Class) {
			slots = &hosts
		}
		if *slots <= 0 {
			continue
		}
		*slots--
		j.transition(now, "running", "authorized collection in progress")
		j.LeaseID = rand.Text()
		j.LeaseUntil = now.Add(leaseLength)
		deadline := now.Add(leaseLength / 2)
		if d.ExpiresAt.Before(deadline) {
			deadline = d.ExpiresAt
		}
		out = append(out, workItem{jobID: j.ID, lease: j.LeaseID, device: *d, deadline: deadline, freshness: st.freshness()})
	}
	return out
}

func collectItem(ctx context.Context, w workItem, read deviceRead) collectionResult {
	ctx, cancel := context.WithDeadline(ctx, w.deadline)
	defer cancel()
	out := collectionResult{item: w, failed: true}
	if ctx.Err() != nil {
		return out
	}
	d := w.device
	var err error
	if hostClass(d.Class) {
		out.host, err = readHostReport(&d, d.ImportPath, time.Now().UTC(), w.freshness)
	} else {
		var a deviceprovider.Assessment
		a, err = read(ctx, d)
		if a.Asset.ID != d.AssetID || a.Asset.Class != d.Class {
			return out
		}
		out.device = a.Asset
	}
	out.failed = err != nil || ctx.Err() != nil
	return out
}

func (st *State) finishBatch(results []collectionResult, now time.Time, canceled bool) {
	if len(results) == 0 {
		return
	}
	jobs := map[string]*Job{}
	for i := range st.Jobs {
		j := &st.Jobs[i]
		jobs[j.ID] = j
	}
	for _, r := range results {
		j := jobs[r.item.jobID]
		if j == nil || j.Status != "running" || j.LeaseID != r.item.lease || !now.Before(j.LeaseUntil) {
			continue
		}
		d := st.device(j.AssetID)
		switch {
		case d == nil || !d.active(now) || !d.sameGrantAndAssessment(r.item.device):
			j.transition(now, "rejected", "authorization or assessment changed while collecting")
		case canceled:
			j.transition(now, "queued", "worker stopped before commit")
			j.DueAt = now
		case r.failed:
			st.retry(j, d, now)
		case hostClass(d.Class):
			if err := st.acceptHostReport(d, r.host, now); err != nil {
				st.retry(j, d, now)
				continue
			}
			j.transition(now, "completed", "authenticated report accepted")
		default:
			st.commitDevice(j, d, r.device, now)
		}
	}
}

func (st *State) commitDevice(j *Job, d *EnrolledDevice, a netsec.Asset, now time.Time) {
	d.LastAttemptAt = now
	d.Unavailable = false
	d.HealthNote = ""
	// Re-evaluate the private receipts at commit. Inventory alone, a parsed
	// configuration file or the provider's verdict string cannot refresh a scan.
	results := netsec.AssessDeviceControlsAt(a, now)
	passed, failed := 0, 0
	for _, c := range results {
		if c.Verification != domain.Verified {
			continue
		}
		switch c.Status {
		case domain.ControlPass:
			passed++
		case domain.ControlFail:
			failed++
		}
	}
	if passed+failed == 0 || a.LastAssessed.Before(j.UpdatedAt) || a.LastAssessed.After(now) || now.Sub(a.LastAssessed) >= st.freshness() {
		j.transition(now, "completed", "inventory only, no new verified assessment")
		d.IntegrationOK = false
		return
	}
	verdict := domain.VerdictInconclusive
	if failed > 0 {
		verdict = domain.VerdictFail
	} else if passed == len(results) {
		verdict = domain.VerdictPass
	}
	if err := st.recordControls(d, string(verdict), a.LastAssessed, deviceUpdates(d, results)); err != nil {
		j.transition(now, "rejected", "assessment rejected by enrollment or history limits")
		return
	}
	j.transition(now, "completed", "authenticated device measurements accepted")
}
