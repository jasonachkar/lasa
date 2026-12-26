package fleet

import (
	"context"
	"crypto/rand"
	"time"
)

// DeviceCollector assesses one explicitly enrolled non-host asset. It must not
// contact discovered neighbors that lack a recorded authorization.
type DeviceCollector func(ctx context.Context, dev EnrolledDevice) (verdict string, err error)

const maxRetryBackoff = 15 * time.Minute

// RunQueuedCollect executes queued jobs and, when a collector is supplied,
// assesses authorized network devices. Host verdicts still change only after a
// newly authenticated report is submitted.
func (st *State) RunQueuedCollect(ctx context.Context, now time.Time, collect DeviceCollector) {
	st.RunQueued(ctx, now)
	if collect == nil {
		return
	}
	for i := range st.Jobs {
		job := &st.Jobs[i]
		if job.Status != "awaiting_collection" {
			continue
		}
		if ctx.Err() != nil {
			job.Status = "canceled"
			continue
		}
		if !job.DueAt.IsZero() && now.Before(job.DueAt) {
			continue
		}
		dev := st.device(job.AssetID)
		if dev == nil || dev.Status != "enrolled" {
			job.Status = "rejected"
			job.Detail = "enrollment missing or revoked"
			continue
		}
		verdict, err := collect(ctx, *dev)
		if err != nil {
			job.Attempts++
			job.Status = "queued"
			job.DueAt = now.Add(retryBackoff(job.Attempts))
			job.UpdatedAt = now
			job.Detail = "authorized collection failed; previous verdict retained"
			_ = st.MarkUnavailable(dev.AssetID, "authorized collection failed", now)
			continue
		}
		if verdict == "" {
			verdict = "INCONCLUSIVE"
		}
		_ = st.RecordAssessment(dev.AssetID, verdict, now)
		job.Status = "completed"
		job.Detail = "assessed through authorized read-only provider"
		job.UpdatedAt = now
	}
}

func retryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := time.Second << min(attempt, 8)
	if delay > maxRetryBackoff {
		delay = maxRetryBackoff
	}
	var buf [2]byte
	if _, err := rand.Read(buf[:]); err == nil {
		halfMS := int64(delay / time.Millisecond / 2)
		if halfMS > 0 {
			sample := int64(buf[0]) | int64(buf[1])<<8
			delay += time.Duration(sample%(halfMS+1)) * time.Millisecond
		}
	}
	return delay
}

// CompleteAwaiting marks queued collection jobs complete after a fresh result.
func (st *State) CompleteAwaiting(assetID string) {
	st.completeAwaiting(assetID)
}

func (st *State) completeAwaiting(assetID string) {
	for i := range st.Jobs {
		job := &st.Jobs[i]
		if job.AssetID == assetID && (job.Status == "awaiting_report" || job.Status == "awaiting_collection" || job.Status == "offline") {
			job.Status = "completed"
			job.Detail = "fresh authenticated assessment accepted"
		}
	}
}
