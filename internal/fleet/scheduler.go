package fleet

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	maxAttempts      = 6
	leaseLength      = 90 * time.Second
	maxHostWorkers   = 32
	maxDeviceWorkers = 8
)

func (s Settings) withDefaults() Settings {
	d := defaultSettings()
	if s.HostInterval == "" {
		s.HostInterval = d.HostInterval
	}
	if s.DeviceInterval == "" {
		s.DeviceInterval = d.DeviceInterval
	}
	if s.CriticalReassess == "" {
		s.CriticalReassess = d.CriticalReassess
	}
	if s.HealthInterval == "" {
		s.HealthInterval = d.HealthInterval
	}
	if s.StaleAfter == "" {
		s.StaleAfter = d.StaleAfter
	}
	if s.MaxHostConcurrency == 0 {
		s.MaxHostConcurrency = d.MaxHostConcurrency
	}
	if s.MaxDeviceConcurrency == 0 {
		s.MaxDeviceConcurrency = d.MaxDeviceConcurrency
	}
	return s
}

func (s Settings) Validate() error {
	s = s.withDefaults()
	if s.MaxHostConcurrency < 1 || s.MaxHostConcurrency > maxHostWorkers || s.MaxDeviceConcurrency < 1 || s.MaxDeviceConcurrency > maxDeviceWorkers {
		return errors.New("choose 1 to 32 host workers and 1 to 8 device workers")
	}
	for _, v := range []struct {
		name, raw string
		min, max  time.Duration
	}{
		{"host interval", s.HostInterval, 15 * time.Minute, 30 * 24 * time.Hour},
		{"device interval", s.DeviceInterval, 15 * time.Minute, 30 * 24 * time.Hour},
		{"critical interval", s.CriticalReassess, 15 * time.Minute, 30 * 24 * time.Hour},
		{"health interval", s.HealthInterval, time.Minute, 24 * time.Hour},
		{"evidence lifetime", s.StaleAfter, time.Hour, 30 * 24 * time.Hour},
	} {
		d, err := time.ParseDuration(v.raw)
		if err != nil || d < v.min || d > v.max {
			return fmt.Errorf("%s must be between %s and %s", v.name, v.min, v.max)
		}
	}
	return nil
}

func (d EnrolledDevice) active(at time.Time) bool {
	return d.Status == "enrolled" && d.RevokedAt.IsZero() && !d.EnrolledAt.IsZero() && !at.Before(d.EnrolledAt) && at.Before(d.ExpiresAt)
}

func (d EnrolledDevice) nextAssessment(settings Settings) (string, time.Time) {
	kind := "device_assess"
	interval := parseSetting(settings.DeviceInterval, DefaultDeviceInterval)
	if hostClass(d.Class) {
		kind = "host_assess"
		interval = parseSetting(settings.HostInterval, DefaultHostInterval)
	}
	interval = parseSetting(d.ScheduleEvery, interval)
	if len(d.CriticalControls) > 0 {
		critical := parseSetting(settings.CriticalReassess, DefaultCriticalInterval)
		if critical < interval {
			kind = "critical_reassess"
			interval = critical
		}
	}
	last := d.LastAssessedAt
	if d.LastAttemptAt.After(last) {
		last = d.LastAttemptAt
	}
	return kind, last.Add(interval)
}

func (d EnrolledDevice) due(settings Settings, now time.Time) (string, bool) {
	kind, next := d.nextAssessment(settings)
	return kind, !now.Before(next)
}

// NextDelay honors retry deadlines even with a long coordinator idle interval.
// Lease deadlines prevent busy polling while another worker owns an asset.
func (st *State) NextDelay(now time.Time, maximum time.Duration) time.Duration {
	pending := map[string]bool{}
	delay := maximum
	for _, j := range st.Jobs {
		if !j.active() {
			continue
		}
		if j.Kind != "health" {
			pending[j.AssetID] = true
		}
		when := j.DueAt
		if j.Status == "running" {
			when = j.LeaseUntil
		}
		delay = min(delay, when.Sub(now))
	}
	for _, d := range st.Devices {
		if !d.active(now) {
			continue
		}
		delay = min(delay, d.LastHealthAt.Add(parseSetting(st.Settings.HealthInterval, DefaultHealthInterval)).Sub(now))
		if !pending[d.AssetID] {
			_, next := d.nextAssessment(st.Settings)
			delay = min(delay, next.Sub(now))
		}
	}
	return max(time.Second, delay)
}

func (j Job) active() bool {
	switch j.Status {
	case "queued", "running", "awaiting_collection":
		return true
	}
	return false
}

func (j *Job) transition(now time.Time, status, detail string) {
	j.Status = status
	j.UpdatedAt = now
	j.Detail = detail
	j.LeaseID = ""
	j.LeaseUntil = time.Time{}
}

func (st *State) validateJobs(assets map[string]bool) error {
	if len(st.History) > MaxQueueEntries || st.ScheduleCursor < 0 || st.ScheduleCursor > MaxEnrolledAssets {
		return errors.New("fleet history or cursor exceeds limits")
	}
	seen := map[string]bool{}
	pending := map[string]bool{}
	check := func(j Job, history bool) error {
		if j.ID == "" || len(j.ID) > 256 || !assets[j.AssetID] || j.DueAt.IsZero() || j.UpdatedAt.IsZero() || len(j.Detail) > 512 || j.Attempts < 0 || j.Attempts > maxAttempts+1 {
			return errors.New("invalid fleet job")
		}
		switch j.Kind {
		case "host_assess", "device_assess", "critical_reassess", "health":
		default:
			return errors.New("unsupported job kind")
		}
		switch j.Status {
		case "queued", "running", "awaiting_report", "awaiting_collection", "offline", "canceled", "completed", "rejected", "failed":
		default:
			return errors.New("unsupported job state")
		}
		if j.Status == "running" {
			if len(j.LeaseID) > 64 || j.LeaseUntil.After(j.UpdatedAt.Add(leaseLength)) {
				return errors.New("invalid job lease")
			}
		} else if j.LeaseID != "" || !j.LeaseUntil.IsZero() {
			return errors.New("lease on inactive job")
		}
		if history {
			if j.active() {
				return errors.New("pending job in assessment history")
			}
			return nil
		}
		if seen[j.ID] {
			return errors.New("duplicate fleet job")
		}
		seen[j.ID] = true
		if j.active() {
			key := j.AssetID
			if j.Kind == "health" {
				key += "|health"
			}
			if pending[key] {
				return errors.New("duplicate pending assessment")
			}
			pending[key] = true
		}
		return nil
	}
	for _, j := range st.Jobs {
		if err := check(j, false); err != nil {
			return err
		}
	}
	for _, j := range st.History {
		if err := check(j, true); err != nil {
			return err
		}
	}
	return nil
}

func (st *State) archiveJobs(now time.Time) {
	kept := st.Jobs[:0]
	for _, j := range st.Jobs {
		if j.Status == "running" && !now.Before(j.LeaseUntil) {
			j.transition(now, "queued", "expired worker lease recovered")
			j.DueAt = now
		}
		if j.active() {
			kept = append(kept, j)
		} else {
			st.History = append(st.History, j)
		}
	}
	clear(st.Jobs[len(kept):])
	st.Jobs = kept
	if len(st.History) > MaxQueueEntries {
		st.History = slices.Clone(st.History[len(st.History)-MaxQueueEntries:])
	}
}

// ScheduleDue bounds only outstanding work. A rotating cursor gives later
// assets a turn even when the fleet exceeds the number of available slots.
func (st *State) ScheduleDue(now time.Time) {
	st.Settings = st.Settings.withDefaults()
	st.archiveJobs(now)
	if len(st.Devices) == 0 {
		return
	}
	pending := map[string]bool{}
	for _, j := range st.Jobs {
		key := j.AssetID
		if j.Kind == "health" {
			key += "|health"
		}
		pending[key] = true
	}
	add := func(id, kind string) bool {
		if len(st.Jobs) >= MaxQueueEntries {
			return false
		}
		st.Jobs = append(st.Jobs, Job{ID: fmt.Sprintf("%s:%s:%d", id, kind, now.UnixNano()), AssetID: id, Kind: kind, Status: "queued", DueAt: now, UpdatedAt: now})
		return true
	}
	start := st.ScheduleCursor % len(st.Devices)
	for i := range st.Devices {
		index := (start + i) % len(st.Devices)
		st.ScheduleCursor = index
		d := &st.Devices[index]
		if !d.active(now) {
			continue
		}
		kind, due := d.due(st.Settings, now)
		if due && !pending[d.AssetID] && !add(d.AssetID, kind) {
			return
		}
		if (d.LastHealthAt.IsZero() || now.Sub(d.LastHealthAt) >= parseSetting(st.Settings.HealthInterval, DefaultHealthInterval)) && !pending[d.AssetID+"|health"] && !add(d.AssetID, "health") {
			return
		}
	}
	st.ScheduleCursor = 0
}

// RunQueued performs local state transitions only. The coordinator claims
// authorized collection work under the registry lock and performs I/O outside it.
func (st *State) RunQueued(ctx context.Context, now time.Time) {
	byID := make(map[string]*EnrolledDevice, len(st.Devices))
	for i := range st.Devices {
		d := &st.Devices[i]
		byID[d.AssetID] = d
	}
	for i := range st.Jobs {
		j := &st.Jobs[i]
		if !j.active() || j.Status == "running" {
			continue
		}
		d := byID[j.AssetID]
		if d == nil || !d.active(now) {
			j.transition(now, "rejected", "enrollment missing, revoked or expired")
			continue
		}
		if now.Before(j.DueAt) || j.Status != "queued" {
			continue
		}
		switch {
		case ctx.Err() != nil:
			j.transition(now, "canceled", "assessment canceled")
		case j.Kind == "health":
			d.LastHealthAt = now
			d.IntegrationOK = !d.Unavailable && !d.LastAssessedAt.IsZero() && now.Sub(d.LastAssessedAt) < parseSetting(st.Settings.StaleAfter, DefaultStaleAfter)
			j.transition(now, "completed", "local enrollment and assessment age checked")
		case hostClass(d.Class) && d.ProviderID != "lasa-agent":
			d.LastAttemptAt = now
			j.transition(now, "awaiting_report", "waiting for an authenticated report")
		default:
			j.transition(now, "awaiting_collection", "ready for authorized collection")
		}
	}
}

func (st *State) retry(j *Job, d *EnrolledDevice, now time.Time) {
	j.Attempts++
	d.LastAttemptAt = now
	if j.Attempts >= maxAttempts {
		j.transition(now, "failed", "retry budget exhausted, previous evidence retained")
	} else {
		j.transition(now, "queued", "authorized collection failed, previous evidence retained")
		j.DueAt = now.Add(retryBackoff(j.Attempts))
	}
	if !d.Unavailable {
		_ = st.MarkUnavailable(d.AssetID, "authorized collection failed", now)
	}
}
