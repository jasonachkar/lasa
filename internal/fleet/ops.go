package fleet

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
)

const (
	DefaultHostInterval      = 24 * time.Hour
	DefaultDeviceInterval    = 24 * time.Hour
	DefaultCriticalInterval  = 6 * time.Hour
	DefaultHealthInterval    = 15 * time.Minute
	DefaultStaleAfter        = 72 * time.Hour
	DefaultHostConcurrency   = 8
	DefaultDeviceConcurrency = 4
	MaxNonceHistory          = 4096
)

// Init creates a private fleet registry with validated default settings.
func Init(ctx context.Context, path, scope string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Update(ctx, path, func(st *State) error {
		if len(st.Devices) > 0 || st.OrganizationScope != "" {
			return fmt.Errorf("fleet registry already initialized")
		}
		st.OrganizationScope = scope
		st.Settings = defaultSettings()
		st.UpdatedAt = now
		st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: "fleet", Kind: "initialized", Detail: "fleet registry initialized"})
		return nil
	})
}

func defaultSettings() Settings {
	return Settings{
		HostInterval:         DefaultHostInterval.String(),
		DeviceInterval:       DefaultDeviceInterval.String(),
		CriticalReassess:     DefaultCriticalInterval.String(),
		HealthInterval:       DefaultHealthInterval.String(),
		StaleAfter:           DefaultStaleAfter.String(),
		MaxHostConcurrency:   DefaultHostConcurrency,
		MaxDeviceConcurrency: DefaultDeviceConcurrency,
	}
}

// IssueOneTimeCredential returns a cryptographically random enrollment secret.
// Only the fingerprint is stored.
func IssueOneTimeCredential() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// Rotate replaces an enrolled device credential fingerprint.
func (st *State) Rotate(assetID, newToken string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.AssetID != assetID {
			continue
		}
		if d.Status != "enrolled" {
			return fmt.Errorf("cannot rotate credential for revoked device %q", assetID)
		}
		if strings.TrimSpace(newToken) == "" {
			return fmt.Errorf("rotation requires a non-empty credential")
		}
		d.AuthFingerprint = FingerprintCredential(newToken)
		d.CredentialGeneration++
		st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "credential_rotated", Detail: "enrollment credential rotated"})
		return nil
	}
	return fmt.Errorf("device %q not enrolled", assetID)
}

// SubmitReport authenticates a host report with the enrollment credential,
// rejects replay and non-monotonic metadata, and never resolves findings solely
// because a device is unavailable.
func (st *State) SubmitReport(assetID, token, nonce, reportPath string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dev := st.device(assetID)
	if dev == nil {
		return fmt.Errorf("device %q not enrolled", assetID)
	}
	if dev.Status != "enrolled" {
		return fmt.Errorf("cannot accept assessment for revoked device %q", assetID)
	}
	if dev.ExpiresAt.IsZero() || !now.Before(dev.ExpiresAt) {
		dev.IntegrationOK = false
		dev.HealthNote = "enrollment credential expired"
		return fmt.Errorf("enrollment credential expired for %q", assetID)
	}
	if strings.TrimSpace(token) == "" || subtle.ConstantTimeCompare([]byte(FingerprintCredential(token)), []byte(dev.AuthFingerprint)) != 1 {
		return fmt.Errorf("enrollment credential rejected")
	}
	if !validFleetID.MatchString(nonce) || st.nonceUsed(nonce) {
		return fmt.Errorf("report nonce rejected")
	}
	raw, err := storage.Read(reportPath, report.MaxInput)
	if err != nil {
		return fmt.Errorf("submitted report is unreadable")
	}
	snap, err := report.Decode(raw)
	if err != nil {
		return fmt.Errorf("submitted report failed schema validation")
	}
	if err := authenticateHostReport(dev, snap); err != nil {
		return err
	}
	if err := validateIntake(dev, snap, now, parseSetting(st.Settings.StaleAfter, DefaultStaleAfter)); err != nil {
		return err
	}
	if err := st.RecordAssessment(assetID, string(snap.Assessment.Verdict), snap.Completed); err != nil {
		return err
	}
	dev = st.device(assetID)
	dev.LastScanID = snap.ScanID
	dev.LastReportCompleted = snap.Completed
	dev.ReportPath = reportPath
	st.completeAwaiting(assetID)
	st.UsedNonces = append(st.UsedNonces, nonce)
	if len(st.UsedNonces) > MaxNonceHistory {
		st.UsedNonces = st.UsedNonces[len(st.UsedNonces)-MaxNonceHistory:]
	}
	st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "report_accepted", Detail: "authenticated report accepted"})
	return nil
}

// MarkUnavailable records loss of contact without resolving findings.
func (st *State) MarkUnavailable(assetID, reason string, now time.Time) error {
	dev := st.device(assetID)
	if dev == nil {
		return fmt.Errorf("device %q not enrolled", assetID)
	}
	dev.Unavailable = true
	dev.IntegrationOK = false
	dev.HealthNote = reason
	st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "unavailable", Detail: reason})
	return nil
}

// ScheduleDue enqueues due host, device and health jobs without duplicates.
func (st *State) ScheduleDue(now time.Time) {
	if st.Settings.HostInterval == "" {
		st.Settings = defaultSettings()
	}
	seen := map[string]bool{}
	for _, j := range st.Jobs {
		if j.Status == "queued" || j.Status == "running" || j.Status == "awaiting_report" || j.Status == "awaiting_collection" {
			seen[j.AssetID+"|"+j.Kind] = true
		}
	}
	for _, d := range st.Devices {
		if d.Status != "enrolled" {
			continue
		}
		kind := "host_assess"
		interval := parseSetting(st.Settings.HostInterval, DefaultHostInterval)
		if d.Class != netsec.AssetLinuxServer && d.Class != netsec.AssetLinuxWorkstation && d.Class != netsec.AssetWindowsServer && d.Class != netsec.AssetWindowsWorkstation && d.Class != netsec.AssetMacOSWorkstation {
			kind = "device_assess"
			interval = parseSetting(st.Settings.DeviceInterval, DefaultDeviceInterval)
		}
		if d.LastVerdict == "FAIL" {
			kind = "critical_reassess"
			interval = parseSetting(st.Settings.CriticalReassess, DefaultCriticalInterval)
		}
		due := d.LastAssessedAt.IsZero() || now.Sub(d.LastAssessedAt) >= interval
		if due && !seen[d.AssetID+"|"+kind] && len(st.Jobs) < MaxQueueEntries {
			st.Jobs = append(st.Jobs, Job{ID: fmt.Sprintf("%s:%s:%d", d.AssetID, kind, now.UnixNano()), AssetID: d.AssetID, Kind: kind, Status: "queued", DueAt: now, UpdatedAt: now})
			seen[d.AssetID+"|"+kind] = true
		}
		healthInterval := parseSetting(st.Settings.HealthInterval, DefaultHealthInterval)
		healthDue := d.LastHealthAt.IsZero() || now.Sub(d.LastHealthAt) >= healthInterval
		if healthDue && !seen[d.AssetID+"|health"] && len(st.Jobs) < MaxQueueEntries {
			st.Jobs = append(st.Jobs, Job{ID: fmt.Sprintf("%s:health:%d", d.AssetID, now.UnixNano()), AssetID: d.AssetID, Kind: "health", Status: "queued", DueAt: now, UpdatedAt: now})
			seen[d.AssetID+"|health"] = true
		}
	}
}

// RunQueued executes queued jobs with bounded concurrency. Unavailable devices
// keep their previous verdict.
func (st *State) RunQueued(ctx context.Context, now time.Time) {
	limit := st.Settings.MaxHostConcurrency
	if limit <= 0 {
		limit = DefaultHostConcurrency
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := range st.Jobs {
		if st.Jobs[i].Status != "queued" {
			continue
		}
		if ctx.Err() != nil {
			st.Jobs[i].Status = "canceled"
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			mu.Lock()
			job := &st.Jobs[idx]
			dev := st.device(job.AssetID)
			job.Status = "running"
			job.Attempts++
			job.UpdatedAt = now
			mu.Unlock()
			if dev == nil || dev.Status != "enrolled" || (!dev.ExpiresAt.IsZero() && now.After(dev.ExpiresAt)) {
				mu.Lock()
				job.Status = "rejected"
				job.Detail = "enrollment missing, revoked or expired"
				mu.Unlock()
				return
			}
			if job.Kind == "health" {
				mu.Lock()
				dev.LastHealthAt = now
				job.Status = "completed"
				job.Detail = "enrollment health evaluated"
				if dev.ExpiresAt.IsZero() || !now.Before(dev.ExpiresAt) {
					dev.IntegrationOK = false
					dev.HealthNote = "enrollment credential expired"
					job.Detail = "enrollment credential expired"
				}
				mu.Unlock()
				return
			}
			if dev.ReportPath == "" && hostClass(dev.Class) {
				mu.Lock()
				_ = st.MarkUnavailable(dev.AssetID, "no authenticated report available", now)
				job.Status = "offline"
				job.Detail = "previous verdict retained"
				mu.Unlock()
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if hostClass(dev.Class) {
				_ = st.MarkUnavailable(dev.AssetID, "awaiting a fresh authenticated host report", now)
				job.Status = "awaiting_report"
				job.Detail = "previous verdict retained until a newly authenticated report is submitted"
				return
			}
			_ = st.MarkUnavailable(dev.AssetID, "authorized device collection requires a configured provider run", now)
			job.Status = "awaiting_collection"
			job.Detail = "previous verdict retained"
		}(i)
	}
	wg.Wait()
}

func (st *State) device(assetID string) *EnrolledDevice {
	for i := range st.Devices {
		if st.Devices[i].AssetID == assetID {
			return &st.Devices[i]
		}
	}
	return nil
}

func (st *State) nonceUsed(nonce string) bool {
	for _, n := range st.UsedNonces {
		if n == nonce {
			return true
		}
	}
	return false
}

func parseSetting(v string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// Doctor summarizes enrollment health without contacting discovered neighbors.
func (st *State) Doctor(now time.Time) []string {
	var out []string
	if len(st.Devices) == 0 {
		out = append(out, "No enrolled devices. Discovery does not enroll neighbors.")
	}
	staleAfter := parseSetting(st.Settings.StaleAfter, DefaultStaleAfter)
	for _, d := range st.Devices {
		switch {
		case d.Status == "revoked":
			out = append(out, d.AssetID+": revoked")
		case !d.ExpiresAt.IsZero() && now.After(d.ExpiresAt):
			out = append(out, d.AssetID+": enrollment credential expired")
		case !d.ExpiresAt.IsZero() && d.ExpiresAt.Sub(now) < 14*24*time.Hour:
			out = append(out, d.AssetID+": enrollment credential expires soon")
		case d.Unavailable:
			out = append(out, d.AssetID+": unavailable; previous findings retained")
		case d.LastAssessedAt.IsZero() || now.Sub(d.LastAssessedAt) > staleAfter:
			out = append(out, d.AssetID+": assessment evidence stale")
		default:
			out = append(out, d.AssetID+": healthy")
		}
	}
	return out
}
