package fleet

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
)

// Keep the original signed time and only the fields needed for a commit. The
// parsed report and raw bytes never enter the registry or a pending queue.
type hostReading struct {
	updates               []ControlState
	scanID, path, verdict string
	started, completed    time.Time
}

func (st *State) freshness() time.Duration {
	return parseSetting(st.Settings.StaleAfter, DefaultStaleAfter)
}

func readHostReport(dev *EnrolledDevice, path string, now time.Time, age time.Duration) (hostReading, error) {
	raw, err := storage.Read(path, report.MaxInput)
	if err != nil {
		return hostReading{}, errors.New("submitted report is unreadable")
	}
	snap, err := report.Decode(raw)
	if err != nil {
		return hostReading{}, errors.New("submitted report failed schema validation")
	}
	if err = authenticateHostReport(dev, snap); err != nil {
		return hostReading{}, err
	}
	if err = validateIntake(dev, snap, now, age); err != nil {
		return hostReading{}, err
	}
	updates, err := hostUpdates(dev, &snap)
	if err != nil {
		return hostReading{}, err
	}
	return hostReading{updates: updates, scanID: snap.ScanID, path: path, verdict: string(snap.Assessment.Verdict), started: snap.Started, completed: snap.Completed}, nil
}

func (st *State) acceptHostReport(d *EnrolledDevice, h hostReading, now time.Time) error {
	if !d.active(now) || now.Sub(h.started) >= st.freshness() || h.scanID == d.LastScanID || !h.completed.After(d.LastReportCompleted) {
		return errors.New("report is outside the active grant or already processed")
	}
	if err := st.recordControls(d, h.verdict, h.completed, h.updates); err != nil {
		return err
	}
	d.LastScanID = h.scanID
	d.LastReportCompleted = h.completed
	d.LastAttemptAt = now
	d.ReportPath = h.path
	d.HealthNote = ""
	st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: d.AssetID, Kind: "report_accepted", Detail: "authenticated report accepted"})
	return nil
}

// AcceptReport checks authorization both before expensive verification and at
// the atomic commit. Rotating a key or accepting another scan invalidates the
// earlier decision, even if the asset keeps the same visible identifier.
func AcceptReport(ctx context.Context, path, assetID, token, nonce, source string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, err := Load(path)
	if err != nil {
		return err
	}
	t := time.Now().UTC()
	original, err := st.submissionDevice(assetID, token, nonce, t)
	if err != nil {
		return err
	}
	h, err := readHostReport(original, source, t, st.freshness())
	if err != nil {
		return err
	}
	return Update(ctx, path, func(current *State) error {
		now := time.Now().UTC()
		d, err := current.submissionDevice(assetID, token, nonce, now)
		if err != nil {
			return err
		}
		if !d.sameGrantAndAssessment(*original) {
			return ErrConcurrentUpdate
		}
		return current.acceptSubmission(d, nonce, now, h)
	})
}

func (d EnrolledDevice) sameGrantAndAssessment(old EnrolledDevice) bool {
	return d.AssetID == old.AssetID && d.Class == old.Class && d.Scope == old.Scope && d.EnrolledAt.Equal(old.EnrolledAt) && d.ExpiresAt.Equal(old.ExpiresAt) &&
		d.CredentialGeneration == old.CredentialGeneration && d.AuthFingerprint == old.AuthFingerprint && d.IdentityKeyID == old.IdentityKeyID &&
		d.ProviderID == old.ProviderID && d.Origin == old.Origin && d.SiteID == old.SiteID && d.ImportPath == old.ImportPath &&
		d.CredentialEnv == old.CredentialEnv && d.UsernameEnv == old.UsernameEnv && d.PrivacyEnv == old.PrivacyEnv && slices.Equal(d.AllowedCIDRs, old.AllowedCIDRs) &&
		d.LastScanID == old.LastScanID && d.LastAssessedAt.Equal(old.LastAssessedAt)
}
