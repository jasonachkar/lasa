package deviceprovider

import (
	"context"
	"fmt"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
)

// LASAAgent assesses an enrolled LASA host from a locally supplied report.
type LASAAgent struct{}

func (LASAAgent) ID() string { return "lasa-agent" }
func (LASAAgent) Capabilities() Capability {
	return Capability{ID: "lasa-agent", ReadOnly: true, RequiresAuthz: true, OfflineImport: true, SupportedVersions: []string{"lasa.report/v1"}, PermissionNotes: "Requires an enrolled host report collected by LASA.", Limitations: []string{"A report file is not verified merely because it decoded."}}
}
func (LASAAgent) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetLinuxWorkstation, netsec.AssetLinuxServer, netsec.AssetWindowsWorkstation, netsec.AssetWindowsServer, netsec.AssetMacOSWorkstation}
}
func (LASAAgent) SupportedEvidence() []string {
	return []string{"host.report.complete", "host.assessment.present"}
}
func (p LASAAgent) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p LASAAgent) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	if t.ImportPath == "" {
		return Result{}, fmt.Errorf("enrolled LASA assessment requires a local report path")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	raw, err := storage.Read(t.ImportPath, report.MaxInput)
	if err != nil {
		return Result{}, fmt.Errorf("enrolled report is unreadable")
	}
	snap, err := report.Decode(raw)
	if err != nil {
		return Result{}, fmt.Errorf("enrolled report failed validation")
	}
	if snap.Host.ID != t.AssetID || !t.Class.MatchesPlatform(snap.Host.OS) || snap.Completed.IsZero() || snap.Completed.After(time.Now()) {
		return Result{}, fmt.Errorf("host report does not match the authorized identity, platform or time")
	}
	now := snap.Completed
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Observations: map[string]string{"os": snap.Host.OS}}
	res.Evidence = []domain.EvidenceRecord{
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "host.report.complete", snap.Complete, now, domain.SourceOffline),
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "host.assessment.present", snap.Assessment != nil, now, domain.SourceOffline),
	}
	res.Limitations = append(res.Limitations, "Decoded host reports remain unverified until signature and enrollment receipts are checked.")
	return res, nil
}
func (p LASAAgent) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p LASAAgent) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	if t.ImportPath == "" {
		return Health{Status: "missing_report", Details: "no enrolled report path configured"}
	}
	return Health{OK: true, Status: "ready"}
}
func (LASAAgent) Unsupported(op string) error {
	return fmt.Errorf("lasa-agent does not support %s", op)
}
