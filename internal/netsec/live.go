package netsec

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// LiveMeasurement is an in-process reading returned by a built-in provider.
// The caller never supplies a verification label or a source name on the wire.
type LiveMeasurement struct {
	Key     string
	Boolean *bool
	Count   *uint32
}

// MeasureHTTPS executes the read, rather than accepting a serialized provider
// result. The private receipt requires a successful credentialed response on
// this dedicated, origin-bound client during the grant window. Only built-in
// readers may translate vendor semantics to the explicitly authorized keys.
func (c *SafeAPIClient) MeasureHTTPS(ctx context.Context, grant DeviceGrant, read func(context.Context) ([]LiveMeasurement, error)) (Asset, error) {
	start := time.Now().UTC()
	if err := grant.validate(start); err != nil {
		return Asset{}, err
	}
	if len(c.AllowedOrigins) != 1 || len(c.AllowedCIDRs) == 0 || c.authenticated.Load() != 0 || read == nil {
		return Asset{}, errors.New("management measurements require a fresh client and an explicit destination scope")
	}
	if err := ctx.Err(); err != nil {
		return Asset{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	readings, err := read(ctx)
	if err != nil {
		return Asset{}, err
	}
	if err := ctx.Err(); err != nil {
		return Asset{}, err
	}
	now := time.Now().UTC()
	if c.authenticated.Load() == 0 || len(readings) > MaxDeviceEvidence || now.Before(start) || !now.Before(grant.ExpiresAt) {
		return Asset{}, errors.New("no current authenticated management response")
	}
	if len(readings) == 0 {
		return Asset{ID: grant.AssetID, Class: grant.Class, ClassificationState: ClassUnknown, Enrollment: EnrollmentEnrolled,
			AssessmentCapable: true, LastObserved: now, EvidenceSource: string(domain.SourceIntegration)}, nil
	}
	until := grant.ExpiresAt
	if limit := start.Add(DefaultEvidenceAge); limit.Before(until) {
		until = limit
	}
	records := make([]domain.EvidenceRecord, 0, len(readings))
	for _, r := range readings {
		id := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d", grant.AssetID, grant.ResourceID, grant.CollectorID, r.Key, start.UnixNano())))
		records = append(records, domain.EvidenceRecord{
			ID: fmt.Sprintf("reading:%x", id[:16]), Source: domain.SourceIntegration, AssetID: grant.AssetID,
			ResourceID: grant.ResourceID, CollectorID: grant.CollectorID, AuthorizationScope: grant.Scope, CollectedAt: start, ExpiresAt: until,
			Key: r.Key, Boolean: r.Boolean, Count: r.Count, Verification: domain.Verified, Integrity: domain.Verified, Confidence: domain.ConfidenceHigh,
		})
	}
	asset, err := acceptRecords(grant, records, domain.SourceIntegration, now, now)
	if err != nil {
		return Asset{}, err
	}
	asset.Enrollment = EnrollmentEnrolled
	// The grant binds measurements to a device. A successful read by itself
	// does not independently establish the device's model or classification.
	asset.ClassificationState = ClassUnknown
	return asset, nil
}
