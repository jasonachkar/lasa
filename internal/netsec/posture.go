package netsec

import (
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// PostureFilter selects subsets across device class, OS, segment, severity,
// enrollment, and freshness without hiding unknown coverage.
type PostureFilter struct {
	Class          AssetClass
	OSFamily       string
	SegmentID      string
	Enrollment     EnrollmentStatus
	Owner          string
	OnlyStale      bool
	Severity       string
	Outcome        string
	EvidenceStatus string
}

// EnvironmentPostureSummary reports multi-level posture separately from
// conclusive coverage percentage and unknown counts.
type EnvironmentPostureSummary struct {
	Version               string               `json:"version"`
	Mode                  OperatingMode        `json:"mode"`
	GeneratedAt           time.Time            `json:"generated_at"`
	TotalAssets           int                  `json:"total_assets"`
	EnrolledAssets        int                  `json:"enrolled_assets"`
	UnverifiedAssets      int                  `json:"unverified_assets"`
	StaleAssets           int                  `json:"stale_assets"`
	DeviceControlsPassed  int                  `json:"device_controls_passed"`
	DeviceControlsFailed  int                  `json:"device_controls_failed"`
	DeviceControlsUnknown int                  `json:"device_controls_unknown"`
	HostControlsPassed    int                  `json:"host_controls_passed"`
	HostControlsFailed    int                  `json:"host_controls_failed"`
	HostControlsUnknown   int                  `json:"host_controls_unknown"`
	Errors                int                  `json:"errors,omitempty"`
	NotAssessed           int                  `json:"not_assessed,omitempty"`
	NotApplicable         int                  `json:"not_applicable,omitempty"`
	ConclusiveCoveragePct float64              `json:"conclusive_coverage_percent"`
	SegmentationCritical  int                  `json:"segmentation_critical"`
	SegmentationHigh      int                  `json:"segmentation_high"`
	SegmentationMedium    int                  `json:"segmentation_medium"`
	RiskPrioritizationIdx int                  `json:"risk_prioritization_index"`
	IsCompromiseProb      bool                 `json:"is_compromise_probability"` // Always false
	Segments              []SegmentPostureView `json:"segments,omitempty"`
}

// SegmentPostureView summarizes posture for one VLAN/subnet/zone.
type SegmentPostureView struct {
	SegmentID     string `json:"segment_id"`
	Zone          string `json:"zone"`
	AssetCount    int    `json:"asset_count"`
	UnverifiedCnt int    `json:"unverified_count"`
	FindingsCount int    `json:"findings_count"`
	Sensitive     bool   `json:"sensitive"`
}

// SummarizePosture computes separated, non-misleading posture metrics across an Environment.
func SummarizePosture(env Environment, filter PostureFilter) EnvironmentPostureSummary {
	env = FilterEnvironment(env, filter)
	out := EnvironmentPostureSummary{
		Version:          "env-posture-v1",
		Mode:             env.Mode,
		GeneratedAt:      env.GeneratedAt,
		IsCompromiseProb: false,
	}
	allowed := map[string]bool{}
	for _, a := range env.Assets {
		if !matchesFilter(a, filter) {
			continue
		}
		allowed[a.ID] = true
		out.TotalAssets++
		if a.Enrollment == EnrollmentEnrolled {
			out.EnrolledAssets++
		} else {
			out.UnverifiedAssets++
		}
		if a.Stale {
			out.StaleAssets++
		}
	}
	for _, dr := range env.DeviceResults {
		if !allowed[dr.AssetID] {
			continue
		}
		switch dr.Status {
		case domain.ControlPass:
			out.DeviceControlsPassed++
		case domain.ControlFail:
			out.DeviceControlsFailed++
		case domain.ControlUnknown:
			out.DeviceControlsUnknown++
		case domain.ControlNotApplicable:
			out.NotApplicable++
		case domain.ControlError:
			out.Errors++
		default:
			out.NotAssessed++
		}
	}
	out.HostControlsPassed = env.HostControls.Passed
	out.HostControlsFailed = env.HostControls.Failed
	out.HostControlsUnknown = env.HostControls.Unknown
	out.NotAssessed += env.HostControls.NotAssessed
	out.NotApplicable += env.HostControls.NotApplicable
	out.Errors += env.HostControls.Errors
	totalDC := out.Errors + out.NotAssessed + out.DeviceControlsPassed + out.DeviceControlsFailed + out.DeviceControlsUnknown + out.HostControlsPassed + out.HostControlsFailed + out.HostControlsUnknown
	if totalDC > 0 {
		out.ConclusiveCoveragePct = 100 * float64(out.DeviceControlsPassed+out.DeviceControlsFailed+out.HostControlsPassed+out.HostControlsFailed) / float64(totalDC)
	}
	for _, f := range env.SegmentationFindings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			out.SegmentationCritical++
		case "high":
			out.SegmentationHigh++
		case "medium":
			out.SegmentationMedium++
		}
	}
	// Transparent, bounded RiskPrioritizationIndex (0..100). Never a compromise probability.
	rpi := out.SegmentationCritical*20 + out.SegmentationHigh*10 + out.SegmentationMedium*4 + out.DeviceControlsFailed*5 + out.UnverifiedAssets*3
	if rpi > 100 {
		rpi = 100
	}
	out.RiskPrioritizationIdx = rpi

	for _, seg := range env.Segments {
		sv := SegmentPostureView{SegmentID: seg.ID, Zone: seg.Zone, Sensitive: IsSensitiveSegment(seg)}
		for _, a := range env.Assets {
			if !allowed[a.ID] {
				continue
			}
			for _, sid := range a.Segments {
				if sid == seg.ID {
					sv.AssetCount++
					if a.Enrollment == EnrollmentUnverified {
						sv.UnverifiedCnt++
					}
					break
				}
			}
		}
		for _, f := range env.SegmentationFindings {
			for _, sid := range f.SegmentIDs {
				if sid == seg.ID {
					sv.FindingsCount++
					break
				}
			}
		}
		out.Segments = append(out.Segments, sv)
	}
	return out
}

func matchesFilter(a Asset, f PostureFilter) bool {
	if f.Class != "" && a.Class != f.Class {
		return false
	}
	if f.OSFamily != "" && !strings.EqualFold(a.OSFamily, f.OSFamily) {
		return false
	}
	if f.Enrollment != "" && a.Enrollment != f.Enrollment {
		return false
	}
	if f.Owner != "" && !strings.EqualFold(a.Owner, f.Owner) {
		return false
	}
	if f.OnlyStale && !a.Stale {
		return false
	}
	if f.SegmentID != "" {
		found := false
		for _, sid := range a.Segments {
			if sid == f.SegmentID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
