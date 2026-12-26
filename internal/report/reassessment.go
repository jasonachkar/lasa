package report

import (
	"fmt"
	"github.com/jasonachkar/lasa/internal/domain"
	"slices"
)

func validStatus(s domain.ControlStatus) bool {
	switch s {
	case domain.ControlPass, domain.ControlFail, domain.ControlUnknown, domain.ControlError, domain.ControlNotApplicable, domain.ControlNotAssessed:
		return true
	}
	return false
}

func validateReceipts(s domain.Snapshot, ids map[string]bool) error {
	if len(s.HistoricalObservations) > 0 && !s.Reassessed() {
		return fmt.Errorf("archived evidence requires reassessment provenance")
	}
	for _, o := range s.HistoricalObservations {
		if o.ID == "" || ids[o.ID] || o.At.IsZero() {
			return fmt.Errorf("invalid or duplicate historical observation")
		}
		switch o.State {
		case domain.Observed, domain.NotObserved, domain.Unknown, domain.NotApplicable:
		default:
			return fmt.Errorf("invalid historical observation state")
		}
		ids[o.ID] = true
	}
	for _, c := range s.ControlResults {
		r := c.Reassessment
		if r == nil {
			continue
		}
		if r.ScanID == "" || r.ScanID == s.ScanID || r.ScannerVersion == "" || r.Profile != s.Profile || r.OriginalAt.IsZero() || !r.OriginalAt.Equal(s.Completed) || r.LatestAt.Before(s.Completed) || r.UpdatedStatus != c.Status || !validStatus(r.PreviousStatus) || !validStatus(r.OriginalStatus) || len(r.Collectors) == 0 || len(r.Collectors) > 64 || !slices.Contains(r.ResourceIDs, s.Host.ID) {
			return fmt.Errorf("inconsistent refresh receipt for %.96q", c.ID)
		}
		known := map[string]bool{}
		for _, col := range r.Collectors {
			if col.ID == "" || known[col.ID] || col.Version == "" || col.Completed.Before(s.Completed) || col.Completed.After(r.LatestAt) {
				return fmt.Errorf("invalid refresh collector for %.96q", c.ID)
			}
			known[col.ID] = true
		}
		expected := slices.Clone(c.Evidence)
		for _, ro := range c.ResourceOutcomes {
			expected = append(expected, ro.Evidence...)
		}
		slices.Sort(expected)
		if !slices.Equal(slices.Compact(expected), r.EvidenceIDs) {
			return fmt.Errorf("unbound refresh receipt for %.96q", c.ID)
		}
		for _, id := range r.EvidenceIDs {
			if !ids[id] {
				return fmt.Errorf("missing refreshed control evidence for %.96q", c.ID)
			}
		}
	}
	return nil
}
