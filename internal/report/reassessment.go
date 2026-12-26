package report

import (
	"fmt"
	"slices"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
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
	if !s.Reassessed() {
		return nil
	}
	observations := make(map[string]*domain.Observation, len(ids))
	for i := range s.Observations {
		o := &s.Observations[i]
		observations[o.ID] = o
	}
	for i := range s.HistoricalObservations {
		o := &s.HistoricalObservations[i]
		observations[o.ID] = o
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
		if !slices.IsSorted(r.ResourceIDs) {
			return fmt.Errorf("unordered refresh resources for %.96q", c.ID)
		}
		for i, id := range r.ResourceIDs {
			if id == "" || i > 0 && r.ResourceIDs[i-1] == id {
				return fmt.Errorf("invalid refresh resources for %.96q", c.ID)
			}
		}
		known := map[string]time.Time{}
		for _, col := range r.Collectors {
			if col.ID == "" || !known[col.ID].IsZero() || col.Version == "" || col.Completed.Before(s.Completed) || col.Completed.After(r.LatestAt) {
				return fmt.Errorf("invalid refresh collector for %.96q", c.ID)
			}
			known[col.ID] = col.Completed
		}
		expected := slices.Clone(c.Evidence)
		for _, ro := range c.ResourceOutcomes {
			if ro.ResourceID != "" {
				if _, ok := slices.BinarySearch(r.ResourceIDs, ro.ResourceID); !ok {
					return fmt.Errorf("unbound refreshed resource for %.96q", c.ID)
				}
			}
			expected = append(expected, ro.Evidence...)
		}
		slices.Sort(expected)
		if !slices.Equal(slices.Compact(expected), r.EvidenceIDs) {
			return fmt.Errorf("unbound refresh receipt for %.96q", c.ID)
		}
		for _, id := range r.EvidenceIDs {
			o := observations[id]
			if o == nil || known[o.Collector].IsZero() || o.At.IsZero() || o.At.Before(s.Started) || o.At.After(known[o.Collector]) || o.OSScope != "" && o.OSScope != s.Host.OS {
				return fmt.Errorf("unbound refreshed control evidence for %.96q", c.ID)
			}
			if o.ResourceID != "" {
				if _, ok := slices.BinarySearch(r.ResourceIDs, o.ResourceID); !ok {
					return fmt.Errorf("refreshed evidence references a different resource for %.96q", c.ID)
				}
			}
		}
	}
	return nil
}
