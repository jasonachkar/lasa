package fleet

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

const (
	maxControlHistory = 4096
	maxClosedHistory  = 256
)

// ControlState stores only a rule name and a comparison digest. A new scope,
// signing key, rule version or evidence subject cannot clear an older failure.
type ControlState struct {
	ID       string `json:"id"`
	Binding  string `json:"binding"`
	Critical bool   `json:"critical,omitempty"`
	Resolved bool   `json:"resolved,omitempty"`
}

func (d EnrolledDevice) validControlState() bool {
	if len(d.CriticalControls) > maxControlHistory || len(d.ControlHistory) > maxControlHistory {
		return false
	}
	seen := map[string]bool{}
	for _, c := range d.ControlHistory {
		if !validFleetID.MatchString(c.ID) || len(c.Binding) != 32 || strings.Trim(c.Binding, "0123456789abcdef") != "" || seen[c.Binding] {
			return false
		}
		seen[c.Binding] = true
	}
	for _, id := range d.CriticalControls {
		if !validFleetID.MatchString(id) {
			return false
		}
	}
	return true
}

func hostUpdates(d *EnrolledDevice, s *domain.Snapshot) ([]ControlState, error) {
	if len(s.ControlResults) > maxControlHistory {
		return nil, errors.New("host control history limit exceeded")
	}
	idx := assessment.NewResolutionIndex(s)
	var out []ControlState
	for _, c := range s.ControlResults {
		if !validFleetID.MatchString(c.ID) {
			return nil, errors.New("invalid host control identifier")
		}
		switch c.Status {
		case domain.ControlPass, domain.ControlNotApplicable:
			if idx.ControlProblem(c) != "" {
				if c.Mandatory && s.Assessment.Verdict == domain.VerdictPass {
					return nil, errors.New("mandatory baseline assurance lacks complete supporting evidence")
				}
				continue
			}
		case domain.ControlFail:
		case domain.ControlUnknown, domain.ControlError, domain.ControlNotAssessed:
			continue
		default:
			return nil, errors.New("unsupported host control outcome")
		}
		binding := idx.ControlBinding(c)
		if binding == "" || len(c.Evidence) == 0 {
			continue
		}
		out = append(out, ControlState{ID: c.ID, Binding: domain.Hash("fleet.host/v1", d.Scope, d.IdentityKeyID, binding), Critical: strings.EqualFold(c.Severity, "critical"), Resolved: c.Status != domain.ControlFail})
	}
	return out, nil
}

func deviceUpdates(d *EnrolledDevice, results []netsec.DeviceControlResult) []ControlState {
	var out []ControlState
	for _, c := range results {
		if c.AssetID != d.AssetID || c.Verification != domain.Verified || len(c.EvidenceIDs) == 0 || c.Status != domain.ControlPass && c.Status != domain.ControlFail {
			continue
		}
		// Provider measurements are bound to the target and the setting key.
		key, _, ok := strings.Cut(c.Evidence, "=")
		if !ok || key == "" {
			continue
		}
		binding := domain.Hash("fleet.device/v1", d.AssetID, d.Scope, string(d.Class), d.ProviderID, d.Origin, d.SiteID, c.ControlID, key)
		out = append(out, ControlState{ID: c.ControlID, Binding: binding, Critical: strings.EqualFold(c.Severity, "critical"), Resolved: c.Status == domain.ControlPass})
	}
	return out
}

// Only comparable results can change an existing entry. Missing controls,
// UNKNOWN, interrupted collections and rejected reports leave it open.
func (st *State) recordControls(d *EnrolledDevice, verdict string, at time.Time, updates []ControlState) error {
	records := slices.Clone(d.ControlHistory)
	index := make(map[string]int, len(records))
	for i, c := range records {
		index[c.Binding] = i
	}
	var events []DriftEvent
	for _, u := range updates {
		i, exists := index[u.Binding]
		kind := "control_failed"
		if !exists {
			if u.Resolved {
				continue
			}
			index[u.Binding] = len(records)
			records = append(records, u)
		} else {
			if u.Resolved == records[i].Resolved {
				records[i].Critical = records[i].Critical || u.Critical
				continue
			}
			kind = "control_reopened"
			if u.Resolved {
				kind = "control_resolved"
			}
			records[i] = u
		}
		events = append(events, DriftEvent{AssetID: d.AssetID, At: at, Kind: kind, ControlID: u.ID})
	}
	var open, closed []ControlState
	var critical []string
	for _, r := range records {
		if r.Resolved {
			closed = append(closed, r)
			continue
		}
		open = append(open, r)
		if r.Critical {
			critical = append(critical, r.ID)
		}
	}
	if len(open) > maxControlHistory {
		return errors.New("open fleet control history limit exceeded")
	}
	// Keep all active failures. Bound retained resolution history independently.
	keep := min(len(closed), maxClosedHistory, maxControlHistory-len(open))
	if err := st.RecordAssessment(d.AssetID, verdict, at); err != nil {
		return err
	}
	d.ControlHistory = append(open, closed[len(closed)-keep:]...)
	slices.Sort(critical)
	d.CriticalControls = slices.Compact(critical)
	st.Drift = append(st.Drift, events...)
	return nil
}
