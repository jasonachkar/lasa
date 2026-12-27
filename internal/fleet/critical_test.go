package fleet

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/remediation"
)

func TestSignedFindingsDriveCriticalScheduleAndComparableRecovery(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	st, kp, tok := receivingFleet(t, netsec.AssetLinuxServer, now)
	path := filepath.Join(t.TempDir(), "inbox.json")
	d := &st.Devices[0]
	submit := func(name, verdict string, alter func(*domain.Snapshot)) error {
		now = now.Add(time.Minute)
		writeSignedFixture(t, path, d.AssetID, name, verdict, now, kp, remediation.FullReportDigestVersion, func(s *domain.Snapshot) {
			s.ControlResults[0].Severity = "critical"
			if alter != nil {
				alter(s)
			}
		})
		return st.SubmitReport(d.AssetID, tok, name, path, now)
	}
	check := func(kind string, offset time.Duration) {
		t.Helper()
		if got, when := d.nextAssessment(st.Settings); got != kind || !when.Equal(d.LastAttemptAt.Add(offset)) {
			t.Errorf("want %s after %s, got %s after %s", kind, offset, got, when.Sub(d.LastAttemptAt))
		}
	}
	if err := submit("first", "FAIL", nil); err != nil {
		t.Fatal(err)
	}
	check("critical_reassess", 6*time.Hour)
	if err := submit("missing", "PASS", func(s *domain.Snapshot) { s.ControlResults[0].Evidence = nil }); err == nil {
		t.Error("accepted PASS without supporting evidence")
	}
	if err := submit("partial", "PASS", func(s *domain.Snapshot) { s.Coverage[0].Complete = false }); err == nil {
		t.Error("accepted PASS with incomplete supporting evidence")
	}
	if err := submit("other", "PASS", func(s *domain.Snapshot) {
		s.Observations[0].ResourceID = "unrelated"
		s.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{{ResourceID: "unrelated", Status: domain.ControlPass, Evidence: []string{"fixture-obs"}}}
	}); err != nil {
		t.Fatal(err)
	}
	check("critical_reassess", 6*time.Hour)
	if err := submit("revised", "PASS", func(s *domain.Snapshot) { s.ControlResults[0].Version = "2" }); err != nil {
		t.Fatal(err)
	}
	check("critical_reassess", 6*time.Hour)
	if err := submit("comparable", "PASS", nil); err != nil {
		t.Fatal(err)
	}
	check("host_assess", 24*time.Hour)
	if err := submit("again", "FAIL", nil); err != nil {
		t.Fatal(err)
	}
	check("critical_reassess", 6*time.Hour)
	events := map[string]int{}
	for _, e := range st.Drift {
		events[e.Kind]++
	}
	if events["control_failed"] != 1 || events["control_resolved"] != 1 || events["control_reopened"] != 1 {
		t.Errorf("drift events %v", events)
	}
}
