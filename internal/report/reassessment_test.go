package report

import (
	"encoding/json"
	"github.com/jasonachkar/lasa/internal/domain"
	"testing"
	"time"
)

func TestDecodeRejectsUnboundRefreshReceipts(t *testing.T) {
	now := time.Now().UTC()
	s := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "scan", Host: domain.Host{ID: "host"}, Profile: "standard", Started: now.Add(-time.Hour), Completed: now, ControlResults: []domain.ControlResult{{ID: "c", Status: domain.ControlPass}}}
	valid := domain.Reassessment{OriginalAt: now, LatestAt: now.Add(time.Minute), ScanID: "refresh", ScannerVersion: "1", Profile: s.Profile, OriginalStatus: domain.ControlUnknown, PreviousStatus: domain.ControlUnknown, UpdatedStatus: domain.ControlPass, ResourceIDs: []string{"host"}, Collectors: []domain.CollectorReceipt{{ID: "platform", Version: "1", Completed: now.Add(time.Second)}}}
	for _, mutate := range []func(*domain.Reassessment){
		func(r *domain.Reassessment) { r.Profile = "deep" },
		func(r *domain.Reassessment) { r.EvidenceIDs = []string{"missing"} },
		func(r *domain.Reassessment) { r.Collectors = nil },
		func(r *domain.Reassessment) { r.UpdatedStatus = domain.ControlFail },
		func(r *domain.Reassessment) { r.LatestAt = now.Add(-time.Hour) },
		func(r *domain.Reassessment) { r.ResourceIDs = []string{"other"} },
	} {
		r := valid
		mutate(&r)
		s.ControlResults[0].Reassessment = &r
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Decode(raw); err == nil {
			t.Error("malformed reassessment accepted")
		}
	}
}
