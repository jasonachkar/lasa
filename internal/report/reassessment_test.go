package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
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

func TestDecodeBindsReceiptToResourceTimeAndCollector(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []string{"valid", "resource", "collector", "time", "OS", "dup"} {
		o := domain.Fact("host", "key", "1", "source", "kernel", domain.Observed, now.Add(time.Second))
		o.ResourceID = "asset-A"
		o.OSScope = "linux"
		s := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "original", Started: now.Add(-time.Minute), Completed: now, Host: domain.Host{OS: "linux", ID: "host"}, Profile: "standard"}
		r := &domain.Reassessment{OriginalAt: now, LatestAt: now.Add(time.Minute), ScanID: "refreshed", ScannerVersion: "1", Profile: s.Profile, OriginalStatus: domain.ControlUnknown, PreviousStatus: domain.ControlUnknown, UpdatedStatus: domain.ControlFail, EvidenceIDs: []string{o.ID}, ResourceIDs: []string{"asset-A", "host"}, Collectors: []domain.CollectorReceipt{{ID: "kernel", Version: "1", Completed: now.Add(2 * time.Second)}}}
		s.ControlResults = []domain.ControlResult{{ID: "control", Status: domain.ControlFail, Reassessment: r, Evidence: []string{o.ID}}}
		switch tc {
		case "resource":
			o.ResourceID = "asset-B"
		case "collector":
			o.Collector = "service"
		case "time":
			o.At = now.Add(time.Hour)
		case "OS":
			o.OSScope = "windows"
		case "dup":
			r.ResourceIDs = append(r.ResourceIDs, "host")
		}
		s.Observations = []domain.Observation{o}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(raw); (err == nil) != (tc == "valid") {
			t.Errorf("%s unbound receipt check: %v", tc, err)
		}
	}
}
