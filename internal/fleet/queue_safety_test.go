package fleet

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func queueFixture(t *testing.T, now time.Time) State {
	t.Helper()
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings(), OrganizationScope: "lab"}
	if err := st.Enroll("router", netsec.AssetRouter, "lab", "fixture", "45m", 48*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestDueJobsHonorExpiryRetryAndHealthIsolation(t *testing.T) {
	now := time.Now().UTC()
	st := queueFixture(t, now)
	if err := st.RecordAssessment("router", "FAIL", now); err != nil {
		t.Fatal(err)
	}
	st.ScheduleDue(now.Add(time.Hour))
	var count int
	for _, j := range st.Jobs {
		if j.Kind != "health" {
			count++
		}
	}
	if count != 1 {
		t.Error("per-device schedule ignored or hidden by slower critical schedule")
	}
	st = queueFixture(t, now)
	st.ScheduleDue(now)
	st.RunQueued(t.Context(), now)
	if st.Devices[0].Unavailable {
		t.Error("dispatch marked a device offline before collection")
	}
	var attempts int
	transient := func(context.Context, EnrolledDevice) (string, error) {
		attempts++
		return "PASS", fmt.Errorf("fixture unavailable")
	}
	st.RunQueuedCollect(t.Context(), now, transient)
	if attempts != 1 {
		t.Fatal("expected one attempt")
	}
	before := st.Jobs[0]
	st.RunQueuedCollect(t.Context(), now, transient)
	if attempts != 1 || st.Jobs[0] != before {
		t.Errorf("attempted state transition before retry window: %+v", st.Jobs[0])
	}
	for _, when := range []time.Time{now.Add(48 * time.Hour), now.Add(49 * time.Hour)} {
		st = queueFixture(t, now)
		st.Jobs = []Job{{ID: "test", Kind: "device_assess", AssetID: "router", Status: "awaiting_collection", DueAt: now, UpdatedAt: now}}
		st.RunQueuedCollect(t.Context(), when, func(context.Context, EnrolledDevice) (string, error) {
			t.Error("expired authorization contacted device")
			return "PASS", nil
		})
		if st.Devices[0].LastVerdict != "" || st.Jobs[0].Status != "rejected" {
			t.Error("expired work completed")
		}
	}
}

func TestFleetSchedulerRecoversCrashAndKeepsQueueBounded(t *testing.T) {
	now := time.Now().UTC()
	st := queueFixture(t, now)
	st.Jobs = []Job{{ID: "expired-worker", Kind: "device_assess", AssetID: "router", Status: "running", DueAt: now, UpdatedAt: now}}
	st.ScheduleDue(now.Add(time.Hour))
	st.RunQueued(t.Context(), now.Add(time.Hour))
	if len(st.Jobs) == 0 || st.Jobs[0].Status == "running" {
		t.Error("stale lease stranded the device")
	}
	st = queueFixture(t, now)
	for i := range MaxQueueEntries {
		st.Jobs = append(st.Jobs, Job{ID: fmt.Sprintf("archived-%d", i), Kind: "health", AssetID: "router", Status: "completed", DueAt: now, UpdatedAt: now})
	}
	st.ScheduleDue(now.Add(time.Hour))
	ready := 0
	for _, j := range st.Jobs {
		if j.Status == "queued" {
			ready++
		}
	}
	if len(st.Jobs) > MaxQueueEntries || ready != 2 {
		t.Errorf("completed jobs exhausted active capacity (%d ready)", ready)
	}
}

func TestMalformedQueueAndWorkerSettingsRejected(t *testing.T) {
	now := time.Now().UTC()
	for _, mutate := range []func(*State){
		func(s *State) { s.Settings.MaxHostConcurrency = 1 << 29 },
		func(s *State) { s.Settings.MaxDeviceConcurrency = -1 },
		func(s *State) { s.Settings.CriticalReassess = "1ns" },
		func(s *State) { s.Settings.StaleAfter = "invalid" },
		func(s *State) { s.Settings.HealthInterval = "0s" },
		func(s *State) { s.Jobs[0].Kind = "arbitrary" },
		func(s *State) { s.Jobs[0].Status = "any" },
		func(s *State) { s.Jobs[0].AssetID = "unknown" },
		func(s *State) { s.Jobs[0].Attempts = -1 },
		func(s *State) { s.Jobs = append(s.Jobs, s.Jobs[0]) },
	} {
		st := queueFixture(t, now)
		st.ScheduleDue(now)
		mutate(&st)
		if err := validateState(st); err == nil {
			t.Error("unsafe persisted scheduler configuration accepted")
		}
	}
}

func TestFleetRecordRequiresPlausibleAndMonotonicAssessment(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		value string
		at    time.Time
	}{{"PASS", now}, {"PASS", now.Add(-time.Hour)}, {"PASS", now.Add(48 * time.Hour)}, {"invented", now.Add(time.Hour)}} {
		st := queueFixture(t, now)
		if err := st.RecordAssessment("router", "FAIL", now); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordAssessment("router", tc.value, tc.at); err == nil || st.Devices[0].LastVerdict != "FAIL" {
			t.Error("accepted invalid or stale verdict")
		}
	}
}
