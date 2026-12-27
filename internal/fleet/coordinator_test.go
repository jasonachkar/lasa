package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/deviceprovider"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func updateFixture(t *testing.T, path string, change func(*State) error) {
	t.Helper()
	if err := Update(t.Context(), path, change); err != nil {
		t.Fatal(err)
	}
}
func loadFixture(t *testing.T, path string) State {
	t.Helper()
	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}
func deviceFleet(t *testing.T, count int) string {
	t.Helper()
	path := registry(t)
	at := time.Now().UTC().Add(-4 * time.Hour)
	updateFixture(t, path, func(st *State) error {
		st.Settings.MaxDeviceConcurrency = 2
		for i := range count {
			id := fmt.Sprintf("r%d", i)
			if err := st.Enroll(id, netsec.AssetRouter, "test", "fixture-"+id, "1h", 24*time.Hour, at); err != nil {
				return err
			}
			if err := st.BindIntegration(id, "mikrotik-rest", "https://edge.invalid", "MT_AUTH", "MT_USER", "", []string{"10.0.0.0/24"}); err != nil {
				return err
			}
			if err := st.RecordAssessment(id, "FAIL", at.Add(time.Hour)); err != nil {
				return err
			}
		}
		return nil
	})
	return path
}
func inventoryOnly(dev EnrolledDevice) deviceprovider.Assessment {
	return deviceprovider.Assessment{Asset: netsec.Asset{ID: dev.AssetID, Class: dev.Class, LastObserved: time.Now().UTC()}, Verdict: domain.VerdictInconclusive}
}
func TestCoordinatorsShareWorkerLimitAndDoNotRefreshInventory(t *testing.T) {
	path := deviceFleet(t, 7)
	before := loadFixture(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var mu sync.Mutex
	active, peak := 0, 0
	visits := map[string]int{}
	entered := make(chan struct{}, 10)
	release := make(chan struct{})
	read := func(ctx context.Context, d EnrolledDevice) (deviceprovider.Assessment, error) {
		mu.Lock()
		active++
		peak = max(peak, active)
		visits[d.AssetID]++
		mu.Unlock()
		defer func() { mu.Lock(); active--; mu.Unlock() }()
		entered <- struct{}{}
		select {
		case <-release:
			return inventoryOnly(d), nil
		case <-ctx.Done():
			return deviceprovider.Assessment{}, ctx.Err()
		}
	}
	done := make(chan error, 2)
	go func() { done <- runCycle(ctx, path, read) }()
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("worker slots not used concurrently")
		}
	}
	go func() { done <- runCycle(ctx, path, read) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-entered:
		t.Fatal("concurrent coordinator exceeded lease limit")
	case <-ctx.Done():
		t.Fatal("coordinator held registry during I/O")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after := loadFixture(t, path)
	if peak != 2 || len(after.Devices) != 7 {
		t.Fatal("worker bound not enforced")
	}
	for i, d := range after.Devices {
		if visits[d.AssetID] != 1 || !d.LastAssessedAt.Equal(before.Devices[i].LastAssessedAt) || d.LastVerdict != "FAIL" || d.LastAttemptAt.IsZero() {
			t.Errorf("duplicate work or false inventory assessment on %d", i)
		}
	}
}
func TestCoordinatorRechecksAuthorizationAfterRead(t *testing.T) {
	for _, op := range []string{"revoke", "rotate", "rebind", "new-report", "cancel"} {
		t.Run(op, func(t *testing.T) {
			path := deviceFleet(t, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := loadFixture(t, path).Devices[0].LastAssessedAt
			err := runCycle(ctx, path, func(_ context.Context, d EnrolledDevice) (deviceprovider.Assessment, error) {
				updateFixture(t, path, func(st *State) error {
					now := time.Now().UTC()
					switch op {
					case "revoke":
						return st.Revoke(d.AssetID, now)
					case "rotate":
						return st.Rotate(d.AssetID, "fixture-replacement", now)
					case "rebind":
						return st.BindIntegration(d.AssetID, d.ProviderID, "https://replacement.invalid", "MT_AUTH", "MT_USER", "", d.AllowedCIDRs)
					case "cancel":
						cancel()
					case "new-report":
						at = now
						return st.RecordAssessment(d.AssetID, "FAIL", at)
					}
					return nil
				})
				return deviceprovider.Assessment{}, errors.New("old worker failed")
			})
			if op == "cancel" && !errors.Is(err, context.Canceled) || op != "cancel" && err != nil {
				t.Fatal(err)
			}
			st := loadFixture(t, path)
			if d := st.Devices[0]; d.Unavailable || d.LastVerdict != "FAIL" || !d.LastAssessedAt.Equal(at) {
				t.Error("old result committed over newer state")
			}
			for _, j := range st.Jobs {
				if j.Status == "running" {
					t.Error("stranded lease")
				}
			}
		})
	}
}
func TestCoordinatorPersistsRetryAndRecovery(t *testing.T) {
	path := deviceFleet(t, 1)
	calls := 0
	collect := func(_ context.Context, d EnrolledDevice) (deviceprovider.Assessment, error) {
		calls++
		if calls == 1 {
			return deviceprovider.Assessment{}, fmt.Errorf("fixture")
		}
		return inventoryOnly(d), nil
	}
	for range 2 {
		if err := runCycle(t.Context(), path, collect); err != nil {
			t.Fatal(err)
		}
	}
	st := loadFixture(t, path)
	if len(st.Jobs) != 1 || st.Jobs[0].Attempts != 1 || calls != 1 || !st.Devices[0].Unavailable || st.Devices[0].LastVerdict != "FAIL" {
		t.Fatal("retry or prior evidence lost")
	}
	updateFixture(t, path, func(st *State) error { st.Jobs[0].DueAt = time.Now().UTC(); return nil })
	if err := runCycle(t.Context(), path, collect); err != nil {
		t.Fatal(err)
	}
	st = loadFixture(t, path)
	if len(st.Jobs) != 0 || calls != 2 || st.Devices[0].Unavailable || st.Devices[0].LastVerdict != "FAIL" {
		t.Fatal("failed to recover or cleared failing assessment")
	}
}

func TestCoordinatorHostInboxRequiresCurrentBoundSignature(t *testing.T) {
	path := registry(t)
	source := filepath.Join(t.TempDir(), "report.json")
	now := time.Now().UTC()
	enrolled := now.Add(-6 * time.Hour)
	key, err := evidence.GenerateKeyPair("fixture", enrolled)
	if err != nil {
		t.Fatal(err)
	}
	updateFixture(t, path, func(st *State) error {
		if err := st.Enroll("host", netsec.AssetLinuxServer, "lab", "test", "1h", 24*time.Hour, enrolled); err != nil {
			return err
		}
		if err := st.BindIdentity("host", key.Record); err != nil {
			return err
		}
		return st.BindIntegration("host", "lasa-agent", "", "", "", source, nil)
	})
	completed := now.Add(-2 * time.Hour)
	writeSignedHostReport(t, source, "host", "one", "FAIL", completed, key)
	run := func() {
		t.Helper()
		if err := RunCycle(t.Context(), path); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if d := loadFixture(t, path).Devices[0]; d.LastVerdict != "FAIL" || !d.LastAssessedAt.Equal(completed) {
		t.Fatal("scheduled host intake lost signed time or verdict")
	}
	for i := range 3 {
		if i == 1 {
			if err := os.WriteFile(source, unsignedHostReport("host", "forged", now), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if i == 2 {
			other, err := evidence.GenerateKeyPair("other", enrolled)
			if err != nil {
				t.Fatal(err)
			}
			writeSignedHostReport(t, source, "host", "two", "PASS", now, other)
		}
		updateFixture(t, path, func(st *State) error {
			st.Devices[0].LastAttemptAt = time.Time{}
			for i := range st.Jobs {
				st.Jobs[i].DueAt = now
			}
			return nil
		})
		run()
		if d := loadFixture(t, path).Devices[0]; d.LastVerdict != "FAIL" || !d.LastAssessedAt.Equal(completed) || !d.Unavailable {
			t.Error("replayed or unbound report refreshed fleet posture")
		}
	}
	updateFixture(t, path, func(st *State) error { st.Jobs[0].DueAt = now; return nil })
	writeSignedHostReport(t, source, "host", "two", "PASS", now, key)
	run()
	if d := loadFixture(t, path).Devices[0]; d.LastVerdict != "PASS" || !d.LastAssessedAt.Equal(now) || d.Unavailable {
		t.Fatal("fresh report did not recover the host")
	}
}
