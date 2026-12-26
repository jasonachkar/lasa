package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/storage"
)

func registry(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "fleet", "state.json")
}

func TestFleetConcurrentUpdatesAndInterruptedWrite(t *testing.T) {
	path := registry(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const n = 20
	done := make(chan error, n)
	for i := range n {
		go func() {
			done <- Update(ctx, path, func(s *State) error {
				return s.Enroll(fmt.Sprintf("device-%02d", i), netsec.AssetLinuxServer, "lab", "fixture", "24h", time.Hour, time.Now().UTC())
			})
		}()
	}
	for range n {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	s, err := Load(path)
	if err != nil || len(s.Devices) != n {
		t.Fatalf("lost concurrent update %d/%d %v", len(s.Devices), n, err)
	}
	interrupted := errors.New("interruption")
	if err = Update(ctx, path, func(st *State) error { st.Devices = nil; return interrupted }); !errors.Is(err, interrupted) {
		t.Errorf("interruption lost %v", err)
	}
	if err = Update(ctx, path, func(st *State) error { st.Devices = nil; cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("committed cancelled update %v", err)
	}
	check, err := Load(path)
	if err != nil || len(check.Devices) != n || !s.UpdatedAt.Equal(check.UpdatedAt) {
		t.Fatal("uncommitted state visible", err)
	}
}

func TestFleetRejectsStaleAndInvalidWrites(t *testing.T) {
	path := registry(t)
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Enroll("host:lab", netsec.AssetLinuxServer, "lab", "fixture", "24h", time.Hour, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = Save(path, s); err != nil {
		t.Fatal(err)
	}
	old, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	current, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = current.Revoke("host:lab", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = Save(path, current); err != nil {
		t.Fatal(err)
	}
	if err = Save(path, old); err == nil {
		t.Error("stale writer resurrected revoked enrollment")
	}
	check, err := Load(path)
	if err != nil || len(check.Devices) != 1 || check.Devices[0].Status != "revoked" {
		t.Fatal("revocation was lost", err)
	}
	check.Devices = append(check.Devices, check.Devices[0])
	if err = Save(path, check); err == nil {
		t.Error("duplicate devices persisted")
	}
}

func TestFleetPrivateAtomicState(t *testing.T) {
	path := registry(t)
	if err := Save(path, State{Schema: StateSchema}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	} // DACL assertions live in storage.
	p, err := os.Stat(path)
	if err != nil || p.Mode().Perm() != 0600 {
		t.Fatal("fleet registry not private", err)
	}
	if err = os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err == nil {
		t.Error("read group-accessible registry")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(filepath.Dir(path), "other")
	if err = os.WriteFile(canary, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(canary, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	v, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = Save(path, v); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(canary)
	if err != nil || !bytes.Equal(b, []byte("untouched")) {
		t.Fatal("predictable temporary path followed a link", err)
	}
	for _, link := range []string{filepath.Join(filepath.Dir(path), "alias"), filepath.Join(filepath.Dir(path), "dir", "state.json")} {
		target, alias := path, link
		if filepath.Base(alias) == "state.json" {
			target, alias = filepath.Dir(path), filepath.Dir(link)
		}
		if err = os.Symlink(target, alias); err != nil {
			t.Fatal(err)
		}
		if _, err = Load(link); err == nil {
			t.Error("accepted symlinked registry", link)
		}
		if err = Save(link, v); err == nil {
			t.Error("wrote symlinked registry", link)
		}
	}
}

func TestRejectMalformedFleetRegistry(t *testing.T) {
	path := registry(t)
	dir, err := storage.OpenState(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, bad := range [][]byte{
		[]byte(`{"schema":"lasa.fleet.state/v1","schema":"lasa.fleet.state/v1"}`),
		[]byte(`{"schema":"lasa.fleet.state/v1","credential":"fixture"}`),
		[]byte(`{"schema":"lasa.fleet.state/v1","devices":[{"status":"enrolled"}]}`),
		[]byte(`{"schema":"lasa.fleet.state/v1"`),
		append([]byte(`{"schema":"lasa.fleet.state/v1","updated_at":"2026-07-01T12:00:00Z"}`), bytes.Repeat([]byte(" "), 16<<20)...),
	} {
		if err = dir.AtomicFile(filepath.Base(path), bad); err != nil {
			t.Fatal(err)
		}
		if _, err = Load(path); err == nil {
			t.Errorf("accepted malformed fleet state of length %d", len(bad))
		}
		if err = Save(path, State{Schema: StateSchema}); err == nil {
			t.Error("discarded invalid registry")
		}
	}
}
