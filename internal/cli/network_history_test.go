package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestDiscoveryHistoryIsOptInPrivateAndBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	state := filepath.Join(dir, "observations.json")
	received := time.Now().UTC().Truncate(time.Second)
	n := discovery.Neighbor{Address: "192.0.2.99", Interface: "finance-fixture", MAC: "02:03:04:05:06:07"}
	run := func(at time.Time, neighbors []discovery.Neighbor, wantErr bool, args ...string) report.NetworkExport {
		t.Helper()
		cmd := networkCommandWithDiscovery(func(context.Context) (discovery.Snapshot, error) {
			return discovery.Snapshot{CollectedAt: at, Neighbors: neighbors}, nil
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"discover", "--format", "json"}, args...))
		cmd.SilenceUsage = true
		err := cmd.Execute()
		if (err != nil) != wantErr {
			t.Fatalf("unexpected discovery status %v", err)
		}
		var r report.NetworkExport
		if !wantErr {
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	first := []discovery.Neighbor{n}
	run(received, first, false)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("default discovery wrote state")
	}
	opts := []string{"--history-dir", dir}
	run(received, first, false, opts...)
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{n.Address, n.MAC, n.Interface, "020304050607"} {
		if bytes.Contains(raw, []byte(canary)) {
			t.Error("history retained raw identifiers")
		}
	}
	second := run(received.Add(time.Minute), nil, false, opts...)
	if len(second.Assets) != 2 {
		t.Fatal("missing neighbor disappeared from history")
	}
	for _, a := range second.Assets {
		if a.EvidenceSource == "passive_neighbor" && (!a.Stale || a.AssessmentCapable || !a.LastObserved.Equal(received)) {
			t.Error("prior observation was refreshed or authorized")
		}
	}
	third := run(received.Add(2*time.Minute), first, false, opts...)
	if len(third.Assets) != 2 {
		t.Fatal("device duplicated on return")
	}
	for _, a := range third.Assets {
		if a.EvidenceSource == "passive_neighbor" && (!a.FirstObserved.Equal(received) || a.Stale) {
			t.Error("lost first observation or stayed stale")
		}
	}
	run(received, first, true, opts...)
	if len(run(received.Add(31*24*time.Hour), nil, false, opts...).Assets) != 1 {
		t.Error("retention not applied")
	}
	if err := os.WriteFile(state, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	run(received, nil, true, opts...)
	if data, _ := os.ReadFile(state); string(data) != "bad" {
		t.Error("overwrote corrupt history")
	}
}

func TestPersistDiscoveryBlocksExportsInsideHistorySubtree(t *testing.T) {
	base := t.TempDir()
	histDir := filepath.Join(base, "history")
	if err := os.MkdirAll(histDir, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(histDir, alias); err != nil {
		t.Fatal(err)
	}
	for _, badOut := range []string{
		filepath.Join(histDir, "out.json"),
		filepath.Join(histDir, "sub", "deep", "out.json"),
		histDir,
		filepath.Join(alias, "sub", "out.json"),
	} {
		if _, err := persistDiscovery(t.Context(), histDir, badOut, netsec.Environment{}); err == nil {
			t.Errorf("expected persistDiscovery to reject output %q inside history directory subtree", badOut)
		}
	}
}
