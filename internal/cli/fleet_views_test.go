package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestFleetViewsProjectArchivedJobsAndWithholdPrivateDetails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet", "state.json")
	const rawID, canary = "private-device.lab", "fixture-private-note"
	now := time.Now().UTC()
	err := fleet.Update(context.Background(), path, func(s *fleet.State) error {
		if err := s.Enroll(rawID, netsec.AssetRouter, "lab", "fixture-credential", "", 24*time.Hour, now); err != nil {
			return err
		}
		s.History = []fleet.Job{{ID: "archived", UpdatedAt: now, DueAt: now, AssetID: rawID, Kind: "device_assess", Status: "completed", Detail: canary}}
		if err := s.MarkUnavailable(rawID, canary+"\x1b[31m", now); err != nil {
			return err
		}
		s.Drift = append(s.Drift, fleet.DriftEvent{Kind: "report_accepted", At: now, AssetID: rawID, Detail: canary})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"history", "drift", "doctor"} {
		for _, format := range []string{"terminal", "json"} {
			out, _, err := runFleetCLI(t, "fleet", cmd, "--state", path, "--format", format)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, canary) || strings.Contains(out, rawID) || strings.ContainsRune(out, '\x1b') || !strings.Contains(out, "asset-1") {
				t.Errorf("%s %s failed disclosure policy", cmd, format)
			}
			if cmd == "history" && (!strings.Contains(out, "device_assess") || !strings.Contains(out, "report_accepted")) {
				t.Error("history omitted a completed job or signed submission")
			}
			if format == "json" && !json.Valid([]byte(out)) {
				t.Errorf("%s ignored selected JSON format", cmd)
			}
		}
		if _, _, err := runFleetCLI(t, "fleet", cmd, "--state", path, "--format", "html"); err == nil {
			t.Errorf("%s accepted unsupported format", cmd)
		}
	}
	out, _, err := runFleetCLI(t, "fleet", "sync", "--enable", "--state", path)
	if err != nil || strings.Contains(out, "wrote a local") || !strings.Contains(out, "--output") {
		t.Errorf("misleading local export status %q %v", out, err)
	}
}
