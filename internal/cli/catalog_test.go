package cli

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCatalogPlatformAndAliasSelections(t *testing.T) {
	for _, tc := range []struct {
		os, id, want string
		count        int
	}{
		{"linux", "LASA-SSH-017", "LASA-SSH-009", 1}, {"linux", "lasa-svc-007", "LASA-SVC-012", 2},
		{"macos", "LASA-MACOS-BOOT-010", "LASA-MACOS-BOOT-010", 1}, {"windows", "LASA-SSH-009", "", 0},
	} {
		var out bytes.Buffer
		cmd := controlsCommand()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"list", "--os", tc.os, "--id", tc.id, "--format", "json"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Count    int
			Controls []struct {
				ID, Platform, Predicate string
				LegacyIDs               []string `json:"legacy_ids"`
			}
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Count != tc.count || len(got.Controls) != tc.count || got.Controls == nil {
			t.Fatalf("%s/%s count %d", tc.os, tc.id, got.Count)
		}
		if tc.count != 0 {
			c := got.Controls[0]
			if c.ID != tc.want || c.Platform == "" || c.Predicate == "" {
				t.Fatalf("unexpected selection %+v", c)
			}
			if tc.os == "linux" && len(c.LegacyIDs) == 0 {
				t.Error("missing legacy identifiers")
			}
		}
	}
}

func TestControlsSummarySeparatesDeclaredImplementedAndApplicableCounts(t *testing.T) {
	var out bytes.Buffer
	cmd := controlsCommand()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"summary", "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var got struct {
		TotalOriginal int `json:"total_original_rules"`
		Declared      int `json:"declared"`
		Implemented   int `json:"implemented"`
		Tested        int `json:"tested"`
		Applicable    struct {
			Linux   int `json:"linux"`
			Windows int `json:"windows"`
			MacOS   int `json:"macos"`
		} `json:"applicable_host"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.TotalOriginal != 2821 || got.Declared != 2821 || got.Implemented != 2821 {
		t.Fatalf("declared/implemented counts = %+v", got)
	}
	if got.Tested <= 0 || got.Tested > got.Implemented {
		t.Fatalf("tested count must be a positive subset of implemented controls: %+v", got)
	}
	if got.Applicable.Linux != 935 || got.Applicable.Windows != 1058 || got.Applicable.MacOS != 762 {
		t.Fatalf("applicable host counts = %+v", got.Applicable)
	}
}
