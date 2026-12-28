package vuln

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestOfflineEnrichmentRejectsSymlinksAndTruncatedSuffixes(t *testing.T) {
	for _, mode := range []string{"link", "oversize", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			raw := `{"cves":["CVE-2026-1234"]}`
			path := filepath.Join(base, "kev.json")
			switch mode {
			case "link":
				path = filepath.Join(base, "target")
			case "oversize":
				raw += strings.Repeat(" ", (16<<20)-len(raw)) + "ambiguous"
			case "duplicate":
				raw = `{"cves":[],"cves":["CVE-2026-1234"]}`
			}
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "link" {
				if err := os.Symlink(path, filepath.Join(base, "kev.json")); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			}
			if cat := LoadThreatIntelCatalog(filepath.Join(base, "db")); cat != nil {
				t.Error("accepted unbounded or ambiguous offline source")
			}
		})
	}
}

func TestEnrichmentPreservesVendorIntelAndExplicitFreshness(t *testing.T) {
	at := time.Now().UTC()
	for _, delta := range []time.Duration{time.Hour, -48 * 24 * time.Hour} {
		s := domain.Snapshot{Started: at, VulnDB: &domain.VulnDBStatus{Available: true, UpdatedAt: at.Add(delta)}, Vulnerabilities: []domain.Vulnerability{{ID: "CVE-2026-1001", Package: "server", InstalledVersion: "1", KnownExploited: true, Severity: "critical"}}}
		EnrichSnapshot(&s, &ThreatIntelCatalog{UpdatedAt: at.Add(delta)})
		v := s.Vulnerabilities[0]
		if !v.KnownExploited || !strings.Contains(strings.Join(v.ContextReasons, " "), "stale_intelligence") {
			t.Error("lost vendor signal or did not disclose stale/future metadata")
		}
	}
	current := ApplicabilityInput{VersionMatched: true, Severity: "critical", EvaluatedAt: at}
	old := current
	old.Intel.IntelUpdatedAt = at.Add(-90 * 24 * time.Hour)
	if AssessApplicabilityAndRPI(old).Score < AssessApplicabilityAndRPI(current).Score {
		t.Error("aged intelligence reduced priority without a mitigation")
	}
}
