package vuln

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkMatchWindowsLargeDB measures MatchWindows against a
// realistically-sized database (2000 advisories, roughly a few years of
// monthly MSRC bundles) -- the real scalability question for once a real
// MSRC feed is actually ingested (not attempted this session; see
// docs/maintainer/windows-completion-ledger.md).
func BenchmarkMatchWindowsLargeDB(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	db := WindowsAdvisoryDB{
		SchemaVersion: WindowsMSRCSchemaVersion,
		Source:        "msrc-csaf",
		UpdatedAt:     now.Add(-1 * time.Hour),
	}
	for i := 0; i < 2000; i++ {
		db.Advisories = append(db.Advisories, WindowsAdvisory{
			ID:         fmt.Sprintf("CVE-2026-%05d", i),
			Product:    "windows",
			FixedBuild: "10.0.22631.9999",
			Severity:   "high",
		})
	}
	host := WindowsHostInventory{OSVersion: "10.0.22631.500", Now: now}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := MatchWindows(host, db)
		if len(report.Vulnerabilities) == 0 {
			b.Fatal("unexpected zero matches")
		}
	}
}
