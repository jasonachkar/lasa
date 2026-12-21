package vuln

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkMatchMacOSLargeDB measures MatchMacOS against a realistically-sized
// 2000-advisory Apple security-release database.
func BenchmarkMatchMacOSLargeDB(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	db := AppleAdvisoryDB{
		SchemaVersion: AppleAdvisorySchemaVersion,
		Source:        "apple-security-releases",
		UpdatedAt:     now.Add(-1 * time.Hour),
	}
	for i := 0; i < 2000; i++ {
		db.Advisories = append(db.Advisories, AppleAdvisory{
			ID:           fmt.Sprintf("CVE-2026-%05d", i),
			Product:      "macOS",
			Train:        "15",
			FixedVersion: "15.9.1",
			Severity:     "high",
		})
	}
	host := MacOSHostInventory{
		ProductVersion: "15.3.1",
		BuildVersion:   "24D70",
		Arch:           "arm64",
		Now:            now,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := MatchMacOS(host, db)
		if len(report.Vulnerabilities) == 0 {
			b.Fatal("unexpected zero matches")
		}
	}
}
