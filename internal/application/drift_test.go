package application

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestIncompleteNeverResolves(t *testing.T) {
	old := domain.Snapshot{Host: domain.Host{ID: "h"}, Findings: []domain.Finding{{ID: "a", RuleID: "R", StableSubject: "stable"}}}
	current := domain.Snapshot{Host: old.Host, Complete: false}
	d, e := Diff(old, current)
	if e != nil || len(d.Unknown) != 1 || len(d.Resolved) != 0 {
		t.Fatalf("%+v %v", d, e)
	}
	current.Complete = true
	current.Graph.Nodes = []domain.Node{{ID: "new", StableID: "stable"}}
	current.Evaluations = []domain.Evaluation{{Subject: "new", RuleID: "R", State: domain.NotObserved}}
	d, e = Diff(old, current)
	if e != nil || len(d.Unknown) != 1 || len(d.Resolved) != 0 {
		t.Fatal("complete flag resolved missing evidence")
	}
	current.Observations = []domain.Observation{{ID: "obs", Key: "rule.input", Subject: "new", State: domain.Observed, Collector: "fixture"}}
	current.Coverage = []domain.Coverage{{Collector: "fixture", Complete: true}}
	current.Evaluations[0].Evidence = []string{"obs"}
	d, e = Diff(old, current)
	if e != nil || len(d.Resolved) != 1 {
		t.Fatalf("%+v %v", d, e)
	}
	current.Host.ID = "different"
	if _, e = Diff(old, current); e == nil {
		t.Fatal("unrelated hosts compared")
	}
}

// fileResolution builds a current snapshot in which a file rule was evaluated
// negatively from filesystem evidence, with the given collector coverage.
func fileResolution(filesystemComplete, kernelComplete bool, state domain.State) (domain.Snapshot, domain.Snapshot) {
	old := domain.Snapshot{Host: domain.Host{ID: "h"}, Profile: "standard", Findings: []domain.Finding{{ID: "f1", RuleID: "LASA-008", StableSubject: "stable-file"}}}
	now := domain.Snapshot{Host: old.Host, Profile: "standard", Complete: filesystemComplete && kernelComplete,
		Graph:        domain.Graph{Nodes: []domain.Node{{ID: "file-now", StableID: "stable-file"}}},
		Observations: []domain.Observation{{ID: "o1", Subject: "file-now", Key: "file.write_candidate", Value: "false", State: domain.Observed, Collector: "filesystem"}},
		Evaluations:  []domain.Evaluation{{RuleID: "LASA-008", Subject: "file-now", State: state, Evidence: []string{"o1"}}},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: filesystemComplete},
			{Collector: "kernel", Complete: kernelComplete},
			{Collector: "process", Complete: false},
		}}
	return old, now
}

func TestUnrelatedCollectorGapsDoNotBlockVerifiedResolution(t *testing.T) {
	old, now := fileResolution(true, false, domain.NotObserved)
	d, e := Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("a fix verified by a complete filesystem collector must resolve despite kernel/process gaps: %+v %v", d, e)
	}
}

func TestResolutionRequiresCompleteEvidenceCollectorsAndExplainsUnknowns(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*domain.Snapshot, *domain.Snapshot)
		reason string
	}{
		"evidence collector incomplete": {func(_, now *domain.Snapshot) { now.Coverage[0].Complete = false }, "filesystem collector"},
		"evaluation unknown":            {func(_, now *domain.Snapshot) { now.Evaluations[0].State = domain.Unknown }, "evaluation is unknown"},
		"subject not evaluated":         {func(_, now *domain.Snapshot) { now.Evaluations = nil }, "not evaluated"},
		"profile changed":               {func(old, _ *domain.Snapshot) { old.Profile = "deep" }, "profile changed"},
	} {
		t.Run(name, func(t *testing.T) {
			old, now := fileResolution(true, true, domain.NotObserved)
			tc.mutate(&old, &now)
			d, e := Diff(old, now)
			if e != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
				t.Fatalf("%+v %v", d, e)
			}
			if got := d.UnknownReasons["f1"]; !strings.Contains(got, tc.reason) {
				t.Fatalf("reason %q does not explain %q", got, tc.reason)
			}
		})
	}
}

func TestDerivedEvidenceIsAttributedToItsSourceCollectors(t *testing.T) {
	old, now := fileResolution(true, true, domain.NotObserved)
	now.Observations = append(now.Observations, domain.Observation{ID: "d1", Subject: "file-now", Key: "file.unsafe_parent", State: domain.Observed, Collector: "graph", Derived: true, Evidence: []string{"p1"}},
		domain.Observation{ID: "p1", Subject: "parent", Key: "file.metadata", State: domain.Observed, Collector: "identity"})
	now.Evaluations[0].Evidence = []string{"d1"}
	now.Coverage = append(now.Coverage, domain.Coverage{Collector: "identity", Complete: false})
	d, _ := Diff(old, now)
	if len(d.Resolved) != 0 || !strings.Contains(d.UnknownReasons["f1"], "identity") {
		t.Fatalf("derived evidence must inherit the completeness of its sources: %+v", d)
	}
}

func catalogFindingResolution(status domain.ControlStatus, collectorComplete bool) (domain.Snapshot, domain.Snapshot) {
	old := domain.Snapshot{
		Host:    domain.Host{ID: "h"},
		Profile: "standard",
		Findings: []domain.Finding{{
			ID:            "cf1",
			RuleID:        "LASA-PER-001",
			StableSubject: "control:LASA-PER-001",
		}},
	}
	now := domain.Snapshot{
		Host:    old.Host,
		Profile: "standard",
		Observations: []domain.Observation{{
			ID:        "o-cron",
			Subject:   "h",
			Key:       "file.mode",
			Value:     "0755",
			State:     domain.Observed,
			Collector: "filesystem",
		}},
		ControlResults: []domain.ControlResult{{
			ID:       "LASA-PER-001",
			Status:   status,
			Evidence: []string{"o-cron"},
		}},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: collectorComplete},
			{Collector: "process", Complete: false},
		},
	}
	return old, now
}

func TestDisappearedCatalogFindingResolvesOnlyFromCurrentControlResult(t *testing.T) {
	old, now := catalogFindingResolution(domain.ControlPass, true)
	d, e := Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("a catalog finding must resolve when the current control result is PASS with complete evidence: %+v %v", d, e)
	}

	old, now = catalogFindingResolution(domain.ControlNotApplicable, true)
	d, e = Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("a catalog finding must resolve when the current control result is NOT_APPLICABLE with complete evidence: %+v %v", d, e)
	}
}

func TestCatalogFindingResolutionStaysUnknownWithoutConclusiveEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*domain.Snapshot)
		reason string
	}{
		"control still failing": {func(now *domain.Snapshot) { now.ControlResults[0].Status = domain.ControlFail }, "FAIL"},
		"control unknown":       {func(now *domain.Snapshot) { now.ControlResults[0].Status = domain.ControlUnknown }, "UNKNOWN"},
		"evidence incomplete":   {func(now *domain.Snapshot) { now.Coverage[0].Complete = false }, "filesystem collector"},
		"control missing":       {func(now *domain.Snapshot) { now.ControlResults = nil }, "not evaluated"},
	} {
		t.Run(name, func(t *testing.T) {
			old, now := catalogFindingResolution(domain.ControlPass, true)
			tc.mutate(&now)
			d, e := Diff(old, now)
			if e != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
				t.Fatalf("%+v %v", d, e)
			}
			if got := d.UnknownReasons["cf1"]; !strings.Contains(got, tc.reason) {
				t.Fatalf("reason %q does not explain %q", got, tc.reason)
			}
		})
	}
}

func TestVulnerabilityFindingDoesNotResolveFromAggregatePackageControl(t *testing.T) {
	old := domain.Snapshot{
		Host:    domain.Host{ID: "h"},
		Profile: "standard",
		Findings: []domain.Finding{{
			ID:            "vf1",
			RuleID:        "LASA-PKG-004",
			StableSubject: "package:openssl:1.0:CVE-TEST",
		}},
	}
	now := domain.Snapshot{
		Host:    old.Host,
		Profile: "standard",
		ControlResults: []domain.ControlResult{{
			ID:     "LASA-PKG-004",
			Status: domain.ControlPass,
		}},
		Complete: true,
	}
	d, e := Diff(old, now)
	if e != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
		t.Fatalf("an individual vulnerability finding must not resolve from the aggregate package control: %+v %v", d, e)
	}
}

func vulnerabilityResolution() (domain.Snapshot, domain.Snapshot) {
	old := domain.Snapshot{
		Host:    domain.Host{ID: "h"},
		Profile: "standard",
		Findings: []domain.Finding{{
			ID:            "vf1",
			RuleID:        "LASA-PKG-004",
			RuleVersion:   "1",
			StableSubject: "package:openssl:1.0:CVE-TEST",
		}},
	}
	now := domain.Snapshot{
		Host:    old.Host,
		Profile: "standard",
		Packages: []domain.Package{{
			Name:    "openssl",
			Version: "1.1",
			Manager: "dpkg",
		}},
		Observations: []domain.Observation{{
			ID:        "pkg-count",
			Subject:   "h",
			Key:       "pkg.count",
			Value:     "1",
			State:     domain.Observed,
			Collector: "packages",
		}},
		Coverage: []domain.Coverage{{Collector: "packages", Complete: true}},
		VulnDB: &domain.VulnDBStatus{
			Available:     true,
			DistroCovered: true,
		},
	}
	return old, now
}

func TestVulnerabilityFindingResolvesFromCompletePackageReassessment(t *testing.T) {
	old, now := vulnerabilityResolution()
	d, e := Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("a disappeared package vulnerability must resolve after a complete reassessment that no longer matches it: %+v %v", d, e)
	}

	old, now = vulnerabilityResolution()
	now.Packages[0].Version = "1.0"
	d, e = Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("the same installed version must resolve when a complete advisory match no longer reports the CVE: %+v %v", d, e)
	}

	old, now = vulnerabilityResolution()
	now.Packages = []domain.Package{{Name: "curl", Version: "8.0", Manager: "dpkg"}}
	d, e = Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("a removed package must resolve when package collection completed: %+v %v", d, e)
	}

	old, now = vulnerabilityResolution()
	old.Findings[0].StableSubject = "package:openssl:1:1.0-1:CVE-TEST"
	now.Packages[0].Version = "1:1.1-1"
	d, e = Diff(old, now)
	if e != nil || len(d.Resolved) != 1 || len(d.Unknown) != 0 {
		t.Fatalf("an epoch version must still identify the original package: %+v %v", d, e)
	}
}

func TestVulnerabilityFindingResolutionStaysUnknownWithoutCompleteMatchEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*domain.Snapshot)
		reason string
	}{
		"aggregate pass only": {func(now *domain.Snapshot) {
			now.Packages = nil
			now.Observations = nil
			now.Coverage = nil
			now.VulnDB = nil
			now.ControlResults = []domain.ControlResult{{ID: "LASA-PKG-004", Status: domain.ControlPass}}
		}, "vulnerability"},
		"database missing": {func(now *domain.Snapshot) { now.VulnDB = nil }, "database"},
		"database stale":   {func(now *domain.Snapshot) { now.VulnDB.Stale = true }, "stale"},
		"database partial": {func(now *domain.Snapshot) { now.VulnDB.Partial = true }, "partial"},
		"distro uncovered": {func(now *domain.Snapshot) { now.VulnDB.DistroCovered = false }, "distribution"},
		"packages incomplete": {func(now *domain.Snapshot) {
			now.Coverage[0].Complete = false
		}, "packages"},
		"package inventory empty": {func(now *domain.Snapshot) { now.Packages = nil }, "packages"},
		"match still present": {func(now *domain.Snapshot) {
			now.Vulnerabilities = []domain.Vulnerability{{ID: "CVE-TEST", Package: "openssl", InstalledVersion: "1.0"}}
		}, "still"},
	} {
		t.Run(name, func(t *testing.T) {
			old, now := vulnerabilityResolution()
			tc.mutate(&now)
			d, e := Diff(old, now)
			if e != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
				t.Fatalf("%+v %v", d, e)
			}
			if got := d.UnknownReasons["vf1"]; !strings.Contains(strings.ToLower(got), tc.reason) {
				t.Fatalf("reason %q does not explain %q", got, tc.reason)
			}
		})
	}
}

func TestDiffCategoriesAreNeverNull(t *testing.T) {
	d, e := Diff(domain.Snapshot{Host: domain.Host{ID: "h"}}, domain.Snapshot{Host: domain.Host{ID: "h"}})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(d)
	if bytes.Contains(raw, []byte("null")) {
		t.Fatalf("empty diff categories must serialize as []: %s", raw)
	}
}
