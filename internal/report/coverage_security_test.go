package report

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func validTestSnapshot() domain.Snapshot {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "rep1")
	fileID := domain.Hash("file", "/etc/sudoers")
	procID := domain.Hash("proc", "100")
	sockID := domain.Hash("sock", "80")

	o1 := domain.Fact(fileID, "file.write_candidate", "true", "fs", "filesystem", domain.Observed, now)
	o2 := domain.Fact(procID, "network.potential", "true", "net", "network", domain.Unknown, now)
	o2.Derived = true
	o3 := domain.Fact(procID, "isolation.seccomp", "0", "proc", "process", domain.NotObserved, now)

	return domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScanID:         "scan-1234567890",
		ScannerVersion: "0.7.0",
		Profile:        "deep",
		Started:        now.Add(-5 * time.Second),
		Completed:      now,
		Complete:       true,
		Host: domain.Host{
			ID:           hostID,
			OS:           "linux",
			Architecture: "amd64",
			Distribution: "Ubuntu 24.04",
			Kernel:       "6.8.0",
		},
		Platform: &domain.PlatformInfo{
			Environment:    "native",
			DistroID:       "ubuntu",
			DistroVersion:  "24.04",
			PackageManager: "dpkg",
			Limitations:    []string{"offline scan only"},
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Version: "1", Attempted: 10, Successful: 10, Complete: true},
			{Collector: "network", Version: "1", Attempted: 5, Successful: 5, Complete: true},
		},
		Files: []domain.File{
			{ID: fileID, Path: "/etc/sudoers", Kind: "sudoers", Mode: 0o104666, UID: 0, GID: 100, ReadOnly: domain.Observed},
		},
		Processes: []domain.Process{
			{ID: procID, PID: 100, Name: "webd", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}, Seccomp: 0, NoNewPrivs: 0},
		},
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.1", Arch: "amd64", Manager: "dpkg", Distro: "ubuntu"},
			{Name: "openssl", Version: "3.0.0", Arch: "amd64", Manager: "dpkg"},
			{Name: "bash", Version: "5.2", Manager: "rpm"},
			{Name: "busybox", Version: "1.36", Manager: "apk"},
			{Name: "glibc", Version: "2.39", Manager: "pacman"},
			{Name: "custom", Version: "1.0", Manager: "custom"},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-1001", Package: "openssl", InstalledVersion: "3.0.1", FixedVersion: "3.0.2", Distro: "ubuntu", Ecosystem: "Ubuntu", Severity: "critical", AdvisorySource: "osv", Summary: "Critical vuln"},
		},
		VulnDB: &domain.VulnDBStatus{
			Available:     true,
			DistroCovered: true,
			AgeHours:      2,
			AdvisoryCount: 500,
			Source:        "osv",
		},
		Observations: []domain.Observation{o1, o2, o3},
		Diagnostics: []domain.Diagnostic{
			{Code: "NOT_PRESENT", Component: "ssh", Target: "/etc/ssh/sshd_config"},
			{Code: "CUSTOM_GAP_CODE", Component: "audit", Target: "/etc/audit", Remediation: "Run as root"},
		},
		Graph: domain.Graph{
			Nodes: []domain.Node{
				{ID: hostID, Kind: "host", Label: "host"},
				{ID: fileID, Kind: "file", Label: "/etc/sudoers"},
				{ID: procID, Kind: "process", Label: "webd"},
				{ID: sockID, Kind: "socket", Label: "tcp 0.0.0.0:80"},
			},
			Edges: []domain.Edge{
				{From: procID, To: sockID, Type: "LISTENS_ON", Evidence: []string{o1.ID}},
				{From: procID, To: fileID, Type: "canWrite", Evidence: []string{o2.ID}},
			},
		},
		ControlResults: []domain.ControlResult{
			{
				ID: "LASA-KRN-001", Domain: "kernel", Title: "ASLR", Status: domain.ControlPass, Severity: "high", Mandatory: true,
				ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: "r1", ResourceName: "sysctl\x07", Actual: "Bearer secret_token_1234567890abcd", Reason: "ok"}},
			},
			{ID: "LASA-SSH-001", Domain: "ssh", Title: "SSH root", Status: domain.ControlFail, Severity: "high", Mandatory: true, Actual: "yes"},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:          "general",
			AutoDetected:      true,
			Verdict:           domain.VerdictFail,
			VerdictReason:     "1 mandatory failed",
			TotalControls:     2,
			MandatoryControls: 2,
			Passed:            1,
			Failed:            1,
			DomainSummary: []domain.DomainSummary{
				{Domain: "kernel", Total: 1, Passed: 1},
				{Domain: "ssh", Total: 1, Failed: 1},
				{Domain: "audit", Total: 1, Unknown: 1},
				{Domain: "wsl", Total: 1, NotApplicable: 1},
			},
			AssuranceMetrics: &domain.AssuranceMetrics{
				CompletenessPercent:  100,
				PrivilegeScope:       "host_root",
				VulnDBFresh:          true,
				UnassessedNamespaces: 1,
			},
		},
		Findings: []domain.Finding{
			{
				ID:                "aaaaaaaaaaaaaaaa1111111111111111",
				RuleID:            "LASA-001",
				RuleVersion:       "1",
				Title:             "Writable sudoers",
				Description:       "Sudoers file is writable",
				Subject:           fileID,
				Subjects:          []string{fileID},
				StableSubject:     "file:/etc/sudoers",
				Severity:          "critical",
				Confidence:        "high",
				Exposure:          domain.Local,
				Evidence:          []string{o1.ID, o2.ID, o3.ID},
				Prerequisites:     []string{"Local shell access"},
				Warnings:          []string{"Common caveat", "Unique caveat"},
				Remediation:       "chmod 0440 /etc/sudoers",
				Priority:          90,
				ScoreVersion:      "v1",
				Suppressed:        true,
				SuppressionReason: "accepted in lab",
				Coverage:          []string{"filesystem"},
				Factors: []domain.Factor{
					{Name: "severity", Contribution: 40, Reason: "critical"},
					{Name: "mitigation", Contribution: -5, Reason: "readonly mount"},
				},
				Path: domain.AttackPath{
					ID:              "p1",
					Entities:        []string{fileID, procID},
					Evidence:        []string{o1.ID},
					ConditionalStep: "Local user edits sudoers",
					PotentialImpact: "Full root escalation",
					Edges: []domain.Edge{
						{From: procID, To: fileID, Type: "canWrite", Evidence: []string{o2.ID}},
					},
				},
			},
			{
				ID:            "bbbbbbbbbbbbbbbb2222222222222222",
				RuleID:        "LASA-002",
				RuleVersion:   "1",
				Title:         "Informational process check",
				Description:   "Process info",
				Subject:       procID,
				Subjects:      []string{procID},
				StableSubject: "proc:webd",
				Severity:      "informational",
				Confidence:    "medium",
				Exposure:      domain.Potential,
				Evidence:      []string{o2.ID},
				Warnings:      []string{"Common caveat"},
				Remediation:   "Harden process",
				Priority:      20,
				Path: domain.AttackPath{
					ID:              "p2",
					Entities:        []string{procID},
					ConditionalStep: "Exposed service",
					PotentialImpact: "Process info",
				},
			},
		},
	}
}

func TestRenderAllFormatsAndDecodeSecurityValidation(t *testing.T) {
	s := validTestSnapshot()
	for _, format := range []string{"json", "terminal", "html", "sarif", "cyclonedx", "secureobs"} {
		out, err := Render(s, format)
		if err != nil || len(out) == 0 {
			t.Fatalf("Render(%q) failed: len=%d err=%v", format, len(out), err)
		}
	}
	if _, err := Render(s, "xml"); err == nil {
		t.Fatalf("unsupported format must fail")
	}

	// Valid round-trip Decode
	raw, err := Render(s, "json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(raw); err != nil {
		t.Fatalf("Decode valid snapshot failed: %v", err)
	}

	// Decode rejection tests for every security invariant.
	if _, err := Decode(make([]byte, MaxInput+1)); err == nil {
		t.Fatalf("oversized Decode must fail")
	}
	if _, err := Decode([]byte(`{"unknown_field": 1}`)); err == nil {
		t.Fatalf("unknown JSON member must fail")
	}

	mutateAndFail := func(name string, mutate func(*domain.Snapshot)) {
		t.Helper()
		cp := validTestSnapshot()
		mutate(&cp)
		b, mErr := json.Marshal(cp)
		if mErr != nil {
			t.Fatalf("%s marshal: %v", name, mErr)
		}
		if _, err := Decode(b); err == nil {
			t.Fatalf("Decode(%s) expected rejection", name)
		}
	}

	mutateAndFail("bad_schema", func(s *domain.Snapshot) { s.Schema = "wrong" })
	mutateAndFail("dup_node", func(s *domain.Snapshot) { s.Graph.Nodes = append(s.Graph.Nodes, s.Graph.Nodes[0]) })
	mutateAndFail("bad_ctrl_status", func(s *domain.Snapshot) { s.ControlResults[0].Status = "BOGUS" })
	mutateAndFail("bad_verdict", func(s *domain.Snapshot) { s.Assessment.Verdict = "MAYBE" })
	mutateAndFail("complete_with_incomplete_cov", func(s *domain.Snapshot) { s.Complete = true; s.Coverage[0].Complete = false })
	mutateAndFail("dup_obs", func(s *domain.Snapshot) { s.Observations = append(s.Observations, s.Observations[0]) })
	mutateAndFail("bad_obs_state", func(s *domain.Snapshot) { s.Observations[0].State = "invalid" })
	mutateAndFail("obs_missing_ev", func(s *domain.Snapshot) { s.Observations[0].Evidence = []string{"nonexistent"} })
	mutateAndFail("bad_priority", func(s *domain.Snapshot) { s.Findings[0].Priority = 150 })
	mutateAndFail("bad_severity", func(s *domain.Snapshot) { s.Findings[0].Severity = "extreme" })
	mutateAndFail("bad_confidence", func(s *domain.Snapshot) { s.Findings[0].Confidence = "guess" })
	mutateAndFail("bad_exposure", func(s *domain.Snapshot) { s.Findings[0].Exposure = "internet" })
	mutateAndFail("unknown_affected_subj", func(s *domain.Snapshot) { s.Findings[0].Subjects = []string{"missing"} })
	mutateAndFail("unknown_path_entity", func(s *domain.Snapshot) { s.Findings[0].Path.Entities = []string{"missing"} })
	mutateAndFail("finding_missing_ev", func(s *domain.Snapshot) { s.Findings[0].Evidence = []string{"missing"} })
	mutateAndFail("edge_unknown_endpoint", func(s *domain.Snapshot) { s.Graph.Edges[0].To = "missing" })
	mutateAndFail("edge_missing_prov", func(s *domain.Snapshot) { s.Graph.Edges[0].Evidence = nil })
	mutateAndFail("edge_missing_ev", func(s *domain.Snapshot) { s.Graph.Edges[0].Evidence = []string{"missing"} })
}

func TestSecureObsAndCycloneDXEdgeCases(t *testing.T) {
	// ValidateSecureObsExport error branches
	if err := ValidateSecureObsExport(SecureObsHostExport{Schema: "bad"}); err == nil {
		t.Fatalf("bad schema must fail")
	}
	if err := ValidateSecureObsExport(SecureObsHostExport{Schema: SecureObsExportSchema}); err == nil {
		t.Fatalf("missing required ids must fail")
	}
	if err := ValidateSecureObsExport(SecureObsHostExport{
		Schema: SecureObsExportSchema, HostID: "h", ScanID: "s", OS: "linux",
		GraphSummary: SecureObsGraphSummary{Edges: []domain.Edge{{From: "a", To: "b"}}},
	}); err == nil {
		t.Fatalf("dangling edge must fail")
	}
	if _, err := RenderSecureObsJSON(domain.Snapshot{}); err == nil {
		t.Fatalf("empty snapshot RenderSecureObsJSON must fail")
	}

	// Graph edge >2048 truncation + redaction + control char stripping
	s := validTestSnapshot()
	for i := 0; i < 2055; i++ {
		s.Graph.Edges = append(s.Graph.Edges, domain.Edge{
			From:     s.Graph.Nodes[0].ID,
			To:       s.Graph.Nodes[1].ID,
			Type:     fmt.Sprintf("edge_%d", i),
			Evidence: []string{s.Observations[0].ID},
		})
	}
	exp := BuildSecureObsExport(s)
	if !exp.GraphSummary.Truncated || len(exp.GraphSummary.Edges) != 2048 {
		t.Fatalf("expected truncated 2048 edges, got truncated=%v len=%d", exp.GraphSummary.Truncated, len(exp.GraphSummary.Edges))
	}
	if strings.Contains(exp.Controls[0].ResourceOutcomes[0].Actual, "secret_token") {
		t.Fatalf("expected Bearer token to be redacted")
	}
	if strings.Contains(exp.Controls[0].ResourceOutcomes[0].ResourceName, "\x07") {
		t.Fatalf("expected control char stripped")
	}

	// CycloneDX with zero Completed timestamp
	s.Completed = time.Time{}
	cdx, err := RenderCycloneDX(s)
	if err != nil || !strings.Contains(string(cdx), "pkg:alpm/arch/glibc@2.39") || !strings.Contains(string(cdx), "pkg:generic/custom@1.0") {
		t.Fatalf("unexpected CycloneDX output: err=%v", err)
	}
}

func TestTerminalTextDiffAssessmentAndAttackPathBranches(t *testing.T) {
	s := validTestSnapshot()
	// Add 4 listening sockets to process to exercise ">3 listeners" truncation in present.go
	for i := 0; i < 4; i++ {
		sid := fmt.Sprintf("extra-sock-%d", i)
		s.Graph.Nodes = append(s.Graph.Nodes, domain.Node{ID: sid, Kind: "socket", Label: fmt.Sprintf("tcp 0.0.0.0:%d", 8080+i)})
		s.Graph.Edges = append(s.Graph.Edges, domain.Edge{From: s.Processes[0].ID, To: sid, Type: "LISTENS_ON", Evidence: []string{s.Observations[0].ID}})
	}

	// RenderTerminal across styles: color ANSI256 + LightBackground, plain, verbose, ASCII
	for _, opts := range []TerminalOptions{
		{Width: 100, Color: true, ANSI256: true, LightBackground: true, Compact: false},
		{Width: 60, Plain: true, Compact: false},
		{Width: 80, Color: true, TrueColor: true, ASCII: true, Compact: true, MinimumSeverity: "high", Limit: 1},
	} {
		if out := RenderTerminal(s, opts); len(out) == 0 {
			t.Fatalf("RenderTerminal returned empty for %+v", opts)
		}
	}

	// RenderExplanation: full + minimal/empty observations/factors/conditions/impact/plain
	if out := RenderExplanation(s, s.Findings[0], s.Observations, []domain.Evaluation{{State: domain.Observed, Reason: "matched"}}, TerminalOptions{Width: 90, Color: true, Plain: true}); len(out) == 0 {
		t.Fatalf("RenderExplanation plain returned empty")
	}
	minimalFinding := domain.Finding{
		ID: "min1", RuleID: "R1", RuleVersion: "1", Title: "Minimal", Subject: "unknown-subj",
		Severity: "low", Confidence: "low", Exposure: domain.UnknownExposure,
		Path: domain.AttackPath{EntryConditions: []string{"Entry cond"}},
	}
	if out := RenderExplanation(s, minimalFinding, nil, nil, TerminalOptions{Width: 70, Color: true}); !strings.Contains(string(out), "No individual scoring factors") {
		t.Fatalf("expected empty factors message")
	}
	minimalFinding.Path.EntryConditions = nil
	if out := RenderExplanation(s, minimalFinding, nil, nil, TerminalOptions{Width: 70}); !strings.Contains(string(out), "no specific prerequisites") {
		t.Fatalf("expected missing prerequisites fallback")
	}

	// RenderText across all title badges, plain mode, narrow table, copyable/non-copyable items, empty section.
	sections := []TerminalSection{
		{Title: "Empty"},
		{
			Title: "Table",
			Table: &TerminalTable{
				Headers:   []string{"Command", "Status", "Description"},
				StatusCol: 1,
				Rows: [][]string{
					{"very-long-command-identifier-name", "PASS", "All checks succeeded cleanly"},
					{"warn-cmd", "WARN", "Partial coverage"},
					{"fail-cmd", "FAIL", "Action needed"},
					{"info-cmd", "INFO", "Informational"},
					{"custom-cmd", "CUSTOM", "Custom status"},
				},
			},
		},
		{
			Title: "",
			Items: []TerminalItem{
				{Title: "lasa scan --profile deep", Copyable: true},
				{Title: "A very long item title that wraps across multiple lines in narrow mode", Status: "HIGH", Detail: "Detailed explanation line"},
				{Title: "Second item", Status: "LOW", Detail: "Second detail"},
			},
		},
	}
	for _, title := range []string{"Command failed", "Update complete", "Interrupted"} {
		out := RenderText(title, "desc", sections, TerminalOptions{Width: 50, Color: true, Plain: title == "Interrupted"})
		if len(out) == 0 {
			t.Fatalf("RenderText(%q) empty", title)
		}
	}

	// RenderDiff: empty + >20 findings truncation across all severities
	if out := RenderDiff(s, s, DiffView{}, TerminalOptions{Width: 90}); !strings.Contains(string(out), "Neither scan recorded any findings") {
		t.Fatalf("empty RenderDiff missing expected message: %s", string(out))
	}
	var many []domain.Finding
	sevs := []string{"critical", "high", "medium", "low", "informational"}
	for i := 0; i < 22; i++ {
		many = append(many, domain.Finding{
			ID: fmt.Sprintf("f-%02d-12345678", i), RuleID: "R", Title: "T", Subject: s.Host.ID,
			Severity: sevs[i%len(sevs)], Priority: 50,
		})
	}
	diffOut := RenderDiff(s, s, DiffView{
		New:     many,
		Unknown: many[:1],
		UnknownReasons: map[string]string{
			many[0].ID: "collector skipped",
		},
	}, TerminalOptions{Width: 100, Color: true})
	if !strings.Contains(string(diffOut), "omitted") {
		t.Fatalf("expected >20 omission note in RenderDiff")
	}

	// renderAssessmentPanels across all Verdict & VulnDB states + >12 attention controls + Plain mode
	th := newTheme(TerminalOptions{Width: 90, Color: true})
	thPlain := newTheme(TerminalOptions{Width: 90, Plain: true})
	sPass := validTestSnapshot()
	sPass.Assessment.Verdict = domain.VerdictPass
	sPass.Vulnerabilities = nil
	if panels := thPlain.renderAssessmentPanels(sPass); len(panels) == 0 {
		t.Fatalf("expected assessment panels for VerdictPass")
	}
	sInc := validTestSnapshot()
	sInc.Assessment.Verdict = domain.VerdictInconclusive
	for i := 0; i < 14; i++ {
		sInc.ControlResults = append(sInc.ControlResults, domain.ControlResult{
			ID: fmt.Sprintf("LASA-T-%03d", i), Domain: "kernel", Title: "Ctrl", Status: domain.ControlFail, Severity: "high", Mandatory: true,
		})
	}
	for _, db := range []*domain.VulnDBStatus{
		{Available: false, Reason: "not downloaded"},
		{Available: true, Stale: true, AgeHours: 200, AdvisoryCount: 10},
		{Available: true, DistroCovered: false, Reason: "unsupported distro"},
	} {
		sInc.VulnDB = db
		panels := th.renderAssessmentPanels(sInc)
		if len(panels) == 0 {
			t.Fatalf("expected panels for db=%+v", db)
		}
	}

	// Attack path edge cases: disconnected edges (>12 truncation + deduced), deep connected graph (>12 truncation + depth limit), unlabeled/missing nodes, >4 deduced & >4 unknown facts, empty conditional step, narrow width (<82).
	var disconnEdges []domain.Edge
	for i := 0; i < 14; i++ {
		disconnEdges = append(disconnEdges, domain.Edge{
			From: fmt.Sprintf("x%d", i), To: fmt.Sprintf("y%d", i), Type: "rel", Evidence: []string{s.Observations[1].ID},
		})
	}
	var manyDeduced []domain.Observation
	var evIDs []string
	for i := 0; i < 6; i++ {
		o := domain.Fact("subj", fmt.Sprintf("k%d", i), "v", "src", "c", domain.Observed, time.Unix(0, 0))
		o.Derived = true
		manyDeduced = append(manyDeduced, o)
		evIDs = append(evIDs, o.ID)
	}
	apSnap := domain.Snapshot{
		Observations: append(s.Observations, manyDeduced...),
		Graph: domain.Graph{
			Nodes: []domain.Node{{ID: "unlabeled-node"}},
			Edges: disconnEdges,
		},
	}
	apFinding := domain.Finding{
		ID:       "ap1",
		Subject:  "unlabeled-node",
		Evidence: append([]string{"missing-obs"}, evIDs...),
		Warnings: []string{"w1", "w2", "w3", "w4", "w5"},
		Path:     domain.AttackPath{Edges: disconnEdges},
	}
	if out := RenderAttackPath(apSnap, apFinding, TerminalOptions{Width: 60, Color: true}); !strings.Contains(string(out), "additional graph relationships omitted") {
		t.Fatalf("expected disconnected truncation note in RenderAttackPath")
	}
	// Connected chain hitting maxGraphDepth and maxGraphEdgesDisplay + empty edge type + cycle
	var connEdges []domain.Edge
	connEdges = append(connEdges,
		domain.Edge{From: "n0", To: "n1", Type: "", Evidence: []string{s.Observations[0].ID}},
		domain.Edge{From: "n1", To: "n2", Type: "step2", Evidence: []string{s.Observations[0].ID}},
		domain.Edge{From: "n2", To: "n3", Type: "step3", Evidence: []string{s.Observations[0].ID}},
		domain.Edge{From: "n3", To: "n0", Type: "back", Evidence: []string{s.Observations[0].ID}},
	)
	for i := 0; i < 12; i++ {
		connEdges = append(connEdges, domain.Edge{From: "n0", To: fmt.Sprintf("leaf%d", i), Type: "branch", Evidence: []string{s.Observations[0].ID}})
	}
	connSnap := domain.Snapshot{
		Observations: s.Observations,
		Graph: domain.Graph{
			Nodes: []domain.Node{{ID: "n0", Label: "root"}, {ID: "n1", Label: "one"}, {ID: "n2", Label: "two"}, {ID: "n3", Label: "three"}},
			Edges: connEdges,
		},
	}
	if out := RenderAttackPath(connSnap, domain.Finding{ID: "c1", Subject: "n0"}, TerminalOptions{Width: 90, Plain: true}); !strings.Contains(string(out), "omitted") {
		t.Fatalf("expected connected truncation note")
	}

	// Theme helper coverage: ruleLine(0), sectionHeader narrow/plain, severityBadge compact+full across all severities.
	thColor := newTheme(TerminalOptions{Width: 30, Color: true, TrueColor: true})
	if thColor.ruleLine(0) != "" {
		t.Fatalf("ruleLine(0) must be empty")
	}
	_ = thColor.sectionHeader("Very Long Section Header Title", "long right note")
	_ = thPlain.sectionHeader("Plain Header Without Note", "")
	_ = thPlain.sectionHeader("A very very long plain header title that exceeds thirty columns easily", "and a note")
	for _, sev := range []string{"critical", "high", "medium", "low", "informational"} {
		_ = thColor.severityBadge(sev, true)
		_ = thColor.severityBadge(sev, false)
	}

	// size.go helper coverage: jsonName & isEmptyValue across all reflect kinds.
	type sample struct {
		unexported string
		Ignored    string `json:"-"`
		Default    string
	}
	sm := sample{unexported: "x"}
	_ = sm.unexported
	st := reflect.TypeOf(sm)
	if _, _, ok := jsonName(st.Field(0)); ok {
		t.Fatalf("unexported field should be ignored")
	}
	if _, _, ok := jsonName(st.Field(1)); ok {
		t.Fatalf("json:'-' field should be ignored")
	}
	if name, _, ok := jsonName(st.Field(2)); !ok || name != "Default" {
		t.Fatalf("unnamed json tag should use field name")
	}
	if !isEmptyValue(reflect.ValueOf(false)) || !isEmptyValue(reflect.ValueOf(0)) || !isEmptyValue(reflect.ValueOf(uint(0))) || !isEmptyValue(reflect.ValueOf(0.0)) || isEmptyValue(reflect.ValueOf(struct{}{})) {
		t.Fatalf("isEmptyValue mismatch")
	}
	if n, err := Size(s); err != nil || n <= 0 {
		t.Fatalf("Size failed: n=%d err=%v", n, err)
	}
}
