package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/update"
	"github.com/jasonachkar/lasa/internal/vuln"
	"github.com/spf13/cobra"
)

func writeSnapshotFixture(t *testing.T, path string, s domain.Snapshot) {
	t.Helper()
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sampleSnapshotForCLI(hostID string, withFinding bool) domain.Snapshot {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	s := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScanID:         "scan-cli-0001",
		ScannerVersion: domain.Version,
		Profile:        "standard",
		Started:        now,
		Completed:      now,
		Complete:       true,
		Host:           domain.Host{ID: hostID, BootID: "boot-1", OS: "linux", Architecture: "amd64"},
		Files: []domain.File{
			{ID: "f1", Path: "/etc/sudoers.d/open", Mode: 0o100666, Kind: "sudoers"},
		},
		Graph: domain.Graph{
			Nodes: []domain.Node{{ID: "f1", Kind: "file", Label: "/etc/sudoers.d/open"}},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:                 "server",
			PolicyFingerprint:        "fp-abc123",
			PolicyFingerprintVersion: "v1",
			Verdict:                  domain.VerdictFail,
			Failed:                   1,
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-FS-004", Status: domain.ControlFail, Domain: "filesystem", Title: "Writable binary"},
		},
		Observations: []domain.Observation{
			{ID: "obs-1", Subject: "f1", Key: "file.mode", Value: "0666", State: domain.Observed, Collector: "filesystem", Source: "/etc/sudoers.d/open"},
		},
		Evaluations: []domain.Evaluation{
			{RuleID: "LASA-009", Subject: "f1", State: domain.Observed, Reason: "world writable"},
		},
	}
	if withFinding {
		s.Findings = []domain.Finding{
			{
				ID:          "aabbccdd11223344",
				RuleID:      "LASA-009",
				RuleVersion: "1",
				Title:       "Writable sudoers drop-in",
				Severity:    "high",
				Confidence:  "high",
				Exposure:    "local",
				Priority:    85,
				Subject:     "f1",
				Evidence:    []string{"obs-1"},
				Remediation: "chmod 0440",
			},
		}
	}
	return s
}

func execCLI(t *testing.T, args []string, stdin string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := New(&out, &errOut)
	if stdin != "" {
		cmd.SetIn(strings.NewReader(stdin))
	}
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestKeysAndEvidenceCLILifecycle(t *testing.T) {
	tmp := t.TempDir()
	keyDir := filepath.Join(tmp, "signing-key")
	trustDir := filepath.Join(tmp, "trust-store")
	pubPath := filepath.Join(tmp, "pub.json")

	// 1. keys init
	out, _, err := execCLI(t, []string{"keys", "init", "--dir", keyDir, "--comment", "ci-test"}, "")
	if err != nil {
		t.Fatalf("keys init failed: %v", err)
	}
	var pubRec evidence.PublicKeyRecord
	if err := json.Unmarshal([]byte(out), &pubRec); err != nil || pubRec.KeyID == "" {
		t.Fatalf("unexpected keys init output: %q err=%v", out, err)
	}
	// Duplicate init without --force fails
	if _, _, err := execCLI(t, []string{"keys", "init", "--dir", keyDir}, ""); err == nil {
		t.Fatal("expected duplicate keys init without --force to fail")
	}
	// Rotation with --force succeeds
	out, _, err = execCLI(t, []string{"keys", "init", "--dir", keyDir, "--force", "--comment", "rotated"}, "")
	if err != nil {
		t.Fatalf("keys init --force failed: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &pubRec); err != nil {
		t.Fatal(err)
	}
	// Invalid empty dir
	if _, _, err := execCLI(t, []string{"keys", "init", "--dir", "   "}, ""); err == nil {
		t.Fatal("expected blank --dir error")
	}

	// 2. keys export-public
	if _, _, err := execCLI(t, []string{"keys", "export-public", "--dir", keyDir, "--output", pubPath}, ""); err != nil {
		t.Fatalf("keys export-public failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"keys", "export-public", "--dir", filepath.Join(tmp, "missing")}, ""); err == nil {
		t.Fatal("expected export-public on missing dir to fail")
	}

	// 3. keys trust & keys list
	if _, _, err := execCLI(t, []string{"keys", "trust", "--dir", trustDir, "--public-key", pubPath}, ""); err != nil {
		t.Fatalf("keys trust failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"keys", "trust", "--dir", trustDir, "--public-key", filepath.Join(tmp, "nope.json")}, ""); err == nil {
		t.Fatal("expected keys trust on missing pubkey to fail")
	}
	listOut, _, err := execCLI(t, []string{"keys", "list", "--dir", trustDir}, "")
	if err != nil || !strings.Contains(listOut, pubRec.KeyID) {
		t.Fatalf("keys list failed: err=%v out=%s", err, listOut)
	}
	if _, _, err := execCLI(t, []string{"keys", "list", "--dir", "   "}, ""); err == nil {
		t.Fatal("expected keys list blank dir error")
	}

	// 4. Attach signed snapshot manifest & verify via `evidence verify` with --trusted-key and --trust-store-dir
	snap := sampleSnapshotForCLI("host-sign", true)
	if err := attachSignedSnapshotManifest(nil, keyDir); err == nil {
		t.Fatal("expected nil snapshot error")
	}
	if err := attachSignedSnapshotManifest(&snap, filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("expected missing keyDir error")
	}
	if err := attachSignedSnapshotManifest(&snap, keyDir); err != nil {
		t.Fatalf("attachSignedSnapshotManifest failed: %v", err)
	}
	if snap.EvidenceManifest == nil || len(snap.EvidenceManifest.EvidenceEnvelope) == 0 {
		t.Fatal("expected populated EvidenceManifest")
	}
	envPath := filepath.Join(tmp, "manifest-envelope.json")
	if err := os.WriteFile(envPath, snap.EvidenceManifest.EvidenceEnvelope, 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify against --trusted-key
	vOut, _, err := execCLI(t, []string{
		"evidence", "verify",
		"--input", envPath,
		"--trusted-key", pubPath,
		"--payload-type", evidence.PayloadSnapshotManifest,
	}, "")
	if err != nil || !strings.Contains(vOut, `"trusted": true`) {
		t.Fatalf("evidence verify --trusted-key failed: err=%v out=%s", err, vOut)
	}
	// Verify against --trust-store-dir
	vOut2, _, err := execCLI(t, []string{
		"evidence", "verify",
		"--input", envPath,
		"--trust-store-dir", trustDir,
		"--payload-type", evidence.PayloadSnapshotManifest,
	}, "")
	if err != nil || !strings.Contains(vOut2, `"trusted": true`) {
		t.Fatalf("evidence verify --trust-store-dir failed: err=%v out=%s", err, vOut2)
	}

	// Missing --payload-type on envelope fails
	if _, _, err := execCLI(t, []string{"evidence", "verify", "--input", envPath, "--trusted-key", pubPath, "--payload-type", ""}, ""); err == nil {
		t.Fatal("expected empty --payload-type error")
	}
	// Neither --trusted-key nor --trust-store-dir fails
	if _, _, err := execCLI(t, []string{"evidence", "verify", "--input", envPath}, ""); err == nil {
		t.Fatal("expected missing trust source error")
	}
	// Unsupported schema file fails
	badSchema := filepath.Join(tmp, "other.json")
	_ = os.WriteFile(badSchema, []byte(`{"schema":"unknown/v9"}`), 0o600)
	if _, _, err := execCLI(t, []string{"evidence", "verify", "--input", badSchema, "--trusted-key", pubPath}, ""); err == nil {
		t.Fatal("expected unsupported schema error")
	}
	// Journal verification path (unsigned journal -> EVIDENCE_UNTRUSTED)
	jPath := filepath.Join(tmp, "journal.json")
	_ = os.WriteFile(jPath, []byte(`{"schema":"lasa.remediation-journal/v1","attempts":[]}`), 0o600)
	if _, _, err := execCLI(t, []string{"evidence", "verify", "--input", jPath, "--trusted-key", pubPath}, ""); err == nil {
		t.Fatal("expected unsigned journal to fail trust verification")
	}

	// 5. Revoke key and confirm trust store rejects previously valid envelope!
	revOut, _, err := execCLI(t, []string{"keys", "revoke", "--dir", trustDir, "--key-id", pubRec.KeyID}, "")
	if err != nil || !strings.Contains(revOut, `"revoked":true`) {
		t.Fatalf("keys revoke failed: err=%v out=%s", err, revOut)
	}
	if _, _, err := execCLI(t, []string{
		"evidence", "verify",
		"--input", envPath,
		"--trust-store-dir", trustDir,
		"--payload-type", evidence.PayloadSnapshotManifest,
	}, ""); err == nil {
		t.Fatal("expected revoked key to fail evidence verify")
	}
	if _, _, err := execCLI(t, []string{"keys", "revoke", "--dir", trustDir, "--key-id", "ed25519:nonexistent"}, ""); err == nil {
		t.Fatal("expected revoking unknown key to fail")
	}

	// absKeyDir & peekJSONSchema helpers
	if got, err := absKeyDir("~/lasa-keys-test"); err != nil || !filepath.IsAbs(got) {
		t.Fatalf("absKeyDir ~/ failed: got=%q err=%v", got, err)
	}
	if _, err := peekJSONSchema([]byte("{bad")); err == nil {
		t.Fatal("expected peekJSONSchema invalid JSON error")
	}
	if _, err := peekJSONSchema([]byte(`{}`)); err == nil {
		t.Fatal("expected peekJSONSchema missing schema error")
	}
}

func TestManControlsErrorsAndCoreCommands(t *testing.T) {
	// 1. __man and roff escaping
	manOut, _, err := execCLI(t, []string{"__man"}, "")
	if err != nil || !strings.Contains(manOut, ".TH LASA 1") || !strings.Contains(manOut, ".SH GLOBAL FLAGS") {
		t.Fatalf("__man failed: err=%v len=%d", err, len(manOut))
	}
	escaped := roff(".leading\n'quote\na-b\\c")
	if !strings.Contains(escaped, `\&.leading`) || !strings.Contains(escaped, `\&'quote`) || !strings.Contains(escaped, `a\-b\ec`) {
		t.Fatalf("unexpected roff escaping: %q", escaped)
	}

	// 2. controls list (plain, json with filters, invalid format, and interactive PTY)
	if out, _, err := execCLI(t, []string{"controls", "list"}, ""); err != nil || !strings.Contains(out, "LASA-") {
		t.Fatalf("controls list plain failed: err=%v", err)
	}
	if out, _, err := execCLI(t, []string{"controls", "list", "--domain", "kernel", "--baseline", "server", "--format", "json"}, ""); err != nil || !strings.Contains(out, `"lasa.controls/v1"`) {
		t.Fatalf("controls list json failed: err=%v out=%s", err, out)
	}
	if _, _, err := execCLI(t, []string{"controls", "list", "--format", "xml"}, ""); err == nil {
		t.Fatal("expected controls list invalid format error")
	}
	captureTerminal(t, func(cmd *cobra.Command) {
		cmd.SetArgs([]string{"controls", "list", "--domain", "ssh"})
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("interactive controls list failed: %v", err)
		}
	})

	// 3. ExitError, ExitCode, WriteError, WriteCommandError, renderFailure
	if (&ExitError{Code: 3}).Error() != "exit status 3" {
		t.Fatal("ExitError nil Err mismatch")
	}
	if (&ExitError{Code: 2, Err: errors.New("boom")}).Error() != "boom" {
		t.Fatal("ExitError non-nil Err mismatch")
	}
	if ExitCode(nil) != 0 || ExitCode(&ExitError{Code: 4}) != 4 || ExitCode(context.Canceled) != 130 || ExitCode(errors.New("x")) != 2 {
		t.Fatal("ExitCode mismatch")
	}
	var errBuf bytes.Buffer
	WriteError(&errBuf, &ExitError{Code: 1}, false)
	if errBuf.Len() != 0 {
		t.Fatal("silent ExitError must not print")
	}
	WriteError(&errBuf, errors.New("plain-json-err"), true)
	if !strings.Contains(errBuf.String(), "plain-json-err") {
		t.Fatalf("WriteError json missing message: %s", errBuf.String())
	}
	errBuf.Reset()
	WriteError(&errBuf, failure("CONFIG_INVALID", "validate", "--flag", errors.New("bad")), false)
	if !strings.Contains(errBuf.String(), "hint:") {
		t.Fatalf("WriteError text missing hint: %s", errBuf.String())
	}
	if !strings.Contains(renderFailure("html", report.ErrExportLimit).Error(), "RESOURCE_LIMIT") {
		t.Fatal("expected RESOURCE_LIMIT for ErrExportLimit")
	}
	if !strings.Contains(renderFailure("html", errors.New("other")).Error(), "RENDER_FAILED") {
		t.Fatal("expected RENDER_FAILED for generic render error")
	}
	// WriteCommandError on interactive PTY (canceled, cli diagnostic, generic error, silent exit)
	captureTerminal(t, func(cmd *cobra.Command) {
		WriteCommandError(cmd, &ExitError{Code: 1})
		WriteCommandError(cmd, context.Canceled)
		WriteCommandError(cmd, failure("CONFIG_INVALID", "check", "--x", errors.New("bad")))
		WriteCommandError(cmd, errors.New("raw failure"))
	})

	// 4. Persistent flag errors & version non-interactive
	if _, _, err := execCLI(t, []string{"--diagnostics-format", "yaml", "version"}, ""); err == nil {
		t.Fatal("expected invalid diagnostics-format error")
	}
	if _, _, err := execCLI(t, []string{"--color", "neon", "version"}, ""); err == nil {
		t.Fatal("expected invalid color error")
	}
	if out, _, err := execCLI(t, []string{"version"}, ""); err != nil || !strings.Contains(out, domain.Version) {
		t.Fatalf("version failed: err=%v out=%s", err, out)
	}

	// 5. rules list/validate/predicates, explain, diff, report, scan, daemon edge cases
	tmp := t.TempDir()
	snapA := filepath.Join(tmp, "a.json")
	snapB := filepath.Join(tmp, "b.json")
	snapOtherHost := filepath.Join(tmp, "other.json")
	writeSnapshotFixture(t, snapA, sampleSnapshotForCLI("h1", false))
	writeSnapshotFixture(t, snapB, sampleSnapshotForCLI("h1", true))
	writeSnapshotFixture(t, snapOtherHost, sampleSnapshotForCLI("h2", true))

	if _, _, err := execCLI(t, []string{"rules", "list", "--format", "json"}, ""); err != nil {
		t.Fatalf("rules list json: %v", err)
	}
	if _, _, err := execCLI(t, []string{"rules", "list", "--format", "bad"}, ""); err == nil {
		t.Fatal("expected rules list bad format error")
	}
	if _, _, err := execCLI(t, []string{"rules", "predicates", "--format", "json"}, ""); err != nil {
		t.Fatalf("rules predicates json: %v", err)
	}
	if _, _, err := execCLI(t, []string{"rules", "predicates", "--format", "bad"}, ""); err == nil {
		t.Fatal("expected rules predicates bad format error")
	}
	// Duplicate builtin rule ID rejected by loadRules
	dupRule := filepath.Join(tmp, "dup.yaml")
	_ = os.WriteFile(dupRule, []byte("schema: lasa.rules/v1\nrules:\n  - id: LASA-009\n    version: \"1\"\n    title: dup\n    category: filesystem\n    severity: high\n    confidence: high\n    subject: file\n    conditions:\n      - key: file.mode\n        op: equals\n        value: \"0666\"\n"), 0o600)
	if _, err := loadRules(dupRule); err == nil {
		t.Fatal("expected duplicate builtin ID error")
	}
	if _, err := loadRules(filepath.Join(tmp, "no-such.yaml")); err == nil {
		t.Fatal("expected missing custom rules error")
	}
	badRule := filepath.Join(tmp, "bad.yaml")
	_ = os.WriteFile(badRule, []byte("not: [valid"), 0o600)
	if _, err := loadRules(badRule); err == nil {
		t.Fatal("expected invalid YAML rule error")
	}

	// explain edge cases (json, invalid format, stdin, missing short/long, ambiguous)
	rawB, _ := os.ReadFile(snapB)
	if out, _, err := execCLI(t, []string{"explain", "aabbccdd", "--report", "-", "--format", "json"}, string(rawB)); err != nil || !strings.Contains(out, `"lasa.explanation/v1"`) {
		t.Fatalf("explain stdin json failed: err=%v out=%s", err, out)
	}
	if _, _, err := execCLI(t, []string{"explain", "aabbccdd", "--report", snapB, "--format", "xml"}, ""); err == nil {
		t.Fatal("expected explain bad format error")
	}
	if _, _, err := execCLI(t, []string{"explain", "abc", "--report", snapB}, ""); err == nil {
		t.Fatal("expected explain short missing prefix error")
	}
	if _, _, err := execCLI(t, []string{"explain", "ffffff11", "--report", snapB}, ""); err == nil {
		t.Fatal("expected explain long missing prefix error")
	}
	ambSnap := sampleSnapshotForCLI("h1", true)
	ambSnap.Findings = append(ambSnap.Findings, domain.Finding{ID: "aabbccdd99999999", RuleID: "LASA-009", Severity: "high"})
	if _, err := findFinding(ambSnap, "aabbcc", "mem"); err == nil || !strings.Contains(err.Error(), "FINDING_AMBIGUOUS") {
		t.Fatalf("expected FINDING_AMBIGUOUS, got %v", err)
	}

	// diff edge cases (terminal, fail-on-new exit 1, bad format, bad sev, double stdin, incompatible hosts)
	if out, _, err := execCLI(t, []string{"diff", snapA, snapB, "--format", "terminal", "--fail-on-new", "high"}, ""); ExitCode(err) != 1 || out == "" {
		t.Fatalf("expected diff --fail-on-new high exit 1, got err=%v", err)
	}
	if _, _, err := execCLI(t, []string{"diff", snapA, snapB, "--format", "xml"}, ""); err == nil {
		t.Fatal("expected diff bad format")
	}
	if _, _, err := execCLI(t, []string{"diff", snapA, snapB, "--fail-on-new", "bogus"}, ""); err == nil {
		t.Fatal("expected diff bad severity")
	}
	if _, _, err := execCLI(t, []string{"diff", "-", "-"}, ""); err == nil {
		t.Fatal("expected diff double stdin error")
	}
	if _, _, err := execCLI(t, []string{"diff", snapA, snapOtherHost}, ""); err == nil {
		t.Fatal("expected diff incompatible hosts error")
	}

	// scan validation & offline-root with signing-key-dir + all profile override flags
	offRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(offRoot, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(offRoot, "etc", "os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644)
	scanKeyDir := filepath.Join(tmp, "scan-key")
	if _, _, err := execCLI(t, []string{"keys", "init", "--dir", scanKeyDir}, ""); err != nil {
		t.Fatal(err)
	}
	scanOut := filepath.Join(tmp, "signed-scan.json")
	if _, _, err := execCLI(t, []string{
		"scan",
		"--offline-root", offRoot,
		"--profile", "standard",
		"--timeout", "10s",
		"--workers", "2",
		"--max-processes", "128",
		"--max-fds", "64",
		"--max-files", "256",
		"--max-depth", "2",
		"--roots", offRoot,
		"--baseline", "general",
		"--vuln-db", filepath.Join(tmp, "missing-vulndb.json"),
		"--integrity-baseline", "",
		"--format", "json",
		"--output", scanOut,
		"--signing-key-dir", scanKeyDir,
	}, ""); err != nil {
		t.Fatalf("signed offline scan failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"scan", "--format", "bad"}, ""); err == nil {
		t.Fatal("expected scan bad format")
	}
	if _, _, err := execCLI(t, []string{"scan", "--fail-on", "bogus"}, ""); err == nil {
		t.Fatal("expected scan bad fail-on")
	}
	if _, _, err := execCLI(t, []string{"scan", "--interactive", "--format", "json"}, ""); err == nil {
		t.Fatal("expected interactive format rejection")
	}
	if _, _, err := execCLI(t, []string{"scan", "--interactive", "--output", filepath.Join(tmp, "x")}, ""); err == nil {
		t.Fatal("expected interactive output rejection")
	}
	if _, _, err := execCLI(t, []string{"scan", "--interactive", "--plain"}, ""); err == nil {
		t.Fatal("expected interactive plain rejection")
	}
	if _, _, err := execCLI(t, []string{"scan", "--interactive"}, ""); err == nil {
		t.Fatal("expected interactive non-TTY rejection")
	}
	if _, _, err := execCLI(t, []string{"scan", "--suppressions", filepath.Join(tmp, "missing-supp.json")}, ""); err == nil {
		t.Fatal("expected missing suppressions error")
	}

	// daemon with pre-cancelled context exits cleanly/deterministically
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	var dOut, dErr bytes.Buffer
	dCmd := New(&dOut, &dErr)
	dCmd.SetArgs([]string{"daemon", "--offline-root", offRoot, "--state-dir", filepath.Join(tmp, "state"), "--interval", "1s", "--retention", "2"})
	_ = dCmd.ExecuteContext(cctx)
}

func TestUpdatePolicyRemediateDoctorDBAndTerminalHelpers(t *testing.T) {
	tmp := t.TempDir()
	snapPath := filepath.Join(tmp, "snap.json")
	snapCleanPath := filepath.Join(tmp, "snap-clean.json")
	writeSnapshotFixture(t, snapPath, sampleSnapshotForCLI("h1", true))
	cleanSnap := sampleSnapshotForCLI("h1", false)
	cleanSnap.Files = nil
	cleanSnap.Graph = domain.Graph{}
	cleanSnap.Observations = nil
	cleanSnap.Evaluations = nil
	cleanSnap.ControlResults = nil
	cleanSnap.Assessment.Verdict = domain.VerdictPass
	cleanSnap.Assessment.Failed = 0
	writeSnapshotFixture(t, snapCleanPath, cleanSnap)

	// --- Update CLI paths ---
	origFactory := updateServiceFactory
	t.Cleanup(func() { updateServiceFactory = origFactory })

	if _, _, err := execCLI(t, []string{"update", "--format", "xml"}, ""); err == nil {
		t.Fatal("expected update bad format error")
	}
	if _, _, err := execCLI(t, []string{"update", "--check", "--dry-run"}, ""); err == nil {
		t.Fatal("expected update --check --dry-run conflict")
	}

	// Up-to-date check & apply
	makeUpToDate := func(statusHeld bool) *update.Service {
		policyOut := "lasa:\n  Installed: 0.3.0\n  Candidate: 0.3.0\n"
		holdOut := ""
		if statusHeld {
			policyOut = "lasa:\n  Installed: 0.2.0\n  Candidate: 0.3.0\n"
			holdOut = "lasa\n"
		}
		r := &cliFakeRunner{
			paths: map[string]string{
				"dpkg-query": "/usr/bin/dpkg-query",
				"apt-mark":   "/usr/bin/apt-mark",
				"apt-cache":  "/usr/bin/apt-cache",
				"apt-get":    "/usr/bin/apt-get",
			},
			responses: map[string]update.CommandResult{
				"dpkg-query -S /usr/bin/lasa":                            {Stdout: "lasa: /usr/bin/lasa\n"},
				"apt-mark showhold lasa":                                 {Stdout: holdOut},
				"apt-cache policy lasa":                                  {Stdout: policyOut},
				"/usr/bin/apt-get update -o APT::Update::Error-Mode=any": {},
			},
		}
		return &update.Service{
			Env: update.Env{
				GOOS: "linux", GOARCH: "amd64", EUID: 0, Version: "0.3.0",
				HomeDir:      tmp,
				Executable:   func() (string, error) { return "/usr/bin/lasa", nil },
				EvalSymlinks: func(p string) (string, error) { return p, nil },
				ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
				Stat:         func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
				Runner:       r,
			},
		}
	}
	updateServiceFactory = func(string) *update.Service { return makeUpToDate(false) }
	if _, _, err := execCLI(t, []string{"update"}, ""); err != nil {
		t.Fatalf("update when up-to-date failed: %v", err)
	}
	updateServiceFactory = func(string) *update.Service { return makeUpToDate(true) }
	if _, _, err := execCLI(t, []string{"update"}, ""); err == nil {
		t.Fatal("expected UPDATE_UNAVAILABLE when package is held")
	}

	// Render helpers & promptConfirm & checkExitError & updateSummaryLine & nonEmptyStr
	richCheck := update.CheckResult{
		Status:           update.StatusUpdateAvailable,
		UpdateAvailable:  true,
		CurrentVersion:   "0.2.0",
		AvailableVersion: "0.3.0",
		Source:           "https://lasa.secureobs.com/apt",
		MetadataCached:   true,
		ReleaseSummary:   "Security update",
		ReleaseNotesURL:  "https://lasa.secureobs.com/releases/0.3.0",
		Detail:           "new version ready",
		Warnings:         []string{"another install found"},
		PlannedCommands:  []string{"apt-get install --only-upgrade -y lasa"},
		NextStep:         "run lasa update --yes",
		Installation:     update.Installation{Method: update.MethodAPT, OS: "linux", Arch: "amd64", ResolvedPath: "/usr/bin/lasa"},
	}
	richApply := update.ApplyResult{
		PreviousVersion:  "0.2.0",
		InstalledVersion: "0.3.0",
		Method:           update.MethodAPT,
		Verified:         true,
		Detail:           "upgraded",
		DaemonNotice:     "restart lasa daemon",
	}
	var outBuf bytes.Buffer
	dummy := New(&outBuf, &outBuf)
	_ = renderUpdateCheck(dummy, richCheck, "terminal")
	_ = renderUpdateDryRun(dummy, richCheck, "json")
	_ = renderUpdateDryRun(dummy, richCheck, "terminal")
	_ = renderUpdateApply(dummy, richCheck, richApply, "json")
	_ = renderUpdateApply(dummy, richCheck, richApply, "terminal")
	captureTerminal(t, func(cmd *cobra.Command) {
		_ = renderUpdateCheck(cmd, richCheck, "terminal")
		_ = renderUpdateDryRun(cmd, richCheck, "terminal")
		_ = renderUpdateApply(cmd, richCheck, richApply, "terminal")
	})
	if checkExitError(update.CheckResult{Status: update.StatusError}) == nil {
		t.Fatal("expected checkExitError non-nil for StatusError")
	}
	if updateSummaryLine(update.CheckResult{Status: update.StatusUpToDate}) != "up_to_date" ||
		updateSummaryLine(update.CheckResult{Detail: "custom"}) != "custom" {
		t.Fatal("unexpected updateSummaryLine")
	}
	if nonEmptyStr("", "fallback") != "fallback" || nonEmptyStr("val", "fallback") != "val" {
		t.Fatal("unexpected nonEmptyStr")
	}
	for _, st := range []update.Status{update.StatusUpToDate, update.StatusUpdateAvailable, update.StatusHeld, update.StatusError} {
		if updateStatusBadge(st) == "" {
			t.Fatalf("empty badge for %s", st)
		}
	}
	dummy.SetIn(strings.NewReader("yes\n"))
	if ok, err := promptConfirm(dummy, "Proceed? "); err != nil || !ok {
		t.Fatalf("promptConfirm yes failed: ok=%v err=%v", ok, err)
	}
	dummy.SetIn(strings.NewReader("n\n"))
	if ok, err := promptConfirm(dummy, "Proceed? "); err != nil || ok {
		t.Fatalf("promptConfirm no failed: ok=%v err=%v", ok, err)
	}
	dummy.SetIn(strings.NewReader(""))
	if _, err := promptConfirm(dummy, "Proceed? "); err == nil {
		t.Fatal("promptConfirm EOF should error")
	}

	// --- Remediate CLI paths ---
	if _, _, err := execCLI(t, []string{"remediate"}, ""); err == nil {
		t.Fatal("expected remediate without --input error")
	}
	if _, _, err := execCLI(t, []string{"remediate", "--input", snapPath, "--format", "xml"}, ""); err == nil {
		t.Fatal("expected remediate invalid format error")
	}
	if out, _, err := execCLI(t, []string{"remediate", "simulate", "--input", snapCleanPath, "--format", "terminal"}, ""); err != nil || !strings.Contains(out, "No failed controls") {
		t.Fatalf("remediate simulate clean failed: err=%v out=%s", err, out)
	}
	planOut := filepath.Join(tmp, "plan.json")
	if _, _, err := execCLI(t, []string{"remediate", "plan", "--input", snapPath, "--output", planOut}, ""); err != nil {
		t.Fatalf("remediate plan failed: %v", err)
	}
	// Verify flag conflict matrix
	verifyBadFlagSets := [][]string{
		{"remediate", "verify", "--plan", planOut, "--control", "LASA-FS-004", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--action", "A1", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--journal", "j.json", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--require-authenticated", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--plan", planOut, "--journal", "j.json", "--require-authenticated", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--attempt", "att1", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--trusted-key", "k.json", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--min-assurance", "authenticated", "--before", snapPath, "--after", snapCleanPath},
		{"remediate", "verify", "--recovery-dir", tmp, "--before", snapPath, "--after", snapCleanPath},
	}
	for _, args := range verifyBadFlagSets {
		if _, _, err := execCLI(t, args, ""); err == nil {
			t.Errorf("expected flag validation error for %v", args)
		}
	}
	// Historical verify (all failed controls + single control)
	if _, _, err := execCLI(t, []string{"remediate", "verify", "--before", snapPath, "--after", snapCleanPath}, ""); err != nil {
		t.Fatalf("remediate verify historical failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"remediate", "verify", "--before", snapPath, "--after", snapCleanPath, "--control", "LASA-FS-004"}, ""); err != nil {
		t.Fatalf("remediate verify --control failed: %v", err)
	}
	// Rollback on missing bundle
	if _, _, err := execCLI(t, []string{"remediate", "rollback", "--bundle", filepath.Join(tmp, "missing-bundle.json")}, ""); err == nil {
		t.Fatal("expected rollback missing bundle error")
	}
	// reportApplyOutcome & summarizeRecoveryArtifacts
	if err := reportApplyOutcome(func([]byte) error { return errors.New("disk full") }, []remediation.ExecutionRecord{{State: "mutation_verified", RollbackBundle: "/b", JournalPath: "/j"}}, nil, "p.json", "out.json", tmp); err == nil || !strings.Contains(err.Error(), "SUCCEEDED on disk") {
		t.Fatalf("expected mutated-on-disk write error, got %v", err)
	}
	if err := reportApplyOutcome(func([]byte) error { return errors.New("disk full") }, nil, errors.New("apply err"), "p.json", "out.json", tmp); err == nil || !strings.Contains(err.Error(), "recovery_dir=") {
		t.Fatalf("expected combined apply+write error, got %v", err)
	}
	if got := summarizeRecoveryArtifacts(nil, ""); got != "(none)" {
		t.Fatalf("expected (none), got %q", got)
	}

	// --- Policy CLI paths ---
	polPass := filepath.Join(tmp, "pass.yaml")
	_ = os.WriteFile(polPass, []byte("schema: lasa.policy/v1\nname: pass-pol\nrules:\n  - id: P1\n    title: no criticals\n    type: no_findings_at_or_above\n    expected: critical\n"), 0o600)
	polFail := filepath.Join(tmp, "fail.yaml")
	_ = os.WriteFile(polFail, []byte("schema: lasa.policy/v1\nname: fail-pol\nrules:\n  - id: P2\n    title: no highs\n    type: no_findings_at_or_above\n    expected: high\n"), 0o600)
	if _, _, err := execCLI(t, []string{"policy", "check", "--policy", polPass, "--input", snapPath, "--format", "bad"}, ""); err == nil {
		t.Fatal("expected policy bad format error")
	}
	if _, _, err := execCLI(t, []string{"policy", "check", "--policy", filepath.Join(tmp, "missing.yaml"), "--input", snapPath}, ""); err == nil {
		t.Fatal("expected missing policy error")
	}
	if _, _, err := execCLI(t, []string{"policy", "check", "--policy", polPass, "--input", snapPath, "--format", "terminal"}, ""); err != nil {
		t.Fatalf("policy check terminal pass failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"policy", "check", "--policy", polFail, "--input", snapPath, "--format", "json"}, ""); ExitCode(err) != 4 {
		t.Fatalf("expected policy check fail exit 4, got %v", err)
	}

	// --- Doctor, DB, Progress, Terminal helpers ---
	if _, _, err := execCLI(t, []string{"doctor", "--format", "xml"}, ""); err == nil {
		t.Fatal("expected doctor bad format")
	}
	if out, _, err := execCLI(t, []string{"doctor", "--format", "json"}, ""); err != nil || !strings.Contains(out, `"lasa.doctor/v1"`) {
		t.Fatalf("doctor json failed: err=%v", err)
	}
	if doctorStatus(DoctorCheck{Diagnostic: &domain.Diagnostic{Code: "HOST_UNSUPPORTED"}}) != "UNSUPPORTED" ||
		doctorStatus(DoctorCheck{State: domain.Observed}) != "PASS" ||
		doctorStatus(DoctorCheck{State: domain.NotObserved}) != "FAIL" ||
		doctorStatus(DoctorCheck{State: domain.NotApplicable}) != "UNSUPPORTED" ||
		doctorStatus(DoctorCheck{State: domain.Unknown}) != "UNAVAILABLE" {
		t.Fatal("unexpected doctorStatus values")
	}
	if n, _ := classifyEnvironment("5.15.0-microsoft-standard-WSL2", false, false, false); !strings.HasPrefix(n, "WSL2") {
		t.Fatalf("expected WSL2, got %q", n)
	}
	if n, _ := classifyEnvironment("4.4.0-gvisor", false, false, false); !strings.Contains(n, "gVisor") {
		t.Fatalf("expected gVisor, got %q", n)
	}
	if n, _ := classifyEnvironment("6.8.0", false, true, false); n != "container" {
		t.Fatalf("expected container, got %q", n)
	}
	if n, _ := classifyEnvironment("6.8.0", false, false, false); n != "native Linux host" {
		t.Fatalf("expected native Linux host, got %q", n)
	}
	if !strings.Contains(doctorImpact(DoctorCheck{Required: true}), "scans cannot run") ||
		!strings.Contains(doctorImpact(DoctorCheck{Name: "ebpf_btf"}), "sensor") ||
		!strings.Contains(doctorImpact(DoctorCheck{Name: "mount_visibility"}), "mount") ||
		!strings.Contains(doctorImpact(DoctorCheck{Name: "other"}), "optional") {
		t.Fatal("unexpected doctorImpact values")
	}

	// db status & db update validation
	if _, _, err := execCLI(t, []string{"db", "status", "--format", "xml"}, ""); err == nil {
		t.Fatal("expected db status bad format")
	}
	if _, _, err := execCLI(t, []string{"db", "status", "--input", filepath.Join(tmp, "absent-db.json"), "--format", "json"}, ""); err != nil {
		t.Fatalf("db status absent json failed: %v", err)
	}
	if _, _, err := execCLI(t, []string{"db", "status", "--input", filepath.Join(tmp, "absent-db.json"), "--trusted-pubkey", "not-hex"}, ""); err != nil {
		t.Fatalf("db status bad pubkey terminal failed: %v", err)
	}
	// Valid local advisory DB status (both json & terminal)
	dbFile := filepath.Join(tmp, "vulndb.json")
	rawDB, _ := json.Marshal(vuln.AdvisoryDB{
		SchemaVersion: vuln.DBSchemaVersion,
		Source:        "local-fixture",
		UpdatedAt:     time.Now().UTC(),
		Ecosystems:    []string{"Debian"},
		Advisories:    []vuln.Advisory{{ID: "CVE-2026-1111", Ecosystem: "Debian", Package: "openssl"}},
	})
	_ = os.WriteFile(dbFile, rawDB, 0o600)
	if out, _, err := execCLI(t, []string{"db", "status", "--input", dbFile, "--format", "json"}, ""); err != nil || !strings.Contains(out, "Debian") {
		t.Fatalf("db status valid json failed: err=%v out=%s", err, out)
	}
	if out, _, err := execCLI(t, []string{"db", "status", "--input", dbFile, "--format", "terminal"}, ""); err != nil || !strings.Contains(out, "Debian") {
		t.Fatalf("db status valid terminal failed: err=%v out=%s", err, out)
	}
	if _, _, err := execCLI(t, []string{"db", "update", "--format", "xml"}, ""); err == nil {
		t.Fatal("expected db update bad format")
	}
	if _, _, err := execCLI(t, []string{"db", "update", "--vendor-feed", "missing-equals"}, ""); err == nil {
		t.Fatal("expected db update malformed vendor-feed error")
	}

	// progressLabel & isASCIILocale & terminalAppearance
	for _, k := range []string{"process", "network", "kernel", "identity", "filesystem", "sensor", "correlate", "evaluate", "custom"} {
		if progressLabel(k) == "" {
			t.Fatalf("empty progressLabel for %q", k)
		}
	}
	t.Setenv("LC_ALL", "C")
	if !isASCIILocale() {
		t.Fatal("expected LC_ALL=C to be ASCII locale")
	}
	t.Setenv("LC_ALL", "en_US.UTF-8")
	if isASCIILocale() {
		t.Fatal("expected UTF-8 not to be ASCII locale")
	}
	t.Setenv("LC_ALL", "fr_FR")
	if isASCIILocale() {
		t.Fatal("expected fr_FR not to be ASCII locale")
	}
	t.Setenv("LASA_THEME", "light")
	if opts := terminalAppearance(&outBuf, "always"); !opts.Color || !opts.LightBackground {
		t.Fatalf("expected color+light theme, got %+v", opts)
	}
	t.Setenv("LASA_THEME", "")
	t.Setenv("COLORFGBG", "0;15")
	if opts := terminalAppearance(&outBuf, "never"); opts.Color || !opts.LightBackground {
		t.Fatalf("expected no-color + light bg from COLORFGBG, got %+v", opts)
	}
}
