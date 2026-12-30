// Package cli exposes stable local scanner commands. Machine output goes only to stdout.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	posixpath "path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/explain"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/rules"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/jasonachkar/lasa/internal/tui"
	"github.com/jasonachkar/lasa/rules/builtin"
	"github.com/spf13/cobra"
)

type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}
func (e *ExitError) Unwrap() error { return e.Err }
func ExitCode(e error) int {
	if e == nil {
		return 0
	}
	var x *ExitError
	if errors.As(e, &x) {
		return x.Code
	}
	if errors.Is(e, context.Canceled) {
		return 130
	}
	return 2
}

// cliHints are code-specific next steps for command errors. Command errors
// do not concern collected evidence, so they carry no evidence impact.
var cliHints = map[string]string{
	"CONFIG_INVALID":          "Run lasa COMMAND --help for supported values.",
	"OUTPUT_WRITE_FAILED":     "Write to an existing private directory you own (or that root owns), or omit --output to write to stdout.",
	"REPORT_READ_FAILED":      "Pass the path of a regular JSON file written by lasa scan --format json.",
	"REPORT_INVALID":          "Pass an unmodified JSON report written by a compatible lasa scan --format json.",
	"FINDING_NOT_FOUND":       "List finding IDs with lasa report --input REPORT; a unique prefix of at least 6 characters is accepted.",
	"FINDING_AMBIGUOUS":       "Use one of the listed IDs or a longer prefix.",
	"PERMISSION_DENIED":       "Run the deep profile as root (for example with sudo) only when a host-wide scan is authorized; the standard profile needs no privileges.",
	"RESOURCE_LIMIT":          "Narrow --roots or lower --max-files/--max-processes.",
	"REPORT_INCOMPATIBLE":     "Compare two reports of the same host.",
	"CONFIRMATION_REQUIRED":   "Re-run with --yes to authorize updating LASA noninteractively, or use --dry-run to inspect the planned operation.",
	"INTERACTIVE_REQUIRED":    "Run --interactive in an interactive terminal without --plain, --output, or non-terminal --format.",
	"UPDATE_UNAVAILABLE":      "Inspect `lasa update --check` or follow https://lasa.secureobs.com/current/installation/.",
	"UPDATE_FAILED":           "Existing LASA configuration and reports were preserved. Review the error above and retry.",
	"SYNC_FAILED":             "Install the SecureObs CLI, sign in with `secureobs auth login` or set SECUREOBS_API_KEY, then run `lasa fleet sync --upload` again.",
	"DB_UPDATE_FAILED":        "Verify network connectivity to the configured HTTPS OSV feed and writable permissions on the database cache directory.",
	"BASELINE_POLICY_INVALID": "Verify apiVersion: lasa.baseline/v1 and required fields in your --baseline-file YAML policy.",
}

func failure(code, op, target string, e error) error {
	d := diagnostics.New("cli", op, target, e)
	d.Code = code
	d.Recoverable = false
	// A wrapped engine error may already carry its code as a prefix.
	d.Cause = strings.TrimPrefix(d.Cause, code+": ")
	d.Impact = ""
	d.Remediation = cliHints[code]
	return d
}
func WriteError(w io.Writer, e error, jsonMode bool) {
	var x *ExitError
	if errors.As(e, &x) && x.Err == nil {
		return
	}
	if jsonMode {
		var d domain.Diagnostic
		if !errors.As(e, &d) {
			d = diagnostics.New("cli", "execute", "command", e)
			d.Recoverable = false
		}
		_ = json.NewEncoder(w).Encode(d)
	} else {
		var d domain.Diagnostic
		if errors.As(e, &d) && d.Component == "cli" {
			text := fmt.Sprintf("lasa: %s: %s", d.Code, d.Cause)
			if d.Target != "" {
				text += " [" + d.Operation + " " + d.Target + "]"
			}
			_, _ = fmt.Fprintln(w, report.Safe(text))
			if d.Remediation != "" {
				_, _ = fmt.Fprintln(w, "  hint: "+report.Safe(d.Remediation))
			}
			return
		}
		_, _ = fmt.Fprintln(w, report.Safe(e.Error()))
	}
}

// WriteCommandError keeps redirected diagnostics stable and formats errors
// for interactive terminals using the same color and width as other commands.
func WriteCommandError(c *cobra.Command, e error) {
	var exit *ExitError
	if errors.As(e, &exit) && exit.Err == nil {
		return
	}
	mode, _ := c.PersistentFlags().GetString("diagnostics-format")
	plain, _ := c.PersistentFlags().GetBool("plain")
	out := c.ErrOrStderr()
	_, tty := terminalWidth(out)
	if mode == "json" || plain || !tty || os.Getenv("TERM") == "dumb" {
		WriteError(out, e, mode == "json")
		return
	}
	color, _ := c.PersistentFlags().GetString("color")
	if errors.Is(e, context.Canceled) {
		_, _ = out.Write(report.RenderText("Interrupted", "", nil, terminalAppearance(out, color)))
		return
	}
	problem := report.TerminalItem{Status: "FAIL", Title: e.Error()}
	next := cliHints["CONFIG_INVALID"]
	var diagnostic domain.Diagnostic
	if errors.As(e, &diagnostic) && diagnostic.Component == "cli" {
		problem.Title, problem.Detail = diagnostic.Code, diagnostic.Cause
		if diagnostic.Target != "" {
			problem.Detail += " [" + diagnostic.Operation + " " + diagnostic.Target + "]"
		}
		next = diagnostic.Remediation
	}
	sections := []report.TerminalSection{{Items: []report.TerminalItem{problem}}}
	if next != "" {
		sections = append(sections, report.TerminalSection{Title: "Next step", Items: []report.TerminalItem{{Title: next}}})
	}
	_, _ = out.Write(report.RenderText("Command failed", "", sections, terminalAppearance(out, color)))
}

func New(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "lasa", Short: "Inspect a host's local attack surface", Example: "  lasa doctor\n  lasa scan\n  lasa scan --format json --output scan.json", SilenceErrors: true, SilenceUsage: true, Version: domain.Version}
	root.SetOut(out)
	root.SetErr(errOut)
	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) { terminalHelp(c, defaultHelp, args) })
	root.PersistentFlags().String("diagnostics-format", "text", "stderr diagnostics: text or json")
	root.PersistentFlags().String("color", "auto", "terminal color: auto (terminals only; honors NO_COLOR), always or never")
	root.PersistentFlags().Bool("plain", false, "disable terminal borders, colors and interactive styling")
	root.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
		f, _ := c.Flags().GetString("diagnostics-format")
		if f != "text" && f != "json" {
			return failure("CONFIG_INVALID", "validate", "diagnostics-format", fmt.Errorf("expected text or json"))
		}
		if mode, _ := c.Flags().GetString("color"); mode != "auto" && mode != "always" && mode != "never" {
			return failure("CONFIG_INVALID", "validate", "--color", fmt.Errorf("expected auto, always or never, got %q", mode))
		}
		return nil
	}
	root.AddCommand(manCommand(), scanCommand(), doctorCommand(), reportCommand(), explainCommand(), diffCommand(), rulesCommand(), controlsCommand(), dbCommand(), remediateCommand(), keysCommand(), evidenceCommand(), policyCommand(), monitorCommand(), daemonCommand(), updateCommand(), networkCommand(), fleetCommand(), reassessCommand(), &cobra.Command{Use: "version", Short: "Print scanner version", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if interactive(c) {
			return show(c, "Version "+domain.Version, runtime.GOOS+"/"+runtime.GOARCH)
		}
		_, e := fmt.Fprintln(c.OutOrStdout(), domain.Version)
		return e
	}})
	return root
}
func loadRules(path string) ([]rules.Rule, error) {
	pack, e := rules.Load(bytes.NewReader(builtin.YAML))
	if e != nil {
		return nil, e
	}
	if path == "" {
		return pack, nil
	}
	b, e := storage.Read(path, 1<<20)
	if e != nil {
		return nil, failure("CONFIG_INVALID", "read_rules", path, e)
	}
	custom, e := rules.Load(bytes.NewReader(b))
	if e != nil {
		return nil, failure("CONFIG_INVALID", "load_rules", path, e)
	}
	ids := map[string]bool{}
	for _, r := range pack {
		ids[r.ID] = true
	}
	for _, r := range custom {
		if ids[r.ID] {
			return nil, failure("CONFIG_INVALID", "load_rules", path, fmt.Errorf("duplicate builtin ID %s", r.ID))
		}
		pack = append(pack, r)
	}
	if len(pack) > 1024 {
		return nil, fmt.Errorf("combined rule budget exceeds 1024")
	}
	return pack, nil
}
func configFlags(c *cobra.Command, cfg *config.Config) {
	f := c.Flags()
	f.StringVar(&cfg.Profile, "profile", cfg.Profile, "standard, deep (explicit UID 0), container or sensor")
	f.DurationVar(&cfg.SensorDuration, "sensor-duration", cfg.SensorDuration, "optional sensor observation window (1ms..10m)")
	f.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "cooperative scan deadline (profile default: 30s standard, 2m deep)")
	f.IntVar(&cfg.Workers, "workers", cfg.Workers, "bounded process workers (1..32; profile default: 4 standard, 8 deep)")
	f.IntVar(&cfg.MaxProcesses, "max-processes", cfg.MaxProcesses, "maximum visible PIDs to inspect (profile default: 4096 standard, 16384 deep)")
	f.IntVar(&cfg.MaxFDs, "max-fds", cfg.MaxFDs, "maximum descriptors per PID (profile default: 512 standard, 2048 deep)")
	f.IntVar(&cfg.MaxFiles, "max-files", cfg.MaxFiles, "maximum scoped filesystem entries (profile default: 4096 standard, 16384 deep)")
	f.IntVar(&cfg.MaxDepth, "max-depth", cfg.MaxDepth, "maximum filesystem traversal depth beneath each root (0..6; default: 2 standard, 3 deep)")
	f.StringSliceVar(&cfg.Roots, "roots", cfg.Roots, "explicit metadata roots (replaces profile defaults; comma-separated)")
	f.StringVar(&cfg.Baseline, "baseline", cfg.Baseline, "security baseline: auto, Linux (general/workstation/server/hardened/container/wsl), Windows (windows-*), or macOS (macos-*)")
	f.StringVar(&cfg.BaselineFile, "baseline-file", cfg.BaselineFile, "optional custom organizational baseline YAML policy (lasa.baseline/v1)")
	f.StringVar(&cfg.VulnDBPath, "vuln-db", cfg.VulnDBPath, "path to local offline vulnerability advisory DB (default: ~/.cache/lasa/vulndb.json)")
	f.StringVar(&cfg.IntegrityBaseline, "integrity-baseline", cfg.IntegrityBaseline, "optional local SHA-256 file integrity baseline JSON manifest")
	f.StringVar(&cfg.OfflineRoot, "offline-root", cfg.OfflineRoot, "optional absolute path to an offline Linux rootfs directory (skips live /proc and Netlink)")
}

// resolveProfileConfig merges profile-specific defaults with any explicitly
// passed CLI flags so user-provided flags always win over profile defaults.
func resolveProfileConfig(c *cobra.Command, cfg *config.Config) {
	resolved := config.ForProfile(cfg.Profile)
	f := c.Flags()
	if f.Changed("sensor-duration") {
		resolved.SensorDuration = cfg.SensorDuration
	}
	if f.Changed("timeout") {
		resolved.Timeout = cfg.Timeout
	}
	if f.Changed("workers") {
		resolved.Workers = cfg.Workers
	}
	if f.Changed("max-processes") {
		resolved.MaxProcesses = cfg.MaxProcesses
	}
	if f.Changed("max-fds") {
		resolved.MaxFDs = cfg.MaxFDs
	}
	if f.Changed("max-files") {
		resolved.MaxFiles = cfg.MaxFiles
	}
	if f.Changed("max-depth") {
		resolved.MaxDepth = cfg.MaxDepth
	}
	if f.Changed("roots") {
		resolved.Roots = cfg.Roots
	}
	if f.Changed("baseline") {
		resolved.Baseline = cfg.Baseline
	}
	if f.Changed("baseline-file") {
		resolved.BaselineFile = cfg.BaselineFile
	}
	if f.Changed("vuln-db") {
		resolved.VulnDBPath = cfg.VulnDBPath
	}
	if f.Changed("integrity-baseline") {
		resolved.IntegrityBaseline = cfg.IntegrityBaseline
	}
	if f.Changed("offline-root") {
		resolved.OfflineRoot = cfg.OfflineRoot
	}
	*cfg = resolved
}
func validFormat(format string) bool {
	return format == "json" || format == "terminal" || format == "html" || format == "sarif" || format == "cyclonedx" || format == "secureobs"
}

// resolveRoots makes relative roots absolute against the working directory.
// Absolute roots must already be normalized, so traversal is never rewritten.
// The default roots are POSIX paths on every OS: Windows does not consider
// "/usr/bin" absolute and would turn it into a drive path that fails validation.
func resolveRoots(roots []string) {
	for i, root := range roots {
		if root != "" && !filepath.IsAbs(root) && !posixpath.IsAbs(root) {
			if absolute, e := filepath.Abs(root); e == nil {
				roots[i] = absolute
			}
		}
	}
}
func prepare(c *config.Config, path string) (application.Engine, error) {
	resolveRoots(c.Roots)
	if e := c.Validate(); e != nil {
		return application.Engine{}, failure("CONFIG_INVALID", "validate", "scan configuration", e)
	}
	pack, e := loadRules(path)
	if e != nil {
		return application.Engine{}, e
	}
	engine, e := application.DefaultEngine(*c, pack)
	if e != nil {
		var diagnostic domain.Diagnostic
		if errors.As(e, &diagnostic) {
			return engine, diagnostic
		}
		code := "HOST_UNSUPPORTED"
		if c.Profile == "deep" && os.Geteuid() != 0 {
			code = "PERMISSION_DENIED"
		}
		return engine, failure(code, "initialize", "Linux scanner", e)
	}
	return engine, nil
}
func write(c *cobra.Command, b []byte, path string) error {
	if path != "" {
		if e := storage.Atomic(path, b); e != nil {
			return failure("OUTPUT_WRITE_FAILED", "persist", path, e)
		}
		return nil
	}
	b = append(b, '\n')
	if _, e := c.OutOrStdout().Write(b); e != nil {
		return failure("OUTPUT_WRITE_FAILED", "write", "stdout", e)
	}
	return nil
}
func renderFailure(format string, e error) error {
	code := "RENDER_FAILED"
	if errors.Is(e, report.ErrExportLimit) {
		code = "RESOURCE_LIMIT"
	}
	return failure(code, "render", format+" report", e)
}

// readReport reads a saved JSON report from a regular file, or from standard
// input when path is "-", with the same size limit and validation.
func readReport(c *cobra.Command, path string) (domain.Snapshot, error) {
	var b []byte
	var e error
	if path == "-" {
		b, e = io.ReadAll(io.LimitReader(c.InOrStdin(), report.MaxInput+1))
		if e == nil && len(b) > report.MaxInput {
			e = fmt.Errorf("input exceeds %d bytes", report.MaxInput)
		}
		path = "standard input"
	} else {
		b, e = storage.Read(path, report.MaxInput)
	}
	if e != nil {
		return domain.Snapshot{}, failure("REPORT_READ_FAILED", "read_report", path, e)
	}
	s, e := report.Decode(b)
	if e != nil {
		return s, failure("REPORT_INVALID", "decode", path, e)
	}
	return s, nil
}
func scanCommand() *cobra.Command {
	cfg := config.Default()
	var format, output, custom, policy, threshold, scanSigningKeyDir string
	var strict, enforceBaseline, interactiveUI bool
	c := &cobra.Command{Use: "scan", Short: "Collect and correlate bounded, read-only local host metadata", Example: "  lasa scan\n  lasa scan --interactive\n  sudo lasa scan --profile deep\n  lasa scan --format json --output scan.json\n  lasa scan --profile container --strict --timeout 15s\n  lasa scan --format json --output scan.json --signing-key-dir ~/.lasa/keys", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		resolveProfileConfig(c, &cfg)
		if !validFormat(format) {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal, json, html or sarif", format))
		}
		if e := validateInteractiveExplorer(c, interactiveUI, format, output); e != nil {
			return e
		}
		if e := validateTerminalView(c, format); e != nil {
			return e
		}
		if threshold != "" && rules.SeverityRank(threshold) < 0 {
			return failure("CONFIG_INVALID", "validate", "--fail-on", fmt.Errorf("invalid severity %q; use informational, low, medium, high or critical", threshold))
		}
		var p application.Policy
		if policy != "" {
			b, e := storage.Read(policy, 1<<20)
			if e != nil {
				return failure("CONFIG_INVALID", "read_policy", policy, e)
			}
			p, e = application.ParsePolicy(b)
			if e != nil {
				return failure("CONFIG_INVALID", "parse_policy", policy, e)
			}
		}
		engine, e := prepare(&cfg, custom)
		if e != nil {
			return e
		}
		onEvent, stopProgress := scanEventProgress(c, format, output)
		s, e := engine.ScanWithEvents(c.Context(), cfg, onEvent)
		stopProgress()
		if e != nil {
			return failure("SCAN_FAILED", "scan", "local host", e)
		}
		application.ApplyPolicy(&s, p, time.Now().UTC())
		s = domain.SanitizeSnapshot(s)
		if strings.TrimSpace(scanSigningKeyDir) != "" {
			if e := attachSignedSnapshotManifest(&s, scanSigningKeyDir); e != nil {
				return failure("EVIDENCE_SIGN_FAILED", "sign_snapshot", scanSigningKeyDir, e)
			}
		}
		if interactiveUI {
			if e := tui.Run(c.Context(), s, tuiOptions(c), c.InOrStdin(), c.OutOrStdout()); e != nil && !errors.Is(e, context.Canceled) {
				return failure("RENDER_FAILED", "interactive", "explorer", e)
			}
		} else {
			b, e := renderReport(c, s, format, output)
			if e != nil {
				return renderFailure(format, e)
			}
			if e = write(c, b, output); e != nil {
				return e
			}
		}
		if c.Context().Err() != nil {
			return &ExitError{130, c.Context().Err()}
		}
		if strict && !s.Complete {
			return &ExitError{3, nil}
		}
		if enforceBaseline && (s.Assessment == nil || s.Assessment.Verdict != domain.VerdictPass) {
			return &ExitError{4, nil}
		}
		for _, f := range s.Findings {
			if threshold != "" && !f.Suppressed && rules.SeverityRank(f.Severity) >= rules.SeverityRank(threshold) {
				return &ExitError{1, nil}
			}
		}
		return nil
	}}
	configFlags(c, &cfg)
	terminalViewFlags(c)
	c.Flags().BoolVarP(&interactiveUI, "interactive", "i", false, "open the interactive findings explorer after scanning")
	c.Flags().StringVar(&format, "format", "terminal", "terminal, json, html, sarif, cyclonedx, compliance or secureobs")
	c.Flags().StringVar(&output, "output", "", "private atomic report destination; parent must exist and contain no symlinks")
	c.Flags().StringVar(&custom, "rules", "", "explicit local custom YAML rule pack (adds to builtins)")
	c.Flags().StringVar(&policy, "suppressions", "", "local versioned JSON suppression policy")
	c.Flags().StringVar(&threshold, "fail-on", "", "exit 1 for an unsuppressed finding at or above severity")
	c.Flags().BoolVar(&strict, "strict", false, "exit 3 if collection is incomplete, after writing report")
	c.Flags().BoolVar(&enforceBaseline, "enforce-baseline", false, "exit 4 if the security baseline verdict is FAIL or INCONCLUSIVE, after writing report")
	c.Flags().StringVar(&scanSigningKeyDir, "signing-key-dir", "", "optional absolute 0700 directory with a LASA Ed25519 signing identity; when set, signs the completed snapshot evidence digest (scan remains read-only)")
	return c
}

// attachSignedSnapshotManifest optionally signs the completed snapshot's
// canonical evidence digest. Ordinary scans leave EvidenceManifest unset.
func attachSignedSnapshotManifest(s *domain.Snapshot, keyDir string) error {
	if s == nil {
		return fmt.Errorf("snapshot unavailable")
	}
	kp, err := evidence.LoadSigningIdentity(keyDir)
	if err != nil {
		return err
	}
	origin, digestVersion := evidence.OriginLocallyCollectedSigned, remediation.FullReportDigestVersion
	if s.Reassessed() {
		origin, digestVersion = evidence.OriginImportedEndorsedLater, remediation.RefreshedDigestVersion
	}
	*s = domain.SanitizeSnapshot(*s)
	s.Sort()
	domain.EmptyCollections(s)
	digest, err := remediation.ComputeReportDigest(s)
	if err != nil {
		return err
	}
	policyFP, policyVer := "", ""
	if s.Assessment != nil {
		policyFP = s.Assessment.PolicyFingerprint
		policyVer = s.Assessment.PolicyFingerprintVersion
	}
	manifest, err := evidence.SignSnapshotManifest(kp, evidence.SnapshotEvidenceManifest{
		Schema:                evidence.SnapshotManifestSchemaV1,
		EvidenceDigest:        digest,
		EvidenceDigestSchema:  digestVersion,
		ScanID:                s.ScanID,
		HostID:                s.Host.ID,
		BootID:                s.Host.BootID,
		PolicyFingerprint:     policyFP,
		PolicyFingerprintVers: policyVer,
		CollectionOrigin:      origin,
	}, time.Now().UTC())
	if err != nil {
		return err
	}
	envRaw, err := json.Marshal(manifest.EvidenceEnvelope)
	if err != nil {
		return err
	}
	s.EvidenceManifest = &domain.EvidenceManifest{
		Schema:                manifest.Schema,
		EvidenceDigest:        manifest.EvidenceDigest,
		EvidenceDigestSchema:  manifest.EvidenceDigestSchema,
		ScanID:                manifest.ScanID,
		HostID:                manifest.HostID,
		BootID:                manifest.BootID,
		PolicyFingerprint:     manifest.PolicyFingerprint,
		PolicyFingerprintVers: manifest.PolicyFingerprintVers,
		CollectionOrigin:      manifest.CollectionOrigin,
		SignedAt:              manifest.SignedAt,
		EvidenceEnvelope:      envRaw,
	}
	return nil
}

func validateInteractiveExplorer(c *cobra.Command, enabled bool, format, output string) error {
	if !enabled {
		return nil
	}
	if format != "terminal" {
		return failure("INTERACTIVE_REQUIRED", "validate", "--interactive", fmt.Errorf("--interactive requires --format terminal"))
	}
	if output != "" {
		return failure("INTERACTIVE_REQUIRED", "validate", "--interactive", fmt.Errorf("--interactive cannot be combined with --output"))
	}
	if plain, _ := c.Flags().GetBool("plain"); plain {
		return failure("INTERACTIVE_REQUIRED", "validate", "--interactive", fmt.Errorf("--interactive cannot be combined with --plain"))
	}
	if !isTerminalInput(c) {
		return failure("INTERACTIVE_REQUIRED", "validate", "--interactive", fmt.Errorf("--interactive requires an interactive terminal (TTY on stdin and stdout)"))
	}
	return nil
}

// terminalViewFlags configures presentation-only options for scan and report.
func terminalViewFlags(c *cobra.Command) {
	c.Flags().Bool("verbose", false, "show full terminal findings, evidence and diagnostics")
	c.Flags().String("min-severity", "", "display findings at or above this severity")
	c.Flags().Int("limit", 20, "limit displayed findings (0 shows all; verbose shows all by default)")
}

func validateTerminalView(c *cobra.Command, format string) error {
	verbose, _ := c.Flags().GetBool("verbose")
	minimum, _ := c.Flags().GetString("min-severity")
	limit, _ := c.Flags().GetInt("limit")
	if format != "terminal" && (verbose || minimum != "" || c.Flags().Changed("limit")) {
		return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("--verbose, --min-severity and --limit require terminal output"))
	}
	if minimum != "" && rules.SeverityRank(minimum) < 0 {
		return failure("CONFIG_INVALID", "validate", "--min-severity", fmt.Errorf("invalid severity %q; use informational, low, medium, high or critical", minimum))
	}
	if limit < 0 {
		return failure("CONFIG_INVALID", "validate", "--limit", fmt.Errorf("use a non-negative finding count"))
	}
	return nil
}

func reportCommand() *cobra.Command {
	var input, format, output string
	var interactiveUI bool
	c := &cobra.Command{Use: "report", Short: "Render a saved report without rescanning", Example: "  lasa report --input scan.json\n  lasa report --input scan.json --interactive\n  lasa report --input scan.json --format html --output scan.html", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if e := validateInteractiveExplorer(c, interactiveUI, format, output); e != nil {
			return e
		}
		if interactiveUI && input == "-" {
			return failure("INTERACTIVE_REQUIRED", "validate", "--input", fmt.Errorf("--interactive cannot read the report from stdin (-) because stdin is used for keyboard input"))
		}
		if e := validateTerminalView(c, format); e != nil {
			return e
		}
		s, e := readReport(c, input)
		if e != nil {
			return e
		}
		s = domain.SanitizeSnapshot(s)
		if interactiveUI {
			if e := tui.Run(c.Context(), s, tuiOptions(c), c.InOrStdin(), c.OutOrStdout()); e != nil && !errors.Is(e, context.Canceled) {
				return failure("RENDER_FAILED", "interactive", "explorer", e)
			}
			return nil
		}
		b, e := renderReport(c, s, format, output)
		if e != nil {
			return renderFailure(format, e)
		}
		return write(c, b, output)
	}}
	terminalViewFlags(c)
	c.Flags().BoolVarP(&interactiveUI, "interactive", "i", false, "open the saved report in the offline interactive findings explorer")
	c.Flags().StringVar(&input, "input", "", "saved JSON report, or - for standard input")
	c.Flags().StringVar(&format, "format", "terminal", "terminal, json, html, sarif, cyclonedx, compliance or secureobs")
	c.Flags().StringVar(&output, "output", "", "private atomic destination")
	_ = c.MarkFlagRequired("input")
	return c
}
func explainCommand() *cobra.Command {
	var input, format string
	c := &cobra.Command{Use: "explain <finding-or-control-id>", Short: "Explain a finding or control result and its recorded evidence", Long: "Explain a finding or control result and its recorded evidence.\n\nName a finding by its full fingerprint, a unique prefix of at least 6 characters (as shown by lasa report), or its rule ID when the report has exactly one finding for that rule. A control ID with no finding, such as a passing or unknown control, explains its recorded result. Use --report - to read the report from standard input.", Example: "  lasa explain 5601ae00 --report host.report.json\n  lasa explain LASA-013 --report host.report.json --format json", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, args []string) error {
		s, e := readReport(c, input)
		if e != nil {
			return e
		}
		s = domain.SanitizeSnapshot(s)
		f, e := findFinding(s, args[0], input)
		if e != nil {
			// A control without a finding still has a recorded result.
			if d, ok := controlDetail(s, args[0]); ok {
				return writeControlDetail(c, d, format)
			}
			return e
		}
		{
			ids := map[string]bool{}
			for _, id := range f.Evidence {
				ids[id] = true
			}
			var obs []domain.Observation
			for _, o := range s.Observations {
				if ids[o.ID] {
					obs = append(obs, o)
				}
			}
			var eval []domain.Evaluation
			for _, v := range s.Evaluations {
				if v.RuleID == f.RuleID && v.Subject == f.Subject {
					eval = append(eval, v)
				}
			}
			if format == "json" {
				b, e := json.MarshalIndent(map[string]any{"schema": "lasa.explanation/v1", "finding": f, "observations": obs, "evaluations": eval}, "", "  ")
				if e != nil {
					return e
				}
				return write(c, b, "")
			}
			if format != "terminal" {
				return fmt.Errorf("explain format must be terminal or json")
			}
			return write(c, report.RenderExplanation(s, f, obs, eval, terminalOptions(c)), "")
		}
	}}
	c.Flags().StringVar(&input, "report", "", "saved JSON report, or - for standard input")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	_ = c.MarkFlagRequired("report")
	return c
}
func diffCommand() *cobra.Command {
	var format, failOnNew string
	c := &cobra.Command{Use: "diff <previous-report> <current-report>", Short: "Compare fingerprints without treating missing evidence as resolution", Example: "  lasa diff before.json after.json\n  lasa diff before.json after.json --format terminal\n  lasa diff before.json after.json --fail-on-new high", Args: cobra.ExactArgs(2), RunE: func(c *cobra.Command, args []string) error {
		if format != "json" && format != "terminal" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use json or terminal", format))
		}
		if failOnNew != "" && rules.SeverityRank(failOnNew) < 0 {
			return failure("CONFIG_INVALID", "validate", "--fail-on-new", fmt.Errorf("invalid severity %q; use informational, low, medium, high or critical", failOnNew))
		}
		if args[0] == "-" && args[1] == "-" {
			return failure("CONFIG_INVALID", "validate", "diff inputs", fmt.Errorf("only one report can be read from standard input"))
		}
		a, e := readReport(c, args[0])
		if e != nil {
			return e
		}
		b, e := readReport(c, args[1])
		if e != nil {
			return e
		}
		d, e := application.Diff(a, b)
		if e != nil {
			return failure("REPORT_INCOMPATIBLE", "diff", "reports", e)
		}
		var raw []byte
		if format == "terminal" {
			raw = report.RenderDiff(a, b, report.DiffView{New: d.New, Changed: d.Changed, Resolved: d.Resolved, Unknown: d.Unknown, Continuing: d.Continuing, UnknownReasons: d.UnknownReasons}, terminalOptions(c))
		} else if raw, e = json.MarshalIndent(d, "", "  "); e != nil {
			return e
		}
		if e = write(c, raw, ""); e != nil {
			return e
		}
		for _, f := range d.New {
			if failOnNew != "" && !f.Suppressed && rules.SeverityRank(f.Severity) >= rules.SeverityRank(failOnNew) {
				return &ExitError{1, nil}
			}
		}
		return nil
	}}
	c.Flags().StringVar(&format, "format", "json", "json or terminal")
	c.Flags().StringVar(&failOnNew, "fail-on-new", "", "exit 1 when a new unsuppressed finding is at or above this severity")
	return c
}
func rulesCommand() *cobra.Command {
	root := &cobra.Command{Use: "rules", Short: "Inspect reviewed builtin and explicitly supplied local rules"}
	var format, path string
	c := &cobra.Command{Use: "list", Short: "List rule versions, categories, conditions and remediation", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		pack, e := loadRules(path)
		if e != nil {
			return e
		}
		if format == "json" {
			b, e := json.MarshalIndent(rules.Pack{Schema: rules.Schema, Rules: pack}, "", "  ")
			if e != nil {
				return e
			}
			return write(c, b, "")
		}
		if format != "terminal" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal or json", format))
		}
		if interactive(c) {
			rows := make([][]string, 0, len(pack))
			for _, rule := range pack {
				rows = append(rows, []string{rule.ID, "v" + rule.Version, strings.ToUpper(rule.Severity), rule.Category, rule.Title})
			}
			section := report.TerminalSection{
				Title: "Rule catalog",
				Table: &report.TerminalTable{
					Headers:   []string{"ID", "Ver", "Severity", "Category", "Title"},
					Rows:      rows,
					StatusCol: 2,
				},
			}
			return show(c, "Rules", fmt.Sprintf("%d available rules", len(pack)), section)
		}
		for _, r := range pack {
			if _, e = fmt.Fprintf(c.OutOrStdout(), "%s v%s [%s/%s] %s\n  %s\n", report.Safe(r.ID), r.Version, report.Safe(r.Category), r.Severity, report.Safe(r.Title), report.Safe(r.Description)); e != nil {
				return e
			}
		}
		return nil
	}}
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	c.Flags().StringVar(&path, "rules", "", "explicit additional local YAML pack")
	validate := &cobra.Command{Use: "validate <pack.yaml>", Short: "Check a local rule pack without scanning", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, args []string) error {
		builtinPack, e := loadRules("")
		if e != nil {
			return e
		}
		pack, e := loadRules(args[0])
		if e != nil {
			return e
		}
		ids := make([]string, 0, len(pack)-len(builtinPack))
		for _, r := range pack[len(builtinPack):] {
			ids = append(ids, r.ID)
		}
		if interactive(c) {
			section := report.TerminalSection{Title: "Validation", Items: []report.TerminalItem{
				{Title: args[0], Status: "VALID", Detail: fmt.Sprintf("%d custom rules · %d builtin rules", len(ids), len(builtinPack))},
				{Title: strings.Join(ids, ", ")},
			}}
			return show(c, "Rule pack", "", section)
		}
		_, e = fmt.Fprintf(c.OutOrStdout(), "%s: valid, %d custom rules (%s) alongside %d builtin rules\n", report.Safe(args[0]), len(ids), report.Safe(strings.Join(ids, ", ")), len(builtinPack))
		return e
	}}
	var predicateFormat string
	predicates := &cobra.Command{Use: "predicates", Short: "List predicates available to rule conditions", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		list := rules.Predicates()
		if predicateFormat == "json" {
			b, e := json.MarshalIndent(list, "", "  ")
			if e != nil {
				return e
			}
			return write(c, b, "")
		}
		if predicateFormat != "terminal" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal or json", predicateFormat))
		}
		if interactive(c) {
			rows := make([][]string, 0, len(list))
			for _, predicate := range list {
				rows = append(rows, []string{predicate.Name, predicate.Subject, predicate.Type, predicate.Description})
			}
			section := report.TerminalSection{
				Title: "Predicate catalog",
				Table: &report.TerminalTable{
					Headers:   []string{"Predicate", "Subject", "Type", "Description"},
					Rows:      rows,
					StatusCol: -1,
				},
			}
			return show(c, "Rule predicates", fmt.Sprintf("%d predicates", len(list)), section)
		}
		var b strings.Builder
		for _, p := range list {
			fmt.Fprintf(&b, "%-27s %-7s %-7s %s\n", p.Name, p.Subject, p.Type, p.Description)
		}
		return write(c, []byte(strings.TrimSuffix(b.String(), "\n")), "")
	}}
	predicates.Flags().StringVar(&predicateFormat, "format", "terminal", "terminal or json")
	root.AddCommand(c, validate, predicates)
	return root
}
func daemonCommand() *cobra.Command {
	cfg := config.Default()
	var dir, custom, policy string
	var interval time.Duration
	var retention int
	c := &cobra.Command{Use: "daemon", Short: "Run sequential scheduled scans with private atomic snapshots", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		resolveProfileConfig(c, &cfg)
		engine, e := prepare(&cfg, custom)
		if e != nil {
			return e
		}
		var p application.Policy
		if policy != "" {
			b, e := storage.Read(policy, 1<<20)
			if e != nil {
				return e
			}
			p, e = application.ParsePolicy(b)
			if e != nil {
				return e
			}
		}
		d := application.Daemon{Directory: dir, Interval: interval, Retention: retention, Log: c.ErrOrStderr(), Scan: func(ctx context.Context) (domain.Snapshot, error) {
			s, e := engine.Scan(ctx, cfg)
			if e == nil {
				application.ApplyPolicy(&s, p, time.Now().UTC())
			}
			return s, e
		}}
		if interactive(c) {
			mode, _ := c.Flags().GetString("diagnostics-format")
			if _, tty := terminalWidth(c.ErrOrStderr()); tty && mode == "text" {
				message := fmt.Sprintf("Profile %s · interval %s · retain %d snapshots", cfg.Profile, interval, retention)
				_, _ = c.ErrOrStderr().Write(report.RenderText("Daemon session", message, nil, terminalOptions(c)))
			}
		}
		if e = d.Run(c.Context()); e != nil {
			return failure("DAEMON_FAILED", "run", dir, e)
		}
		return nil
	}}
	configFlags(c, &cfg)
	defaultDir := "./lasa-state"
	if home, e := os.UserHomeDir(); e == nil {
		defaultDir = filepath.Join(home, ".local", "state", "lasa")
	}
	c.Flags().StringVar(&dir, "state-dir", defaultDir, "private directory for lock and retained JSON snapshots")
	c.Flags().DurationVar(&interval, "interval", 15*time.Minute, "delay between completed scans (minimum 1s)")
	c.Flags().IntVar(&retention, "retention", 96, "maximum retained LASA snapshots (1..10000)")
	c.Flags().StringVar(&custom, "rules", "", "explicit local custom rule pack")
	c.Flags().StringVar(&policy, "suppressions", "", "local suppression policy, loaded at startup")
	return c
}

// controlDetail explains a control result selected by its ID. A rule with
// several findings stays ambiguous rather than falling through to here.
func controlDetail(s domain.Snapshot, query string) (explain.Detail, bool) {
	q := strings.TrimSpace(query)
	for _, f := range s.Findings {
		if strings.EqualFold(f.RuleID, q) {
			return explain.Detail{}, false
		}
	}
	for _, r := range s.ControlResults {
		if strings.EqualFold(r.ID, q) {
			return explain.New(s).Control(r.ID)
		}
	}
	return explain.Detail{}, false
}

func writeControlDetail(c *cobra.Command, d explain.Detail, format string) error {
	switch format {
	case "json":
		// A separate schema leaves the finding form of lasa.explanation/v1 unchanged.
		b, e := json.MarshalIndent(map[string]any{"schema": "lasa.control-explanation/v1", "control": d}, "", "  ")
		if e != nil {
			return e
		}
		return write(c, b, "")
	case "terminal":
		return write(c, report.RenderDetail(d, terminalOptions(c)), "")
	}
	return fmt.Errorf("explain format must be terminal or json")
}

// findFinding resolves a full fingerprint, a unique case-insensitive prefix of
// at least six characters, or a rule ID with exactly one finding.
func findFinding(s domain.Snapshot, query, source string) (domain.Finding, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	var matches []domain.Finding
	for _, f := range s.Findings {
		if strings.ToLower(f.ID) == q {
			return f, nil
		}
	}
	for _, f := range s.Findings {
		if strings.EqualFold(f.RuleID, q) || len(q) >= 6 && strings.HasPrefix(strings.ToLower(f.ID), q) {
			matches = append(matches, f)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		if len(q) < 6 {
			return domain.Finding{}, failure("FINDING_NOT_FOUND", "explain", query, fmt.Errorf("no finding or rule ID matches in %s; prefixes need at least 6 characters", source))
		}
		return domain.Finding{}, failure("FINDING_NOT_FOUND", "explain", query, fmt.Errorf("no finding matches in %s", source))
	}
	short := report.ShortIDs(matches)
	var ids []string
	for _, f := range matches[:min(10, len(matches))] {
		ids = append(ids, short[f.ID])
	}
	return domain.Finding{}, failure("FINDING_AMBIGUOUS", "explain", query, fmt.Errorf("%d findings match: %s", len(matches), strings.Join(ids, ", ")))
}
