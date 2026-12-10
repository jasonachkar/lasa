package update

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Status classifies the outcome of an update check.
type Status string

const (
	StatusUpToDate        Status = "up_to_date"
	StatusUpdateAvailable Status = "update_available"
	StatusHeld            Status = "held"
	StatusLocked          Status = "locked"
	StatusUnavailable     Status = "unavailable"
	StatusUnsupported     Status = "unsupported"
	StatusAmbiguous       Status = "ambiguous"
	StatusError           Status = "error"
)

// CheckOptions configures an update availability check.
type CheckOptions struct {
	Refresh bool // refresh local package-manager cache when supported
}

// CheckResult is the structured result of `lasa update --check` and the
// pre-transaction preview for `lasa update` / `lasa update --dry-run`.
type CheckResult struct {
	Schema           string            `json:"schema"`
	CheckedAt        time.Time         `json:"checked_at"`
	Installation     Installation      `json:"installation"`
	CurrentVersion   string            `json:"current_version"`
	AvailableVersion string            `json:"available_version,omitempty"`
	UpdateAvailable  bool              `json:"update_available"`
	Status           Status            `json:"status"`
	Source           string            `json:"source,omitempty"`
	MetadataCached   bool              `json:"metadata_cached"`
	ReleaseNotesURL  string            `json:"release_notes_url,omitempty"`
	ReleaseSummary   string            `json:"release_summary,omitempty"`
	VerifiedSigner   string            `json:"verified_signer,omitempty"`
	Artifact         *ManifestArtifact `json:"artifact,omitempty"`
	PlannedCommands  []string          `json:"planned_commands,omitempty"`
	RequiresRoot     bool              `json:"requires_root,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	Detail           string            `json:"detail"`
	NextStep         string            `json:"next_step,omitempty"`
}

// ApplyResult is the structured result of executing `lasa update`.
type ApplyResult struct {
	Schema           string    `json:"schema"`
	CompletedAt      time.Time `json:"completed_at"`
	Method           Method    `json:"method"`
	PreviousVersion  string    `json:"previous_version"`
	InstalledVersion string    `json:"installed_version"`
	Updated          bool      `json:"updated"`
	DryRun           bool      `json:"dry_run,omitempty"`
	Verified         bool      `json:"verified"`
	DaemonNotice     string    `json:"daemon_notice,omitempty"`
	Detail           string    `json:"detail"`
	NextStep         string    `json:"next_step,omitempty"`
}

type backend interface {
	Check(ctx context.Context, inst Installation, opts CheckOptions) (CheckResult, error)
	Apply(ctx context.Context, inst Installation, check CheckResult) error
}

// Service coordinates installation detection, update checks, and safe execution.
type Service struct {
	Env                Env
	Fetcher            Fetcher
	ManifestURL        string
	ManifestSigURL     string
	KeyringASCII       string
	PrimaryFingerprint string
	AllowedHosts       []string
	Now                func() time.Time
}

// NewService constructs a production update Service for the running version.
func NewService(version string) *Service {
	return &Service{
		Env:     DefaultEnv(version),
		Fetcher: NewHTTPFetcher(version, DefaultAllowedHosts),
		Now:     func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) clock() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Service) backendFor(method Method) (backend, bool) {
	switch method {
	case MethodAPT:
		return aptUpdater{env: s.Env}, true
	case MethodRPMDNF, MethodRPMYUM, MethodRPMZypper:
		return rpmUpdater{env: s.Env}, true
	case MethodPacman:
		return pacmanUpdater{env: s.Env}, true
	case MethodAPK:
		return apkUpdater{env: s.Env}, true
	case MethodHomebrew:
		return homebrewUpdater{env: s.Env}, true
	case MethodStandalone:
		return standaloneUpdater{
			env:                s.Env,
			fetcher:            s.Fetcher,
			manifestURL:        s.ManifestURL,
			manifestSigURL:     s.ManifestSigURL,
			keyringASCII:       s.KeyringASCII,
			primaryFingerprint: s.PrimaryFingerprint,
			allowedHosts:       s.AllowedHosts,
			now:                s.Now,
		}, true
	default:
		return nil, false
	}
}

// Check detects the installation method and queries the trusted update source
// without installing or modifying LASA.
func (s *Service) Check(ctx context.Context, opts CheckOptions) (CheckResult, error) {
	inst, err := Detect(ctx, s.Env)
	if err != nil {
		return CheckResult{
			Schema:         "lasa.update-check/v1",
			CheckedAt:      s.clock(),
			Installation:   inst,
			CurrentVersion: s.Env.Version,
			Status:         StatusError,
			Detail:         err.Error(),
		}, err
	}

	b, ok := s.backendFor(inst.Method)
	if !ok {
		res := CheckResult{
			Schema:         "lasa.update-check/v1",
			CheckedAt:      s.clock(),
			Installation:   inst,
			CurrentVersion: inst.Version,
			Warnings:       inst.Warnings,
			Detail:         inst.Reason,
		}
		switch inst.Method {
		case MethodAmbiguous:
			res.Status = StatusAmbiguous
			res.NextStep = "Resolve conflicting or unmanaged LASA binaries and update through your package manager or verified release archive."
		default:
			res.Status = StatusUnsupported
			res.NextStep = unsupportedNextStep(inst)
		}
		return res, nil
	}

	res, err := b.Check(ctx, inst, opts)
	res.Schema = "lasa.update-check/v1"
	res.CheckedAt = s.clock()
	res.Warnings = append(inst.Warnings, res.Warnings...)
	if err != nil {
		return res, err
	}

	// Best-effort enrichment of release notes URL / summary from the signed
	// manifest for package-managed installs ONLY when an update is available
	// and a fetcher is configured (never blocks or overrides native PM availability).
	if res.UpdateAvailable && res.ReleaseNotesURL == "" && inst.Method != MethodStandalone && s.Fetcher != nil {
		su := standaloneUpdater{
			env:                s.Env,
			fetcher:            s.Fetcher,
			manifestURL:        s.ManifestURL,
			manifestSigURL:     s.ManifestSigURL,
			keyringASCII:       s.KeyringASCII,
			primaryFingerprint: s.PrimaryFingerprint,
			allowedHosts:       s.AllowedHosts,
			now:                s.Now,
		}
		if m, _, merr := su.fetchManifest(ctx); merr == nil {
			candV, err1 := ParseVersion(res.AvailableVersion)
			manV, err2 := ParseStableVersion(m.Version)
			if err1 == nil && err2 == nil && candV.Major == manV.Major && candV.Minor == manV.Minor && candV.Patch == manV.Patch {
				res.ReleaseNotesURL = m.ReleaseNotesURL
				res.ReleaseSummary = m.ReleaseSummary
			}
		}
	}

	return res, nil
}

// Apply executes an authorized upgrade using the detected installation method
// and verifies the resulting executable version.
func (s *Service) Apply(ctx context.Context, check CheckResult) (ApplyResult, error) {
	result := ApplyResult{
		Schema:          "lasa.update/v1",
		CompletedAt:     s.clock(),
		Method:          check.Installation.Method,
		PreviousVersion: check.CurrentVersion,
	}

	if check.Status == StatusUpToDate {
		result.InstalledVersion = check.CurrentVersion
		result.Detail = "LASA is already up to date."
		return result, nil
	}
	if check.Status != StatusUpdateAvailable {
		return result, fmt.Errorf("%s", nonEmpty(check.Detail, "update cannot proceed for this installation"))
	}

	b, ok := s.backendFor(check.Installation.Method)
	if !ok {
		return result, fmt.Errorf("installation method %s does not support automatic updates", check.Installation.Method)
	}

	if err := b.Apply(ctx, check.Installation, check); err != nil {
		return result, err
	}

	// Verify the installed executable actually runs and reports the new version.
	verifyPath := check.Installation.ExecutablePath
	if check.Installation.Method == MethodStandalone && check.Installation.ResolvedPath != "" {
		verifyPath = check.Installation.ResolvedPath
	}
	installedVer, err := s.readInstalledVersion(ctx, verifyPath)
	if err != nil {
		return result, fmt.Errorf("update completed but post-update verification failed: %w", err)
	}
	result.InstalledVersion = installedVer
	result.Verified = true
	result.CompletedAt = s.clock()

	prevV, errPrev := ParseVersion(check.CurrentVersion)
	newV, errNew := ParseVersion(installedVer)
	if errPrev == nil && errNew == nil && newV.Compare(prevV) > 0 {
		result.Updated = true
		result.Detail = fmt.Sprintf("Updated LASA from %s to %s via %s.", check.CurrentVersion, installedVer, check.Installation.Method)
	} else if errPrev == nil && errNew == nil && newV.Compare(prevV) == 0 {
		result.Updated = false
		result.Detail = fmt.Sprintf("LASA remains at %s after %s transaction.", installedVer, check.Installation.Method)
	} else {
		return result, fmt.Errorf("unexpected installed version %q after update from %q", installedVer, check.CurrentVersion)
	}

	if daemonRunning(s.Env) {
		result.DaemonNotice = "A running lasa daemon continues using the older binary until restarted (for example: sudo systemctl restart lasa)."
	}
	return result, nil
}

func (s *Service) readInstalledVersion(ctx context.Context, exePath string) (string, error) {
	if s.Env.Runner == nil {
		return "", fmt.Errorf("no command runner available")
	}
	res, err := s.Env.Runner.Run(ctx, exePath, []string{"version"}, RunOptions{})
	if err != nil || res.ExitCode != 0 {
		return "", fmt.Errorf("running %s version failed: %v (%s)", exePath, err, strings.TrimSpace(res.Stderr))
	}
	ver := strings.TrimSpace(res.Stdout)
	if ver == "" {
		return "", fmt.Errorf("%s version produced empty output", exePath)
	}
	return ver, nil
}

// daemonRunning checks local /proc entries for an active `lasa daemon` process
// without modifying anything.
func daemonRunning(env Env) bool {
	if env.GOOS != "linux" {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	myPID := os.Getpid()
	for _, entry := range entries {
		if !entry.IsDir() || !allDigits(entry.Name()) {
			continue
		}
		if entry.Name() == fmt.Sprintf("%d", myPID) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := strings.Split(string(raw), "\x00")
		if len(parts) >= 2 && filepath.Base(parts[0]) == "lasa" && parts[1] == "daemon" {
			return true
		}
	}
	return false
}

func unsupportedNextStep(inst Installation) string {
	switch inst.Method {
	case MethodContainer:
		return "Rebuild or pull a newer container image containing the updated LASA binary."
	case MethodSnap:
		return "Run snap refresh lasa."
	case MethodFlatpak:
		return "Run flatpak update."
	case MethodSource:
		return "Pull the release tag and run make build, or install a signed LASA package."
	default:
		return "Review https://lasa.secureobs.com/current/installation/ for supported installation and upgrade methods."
	}
}

// UpdateNoticeCache stores a local, opt-in cached update check result.
// Ordinary scanning never reads or writes this cache unless explicitly opted in.
type UpdateNoticeCache struct {
	CheckedAt        time.Time `json:"checked_at"`
	AvailableVersion string    `json:"available_version"`
	CurrentVersion   string    `json:"current_version"`
}

// WriteNoticeCache persists a cached check timestamp and version under the
// user's private cache directory.
func WriteNoticeCache(home, current, available string, now time.Time) {
	if home == "" || available == "" {
		return
	}
	dir := filepath.Join(home, ".cache", "lasa")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	data, err := json.Marshal(UpdateNoticeCache{
		CheckedAt:        now.UTC(),
		AvailableVersion: available,
		CurrentVersion:   current,
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "update-check.json"), data, 0600)
}

// ReadCachedNotice returns a non-empty notice string only if the user has
// explicitly opted in via LASA_UPDATE_NOTICE=1 and a recent cached check
// recorded a newer stable version. It performs ZERO network requests.
func ReadCachedNotice(home, currentVersion string, now time.Time) string {
	if os.Getenv("LASA_UPDATE_NOTICE") != "1" || home == "" {
		return ""
	}
	root, err := os.OpenRoot(filepath.Join(home, ".cache", "lasa"))
	if err != nil {
		return ""
	}
	defer root.Close()
	raw, err := root.ReadFile("update-check.json")
	if err != nil {
		return ""
	}
	var c UpdateNoticeCache
	if err := json.Unmarshal(raw, &c); err != nil {
		return ""
	}
	if now.Sub(c.CheckedAt) > 7*24*time.Hour {
		return ""
	}
	curV, err1 := ParseVersion(currentVersion)
	avV, err2 := ParseVersion(c.AvailableVersion)
	if err1 != nil || err2 != nil || avV.Compare(curV) <= 0 {
		return ""
	}
	return fmt.Sprintf("LASA %s is available (installed %s). Run `lasa update` to upgrade.", c.AvailableVersion, currentVersion)
}
