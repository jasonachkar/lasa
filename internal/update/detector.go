package update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Method identifies how the running LASA executable was installed.
type Method string

const (
	MethodAPT        Method = "apt"
	MethodRPMDNF     Method = "dnf"
	MethodRPMYUM     Method = "yum"
	MethodRPMZypper  Method = "zypper"
	MethodPacman     Method = "pacman"
	MethodAPK        Method = "apk"
	MethodHomebrew   Method = "homebrew"
	MethodStandalone Method = "standalone"
	MethodContainer  Method = "container"
	MethodSnap       Method = "snap"
	MethodFlatpak    Method = "flatpak"
	MethodSource     Method = "source"
	MethodAmbiguous  Method = "ambiguous"
	MethodUnknown    Method = "unknown"
)

// DistroInfo holds parsed /etc/os-release metadata.
type DistroInfo struct {
	ID         string `json:"id"`
	IDLike     string `json:"id_like,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	PrettyName string `json:"pretty_name,omitempty"`
}

// Installation describes the verified ownership and context of the running binary.
type Installation struct {
	ExecutablePath  string     `json:"executable_path"`
	ResolvedPath    string     `json:"resolved_path"`
	Version         string     `json:"version"`
	Arch            string     `json:"arch"`
	OS              string     `json:"os"`
	Method          Method     `json:"method"`
	PackageName     string     `json:"package_name,omitempty"`
	HomebrewFormula string     `json:"homebrew_formula,omitempty"`
	Distro          DistroInfo `json:"distro"`
	OtherInstalls   []string   `json:"other_installations,omitempty"`
	Warnings        []string   `json:"warnings,omitempty"`
	Reason          string     `json:"reason,omitempty"`
	InContainer     bool       `json:"in_container,omitempty"`
}

// StandaloneReceipt is an optional hint written by the universal installer for
// standalone installs. It is treated as untrusted until validated against the
// actual binary path and ownership checks.
type StandaloneReceipt struct {
	Schema      string `json:"schema"`
	Method      string `json:"method"`
	BinaryPath  string `json:"binary_path"`
	Version     string `json:"version"`
	Arch        string `json:"arch"`
	InstalledAt string `json:"installed_at,omitempty"`
}

// Env captures injectable host inspection dependencies for unit testing.
type Env struct {
	GOOS         string
	GOARCH       string
	EUID         int
	Version      string
	Executable   func() (string, error)
	EvalSymlinks func(string) (string, error)
	ReadFile     func(string) ([]byte, error)
	Stat         func(string) (os.FileInfo, error)
	Lstat        func(string) (os.FileInfo, error)
	PathEnv      string
	HomeDir      string
	Runner       CommandRunner
}

// DefaultEnv returns an Env wired to the real Linux host.
func DefaultEnv(version string) Env {
	home, _ := os.UserHomeDir()
	return Env{
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		EUID:         os.Geteuid(),
		Version:      version,
		Executable:   os.Executable,
		EvalSymlinks: filepath.EvalSymlinks,
		ReadFile:     os.ReadFile,
		Stat:         os.Stat,
		Lstat:        os.Lstat,
		PathEnv:      os.Getenv("PATH"),
		HomeDir:      home,
		Runner:       OSRunner{},
	}
}

// ParseOSRelease parses /etc/os-release key=value lines safely.
func ParseOSRelease(data []byte) DistroInfo {
	var info DistroInfo
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		switch k {
		case "ID":
			info.ID = strings.ToLower(v)
		case "ID_LIKE":
			info.IDLike = strings.ToLower(v)
		case "VERSION_ID":
			info.VersionID = v
		case "PRETTY_NAME":
			info.PrettyName = v
		}
	}
	return info
}

// ParseStandaloneReceipt strictly decodes an optional standalone metadata file.
func ParseStandaloneReceipt(raw []byte) (StandaloneReceipt, error) {
	if len(raw) == 0 || len(raw) > 16*1024 {
		return StandaloneReceipt{}, fmt.Errorf("invalid standalone metadata size")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r StandaloneReceipt
	if err := dec.Decode(&r); err != nil {
		return StandaloneReceipt{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return StandaloneReceipt{}, fmt.Errorf("trailing JSON in standalone metadata")
	}
	if r.Schema != "lasa.install/v1" || r.Method != "standalone" {
		return StandaloneReceipt{}, fmt.Errorf("unexpected standalone metadata schema or method")
	}
	if !filepath.IsAbs(r.BinaryPath) || strings.Contains(r.BinaryPath, "..") || strings.ContainsRune(r.BinaryPath, 0) {
		return StandaloneReceipt{}, fmt.Errorf("unsafe binary_path in standalone metadata")
	}
	return r, nil
}

// Detect determines the actual ownership of the running LASA executable.
// It never guesses solely from which package managers happen to be installed.
func Detect(ctx context.Context, env Env) (Installation, error) {
	inst := Installation{
		Version: env.Version,
		OS:      env.GOOS,
		Arch:    env.GOARCH,
		Method:  MethodUnknown,
	}

	if env.ReadFile != nil {
		if raw, err := env.ReadFile("/etc/os-release"); err == nil {
			inst.Distro = ParseOSRelease(raw)
		}
	}
	if env.Stat != nil {
		if _, err := env.Stat("/.dockerenv"); err == nil {
			inst.InContainer = true
		} else if _, err := env.Stat("/run/.containerenv"); err == nil {
			inst.InContainer = true
		}
	}

	exePath, err := env.Executable()
	if err != nil {
		return inst, fmt.Errorf("resolve running executable: %w", err)
	}
	// On Linux, a deleted/replaced executable reports " (deleted)" from /proc/self/exe.
	if strings.HasSuffix(exePath, " (deleted)") {
		inst.ExecutablePath = exePath
		inst.Method = MethodAmbiguous
		inst.Reason = "running executable was replaced or deleted on disk; re-run using the installed binary"
		return inst, nil
	}
	inst.ExecutablePath = exePath
	resolved := exePath
	if env.EvalSymlinks != nil {
		if r, err := env.EvalSymlinks(exePath); err == nil && r != "" {
			resolved = r
		}
	}
	inst.ResolvedPath = resolved

	// Check for other LASA binaries on PATH to warn about shadowing / multiple installs.
	inst.OtherInstalls = findOtherInstalls(env, exePath, resolved)
	if len(inst.OtherInstalls) > 0 {
		inst.Warnings = append(inst.Warnings, fmt.Sprintf("multiple lasa binaries found on PATH (%s); update operates only on %s", strings.Join(inst.OtherInstalls, ", "), resolved))
	}

	// Detect Snap or Flatpak confinement explicitly.
	if strings.HasPrefix(resolved, "/snap/") || strings.HasPrefix(exePath, "/snap/") {
		inst.Method = MethodSnap
		inst.Reason = "LASA appears to be managed by Snap; update it with snap refresh"
		return inst, nil
	}
	if strings.HasPrefix(resolved, "/app/") {
		if env.Stat != nil {
			if _, err := env.Stat("/.flatpak-info"); err == nil {
				inst.Method = MethodFlatpak
				inst.Reason = "LASA appears to be managed by Flatpak; update it with flatpak update"
				return inst, nil
			}
		}
	}

	// Query real package databases for ownership of the executable path.
	type ownerHit struct {
		method Method
		pkg    string
	}
	var hits []ownerHit
	candidatePaths := uniqueNonEmpty(exePath, resolved)

	if pkg, ok := queryDPKG(ctx, env.Runner, candidatePaths); ok {
		hits = append(hits, ownerHit{method: MethodAPT, pkg: pkg})
	}
	if pkg, ok := queryRPM(ctx, env.Runner, candidatePaths); ok {
		hits = append(hits, ownerHit{method: selectRPMManager(env.Runner, inst.Distro), pkg: pkg})
	}
	if pkg, ok := queryPacman(ctx, env.Runner, candidatePaths); ok {
		hits = append(hits, ownerHit{method: MethodPacman, pkg: pkg})
	}
	if pkg, ok := queryAPK(ctx, env.Runner, candidatePaths); ok {
		hits = append(hits, ownerHit{method: MethodAPK, pkg: pkg})
	}
	if formula, ok := detectHomebrew(ctx, env, candidatePaths); ok {
		hits = append(hits, ownerHit{method: MethodHomebrew, pkg: formula})
	}

	if len(hits) > 1 {
		var names []string
		for _, h := range hits {
			names = append(names, fmt.Sprintf("%s (%s)", h.method, h.pkg))
		}
		inst.Method = MethodAmbiguous
		inst.Reason = fmt.Sprintf("executable %s is claimed by multiple package managers: %s", resolved, strings.Join(names, ", "))
		return inst, nil
	}
	if len(hits) == 1 {
		hit := hits[0]
		if hit.method == MethodHomebrew {
			inst.Method = MethodHomebrew
			inst.HomebrewFormula = hit.pkg
			inst.PackageName = "lasa"
			return inst, nil
		}
		if hit.pkg != "lasa" {
			inst.Method = MethodAmbiguous
			inst.PackageName = hit.pkg
			inst.Reason = fmt.Sprintf("executable %s is owned by package %q via %s (expected \"lasa\"); refusing to modify an unrelated package", resolved, hit.pkg, hit.method)
			return inst, nil
		}
		inst.Method = hit.method
		inst.PackageName = hit.pkg
		return inst, nil
	}

	// Not owned by any native package manager or Homebrew.
	// If running inside an immutable container image where /usr/bin/lasa or /lasa
	// is baked into the image, refuse in-place self-update.
	if inst.InContainer && !isStandaloneUserPath(resolved, env.HomeDir) && !hasMatchingReceipt(env, resolved) {
		inst.Method = MethodContainer
		inst.Reason = "LASA is running inside a container without a native package manager entry; update by rebuilding or pulling a newer container image"
		return inst, nil
	}

	// Detect development/source builds.
	if parsed, err := ParseVersion(env.Version); err == nil && parsed.IsDev() {
		inst.Method = MethodSource
		inst.Reason = fmt.Sprintf("running development/source build %s at %s; update from source or install a release package", env.Version, resolved)
		return inst, nil
	}
	if isInsideGitCheckout(env, resolved) && !hasMatchingReceipt(env, resolved) {
		inst.Method = MethodSource
		inst.Reason = fmt.Sprintf("executable %s is inside a source checkout; rebuild from source or install a release package", resolved)
		return inst, nil
	}

	// Validate safe standalone binary path (must be a regular file named "lasa"
	// or have a validated standalone receipt matching resolved).
	base := filepath.Base(resolved)
	if base != "lasa" && !hasMatchingReceipt(env, resolved) {
		inst.Method = MethodAmbiguous
		inst.Reason = fmt.Sprintf("executable %s has a renamed binary name and no verified standalone install record; refusing to overwrite", resolved)
		return inst, nil
	}
	if env.Lstat != nil {
		info, err := env.Lstat(resolved)
		if err != nil {
			inst.Method = MethodAmbiguous
			inst.Reason = fmt.Sprintf("cannot inspect executable %s: %v", resolved, err)
			return inst, nil
		}
		if !info.Mode().IsRegular() {
			inst.Method = MethodAmbiguous
			inst.Reason = fmt.Sprintf("executable %s is not a regular file", resolved)
			return inst, nil
		}
	}
	if isStandaloneInstallPath(resolved, env.HomeDir) || hasMatchingReceipt(env, resolved) {
		inst.Method = MethodStandalone
		return inst, nil
	}

	inst.Method = MethodAmbiguous
	inst.Reason = fmt.Sprintf("executable %s is not owned by a recognized package manager or standard standalone install path (~/.local/bin/lasa, /usr/local/bin/lasa)", resolved)
	return inst, nil
}

func queryDPKG(ctx context.Context, runner CommandRunner, paths []string) (string, bool) {
	if runner == nil {
		return "", false
	}
	if _, err := runner.LookPath("dpkg-query"); err != nil {
		return "", false
	}
	for _, p := range paths {
		res, err := runner.Run(ctx, "dpkg-query", []string{"-S", p}, RunOptions{})
		if err != nil || res.ExitCode != 0 {
			continue
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			pkg, ownedPath, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			// dpkg-query may format "pkg:arch: /path" on multiarch systems.
			ownedPath = strings.TrimSpace(ownedPath)
			if strings.Contains(ownedPath, ":") && !strings.HasPrefix(ownedPath, "/") {
				_, ownedPath, ok = strings.Cut(ownedPath, ":")
				if !ok {
					continue
				}
				ownedPath = strings.TrimSpace(ownedPath)
			}
			if ownedPath == p {
				pkg = strings.TrimSpace(pkg)
				// Handle comma-separated owners or multiarch qualifier.
				if i := strings.IndexByte(pkg, ':'); i >= 0 {
					pkg = pkg[:i]
				}
				return pkg, true
			}
		}
	}
	return "", false
}

func queryRPM(ctx context.Context, runner CommandRunner, paths []string) (string, bool) {
	if runner == nil {
		return "", false
	}
	if _, err := runner.LookPath("rpm"); err != nil {
		return "", false
	}
	for _, p := range paths {
		res, err := runner.Run(ctx, "rpm", []string{"-qf", "--queryformat", "%{NAME}\n", p}, RunOptions{})
		if err != nil || res.ExitCode != 0 {
			continue
		}
		name := strings.TrimSpace(strings.Split(res.Stdout, "\n")[0])
		if name != "" && !strings.Contains(name, " ") {
			return name, true
		}
	}
	return "", false
}

func selectRPMManager(runner CommandRunner, distro DistroInfo) Method {
	if strings.Contains(distro.ID, "suse") || strings.Contains(distro.IDLike, "suse") {
		if _, err := runner.LookPath("zypper"); err == nil {
			return MethodRPMZypper
		}
	}
	if _, err := runner.LookPath("dnf"); err == nil {
		return MethodRPMDNF
	}
	if _, err := runner.LookPath("zypper"); err == nil {
		return MethodRPMZypper
	}
	if _, err := runner.LookPath("yum"); err == nil {
		return MethodRPMYUM
	}
	return MethodRPMDNF
}

func queryPacman(ctx context.Context, runner CommandRunner, paths []string) (string, bool) {
	if runner == nil {
		return "", false
	}
	if _, err := runner.LookPath("pacman"); err != nil {
		return "", false
	}
	for _, p := range paths {
		res, err := runner.Run(ctx, "pacman", []string{"-Qoq", p}, RunOptions{})
		if err != nil || res.ExitCode != 0 {
			continue
		}
		name := strings.TrimSpace(strings.Split(res.Stdout, "\n")[0])
		if name != "" && !strings.Contains(name, " ") {
			return name, true
		}
	}
	return "", false
}

func queryAPK(ctx context.Context, runner CommandRunner, paths []string) (string, bool) {
	if runner == nil {
		return "", false
	}
	if _, err := runner.LookPath("apk"); err != nil {
		return "", false
	}
	for _, p := range paths {
		res, err := runner.Run(ctx, "apk", []string{"info", "--who-owns", p}, RunOptions{})
		if err != nil || res.ExitCode != 0 {
			continue
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			// Format: "/usr/bin/lasa is owned by lasa-0.2.2-r0"
			const marker = " is owned by "
			_, after, ok := strings.Cut(line, marker)
			if !ok {
				continue
			}
			pkgVer := strings.TrimSpace(after)
			// Strip "-<version>-r<rel>" from package name.
			name := stripAPKPackageName(pkgVer)
			if name != "" {
				return name, true
			}
		}
	}
	return "", false
}

func stripAPKPackageName(pkgVer string) string {
	// APK full package string is "<name>-<ver>-r<digits>".
	parts := strings.Split(pkgVer, "-")
	if len(parts) >= 3 && isAPKRevision(parts[len(parts)-1]) {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return pkgVer
}

func isAPKRevision(s string) bool {
	if len(s) < 2 || s[0] != 'r' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func detectHomebrew(ctx context.Context, env Env, paths []string) (string, bool) {
	// Fast path: check canonical Homebrew Cellar path structure.
	for _, p := range paths {
		if strings.Contains(p, "/Cellar/lasa/") {
			formula := "jasonachkar/lasa/lasa"
			// If brew is available and we are not root, confirm the actual tap/formula.
			if env.EUID != 0 && env.Runner != nil {
				if _, err := env.Runner.LookPath("brew"); err == nil {
					res, err := env.Runner.Run(ctx, "brew", []string{"info", "--json=v2", "lasa"}, RunOptions{})
					if err == nil && res.ExitCode == 0 {
						if f := parseBrewFullName(res.Stdout); f != "" {
							formula = f
						}
					}
				}
			}
			return formula, true
		}
	}
	return "", false
}

func parseBrewFullName(raw string) string {
	var payload struct {
		Formulae []struct {
			FullName string `json:"full_name"`
			Tap      string `json:"tap"`
			Name     string `json:"name"`
		} `json:"formulae"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return ""
	}
	for _, f := range payload.Formulae {
		if f.Name == "lasa" || strings.HasSuffix(f.FullName, "/lasa") {
			if f.FullName != "" {
				return f.FullName
			}
			if f.Tap != "" && f.Name != "" {
				return f.Tap + "/" + f.Name
			}
		}
	}
	return ""
}

func findOtherInstalls(env Env, exePath, resolved string) []string {
	if env.PathEnv == "" || env.Stat == nil {
		return nil
	}
	seen := map[string]bool{exePath: true, resolved: true}
	var others []string
	for _, dir := range filepath.SplitList(env.PathEnv) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, "lasa")
		info, err := env.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			continue
		}
		candResolved := candidate
		if env.EvalSymlinks != nil {
			if r, err := env.EvalSymlinks(candidate); err == nil && r != "" {
				candResolved = r
			}
		}
		if seen[candidate] || seen[candResolved] {
			continue
		}
		seen[candidate] = true
		seen[candResolved] = true
		others = append(others, candidate)
	}
	return others
}

func isStandaloneUserPath(resolved, home string) bool {
	if home == "" {
		return false
	}
	cleanHome := filepath.Clean(home)
	return resolved == filepath.Join(cleanHome, ".local", "bin", "lasa") ||
		resolved == filepath.Join(cleanHome, "bin", "lasa")
}

func isStandaloneInstallPath(resolved, home string) bool {
	if isStandaloneUserPath(resolved, home) {
		return true
	}
	return resolved == "/usr/local/bin/lasa" || resolved == "/opt/lasa/bin/lasa"
}

func hasMatchingReceipt(env Env, resolved string) bool {
	if env.ReadFile == nil {
		return false
	}
	var candidates []string
	if env.HomeDir != "" {
		candidates = append(candidates, filepath.Join(env.HomeDir, ".local", "share", "lasa", "install.json"))
	}
	candidates = append(candidates, "/usr/local/share/lasa/install.json")
	for _, path := range candidates {
		raw, err := env.ReadFile(path)
		if err != nil {
			continue
		}
		receipt, err := ParseStandaloneReceipt(raw)
		if err != nil {
			continue
		}
		if filepath.Clean(receipt.BinaryPath) == filepath.Clean(resolved) {
			return true
		}
	}
	return false
}

func isInsideGitCheckout(env Env, resolved string) bool {
	if env.Stat == nil {
		return false
	}
	dir := filepath.Dir(resolved)
	for i := 0; i < 6 && dir != "/" && dir != "."; i++ {
		if _, err := env.Stat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		next := filepath.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return false
}

func uniqueNonEmpty(values ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
