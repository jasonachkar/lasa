package config

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Profile           string
	Baseline          string
	BaselineFile      string
	VulnDBPath        string
	VulnPubKey        string // Optional hex-encoded Ed25519 trusted publisher key (enforces signed_manifest)
	IntegrityBaseline string
	OfflineRoot       string
	SensorDuration    time.Duration
	Timeout           time.Duration
	Workers           int
	MaxProcesses      int
	MaxFDs            int
	MaxFiles          int
	MaxDepth          int
	MaxRead           int64
	Roots             []string
	Proc              string
}

// StandardRoots are the default metadata roots inspected by standard, container
// and sensor profiles (metadata only, max depth 2, O_NOFOLLOW).
var StandardRoots = []string{
	"/usr/bin",
	"/usr/sbin",
	"/usr/local/bin",
	"/etc/systemd/system",
	"/usr/lib/systemd/system",
	"/etc/sudoers",
	"/etc/sudoers.d",
	"/etc/ssh",
	"/root/.ssh",
	"/run/docker.sock",
	"/run/containerd/containerd.sock",
}

// DeepAdditionalRoots are carefully scoped privileged metadata roots added by
// the deep profile. LASA reads only inode/permission/xattr metadata, never
// file contents or credentials, and never follows symbolic links.
var DeepAdditionalRoots = []string{
	"/usr/local/sbin",
	"/run/systemd/system",
	"/lib/systemd/system",
	"/usr/local/lib/systemd/system",
	"/etc/cron.d",
	"/etc/cron.daily",
	"/etc/cron.hourly",
	"/etc/cron.weekly",
	"/etc/cron.monthly",
	"/etc/pam.d",
	"/etc/ld.so.conf.d",
	"/run/crio/crio.sock",
	"/run/podman/podman.sock",
}

func Default() Config {
	return ForProfile("standard")
}

// ForProfile returns bounded, profile-specific defaults. Explicit CLI flags
// always take precedence over profile defaults.
func ForProfile(profile string) Config {
	roots := append([]string(nil), StandardRoots...)
	cfg := Config{
		Profile:        profile,
		Baseline:       "auto",
		SensorDuration: 3 * time.Second,
		Timeout:        30 * time.Second,
		Workers:        4,
		MaxProcesses:   4096,
		MaxFDs:         512,
		MaxFiles:       4096,
		MaxDepth:       2,
		MaxRead:        1 << 20,
		Proc:           "/proc",
		Roots:          roots,
	}
	if profile == "deep" {
		cfg.Timeout = 2 * time.Minute
		cfg.Workers = 8
		cfg.MaxProcesses = 16384
		cfg.MaxFDs = 2048
		cfg.MaxFiles = 16384
		cfg.MaxDepth = 3
		cfg.Roots = append(roots, DeepAdditionalRoots...)
	}
	return cfg
}
func (c Config) Validate() error {
	switch c.Profile {
	case "standard", "deep", "container", "sensor":
	default:
		return fmt.Errorf("--profile %q is not supported; use standard, deep, container or sensor", c.Profile)
	}
	switch strings.ToLower(strings.TrimSpace(c.Baseline)) {
	case "", "auto",
		// Linux baselines
		"general", "workstation", "server", "hardened", "container", "wsl",
		// Windows baselines
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-high-security", "windows-cloud-server", "windows-vm",
		"windows-container-host",
		// macOS baselines
		"macos-personal", "macos-developer", "macos-enterprise",
		"macos-high-security", "macos-build-agent", "macos-vm",
		"macos-intel", "macos-apple-silicon":
	default:
		return fmt.Errorf("--baseline %q is not supported; use auto, Linux (general, workstation, server, hardened, container, wsl), Windows (windows-workstation, windows-server, windows-enterprise, windows-high-security, windows-domain-controller, ...), or macOS (macos-personal, macos-developer, macos-enterprise, macos-high-security, ...)", c.Baseline)
	}
	if c.MaxDepth < 0 || c.MaxDepth > 6 {
		return fmt.Errorf("filesystem traversal depth must be between 0 and 6, got %d", c.MaxDepth)
	}
	if c.SensorDuration < time.Millisecond || c.SensorDuration > 10*time.Minute {
		return fmt.Errorf("--sensor-duration must be between 1ms and 10m, got %s", c.SensorDuration)
	}
	if c.Timeout < time.Millisecond || c.Timeout > 24*time.Hour {
		return fmt.Errorf("--timeout must be between 1ms and 24h, got %s", c.Timeout)
	}
	if c.Workers < 1 || c.Workers > 32 {
		return fmt.Errorf("--workers must be between 1 and 32, got %d", c.Workers)
	}
	for _, b := range []struct {
		flag       string
		value, max int
	}{{"--max-processes", c.MaxProcesses, 65536}, {"--max-fds", c.MaxFDs, 65536}, {"--max-files", c.MaxFiles, 100000}} {
		if b.value < 1 || b.value > b.max {
			return fmt.Errorf("%s must be between 1 and %d, got %d", b.flag, b.max, b.value)
		}
	}
	if c.MaxRead < 1024 || c.MaxRead > 16<<20 {
		return fmt.Errorf("metadata read limit must be 1KiB..16MiB")
	}
	// c.Proc is always a POSIX procfs-style path (the only real consumer is
	// internal/application/collectors_linux.go's linux.FS reader), never a
	// native Windows path -- checked with a GOOS-invariant "/"-prefix test,
	// not filepath.IsAbs, which rejects "/proc" on windows (no drive letter)
	// and made config.Default() fail its own Validate() on every real
	// Windows run, confirmed failing by an actual windows-latest CI run.
	if !path.IsAbs(c.Proc) || path.Clean(c.Proc) != c.Proc {
		return fmt.Errorf("proc root must be an absolute, normalized path (for example /proc)")
	}
	if len(c.Roots) > 128 {
		return fmt.Errorf("--roots accepts at most 128 paths, got %d", len(c.Roots))
	}
	for _, p := range c.Roots {
		// path.IsAbs/path.Clean, not filepath's: c.Roots is always a POSIX
		// path (StandardRoots' own /usr/bin, /etc/ssh, ...) regardless of
		// host OS, and filepath.Clean rewrites "/" to "\" on Windows, which
		// made config.Default()'s own StandardRoots fail this exact check
		// on a real windows-latest run.
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
			return fmt.Errorf("--roots entry %q must be an absolute, normalized path narrower than / (for example /etc/ssh)", p)
		}
	}
	if c.OfflineRoot != "" && !filepath.IsAbs(c.OfflineRoot) {
		return fmt.Errorf("--offline-root must be an absolute path, got %q", c.OfflineRoot)
	}
	return nil
}
