package update

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CommandResult captures bounded output from an external tool invocation.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// CommandRunner executes external tools using explicit argument arrays (never a shell).
type CommandRunner interface {
	Run(ctx context.Context, name string, args []string, opts RunOptions) (CommandResult, error)
	LookPath(name string) (string, error)
}

// RunOptions controls execution boundaries for an external command.
type RunOptions struct {
	Privileged bool // use sanitized environment and trusted binary resolution
	StreamOut  io.Writer
	StreamErr  io.Writer
	Stdin      io.Reader
	ExtraEnv   []string // explicit KEY=VALUE pairs added to the sanitized environment
}

// trustedSystemDirs is the fixed search order for package managers and sudo.
// Inherited user PATH entries are never trusted when resolving privileged tools.
var trustedSystemDirs = []string{
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// OSRunner invokes real OS commands via os/exec without shell interpolation.
type OSRunner struct {
	TrustedDirs []string
}

func (r OSRunner) trustedDirs() []string {
	if len(r.TrustedDirs) > 0 {
		return r.TrustedDirs
	}
	return trustedSystemDirs
}

// LookPath resolves a system command strictly within trusted directories when
// available, falling back to PATH only for user-scoped tools like brew.
func (r OSRunner) LookPath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("invalid executable name")
	}
	if filepath.IsAbs(name) {
		info, err := os.Stat(name)
		if err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			return "", fmt.Errorf("executable not found: %s", name)
		}
		return name, nil
	}
	if strings.ContainsRune(name, '/') {
		return "", fmt.Errorf("relative executable path refused: %s", name)
	}
	for _, dir := range r.trustedDirs() {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	if name == "brew" {
		// Linuxbrew lives under /home/linuxbrew/.linuxbrew/bin or ~/.linuxbrew/bin.
		for _, candidate := range []string{
			"/home/linuxbrew/.linuxbrew/bin/brew",
			"/opt/homebrew/bin/brew",
		} {
			info, err := os.Stat(candidate)
			if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
				return candidate, nil
			}
		}
		return exec.LookPath(name)
	}
	return "", fmt.Errorf("trusted system binary not found: %s", name)
}

// Run executes name with args using a sanitized environment.
func (r OSRunner) Run(ctx context.Context, name string, args []string, opts RunOptions) (CommandResult, error) {
	resolved, err := r.LookPath(name)
	if err != nil {
		return CommandResult{ExitCode: 127}, err
	}
	// Reject NUL bytes in any argument.
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return CommandResult{ExitCode: 2}, fmt.Errorf("invalid NUL byte in command argument")
		}
	}

	cmd := exec.CommandContext(ctx, resolved, args...) // #nosec G204 -- resolved by LookPath from trusted system locations; argv only, no shell
	cmd.Env = sanitizedEnv(opts.Privileged, opts.ExtraEnv)
	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}

	var stdout, stderr bytes.Buffer
	if opts.StreamOut != nil {
		cmd.Stdout = io.MultiWriter(&stdout, opts.StreamOut)
	} else {
		cmd.Stdout = &stdout
	}
	if opts.StreamErr != nil {
		cmd.Stderr = io.MultiWriter(&stderr, opts.StreamErr)
	} else {
		cmd.Stderr = &stderr
	}

	err = cmd.Run()
	res := CommandResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = 1
		}
	}
	return res, err
}

// sanitizedEnv constructs a minimal, clean environment free of injection
// vectors (LD_PRELOAD, BASH_ENV, untrusted PATH, IFS, etc.).
func sanitizedEnv(privileged bool, extra []string) []string {
	env := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
	}
	if privileged {
		env = append(env, "DEBIAN_FRONTEND=noninteractive")
	}
	// Preserve a tiny allowlist of non-security-sensitive context variables.
	keep := []string{"TERM", "NO_COLOR"}
	if !privileged {
		keep = append(keep, "HOME", "USER", "LOGNAME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
			"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
			"HOMEBREW_PREFIX", "HOMEBREW_CELLAR", "HOMEBREW_REPOSITORY", "HOMEBREW_NO_AUTO_UPDATE")
	}
	for _, key := range keep {
		if val, ok := os.LookupEnv(key); ok && !strings.ContainsRune(val, 0) {
			env = append(env, key+"="+val)
		}
	}
	for _, kv := range extra {
		if strings.Contains(kv, "=") && !strings.ContainsRune(kv, 0) {
			env = append(env, kv)
		}
	}
	return env
}

// prefixSudo prepends /usr/bin/sudo with explicit non-shell flags when euid != 0.
func prefixSudo(runner CommandRunner, euid int, cmd string, args []string) (string, []string, error) {
	resolvedCmd, err := runner.LookPath(cmd)
	if err != nil {
		return "", nil, err
	}
	if euid == 0 {
		return resolvedCmd, args, nil
	}
	sudoPath, err := runner.LookPath("sudo")
	if err != nil {
		return "", nil, fmt.Errorf("root privileges are required and sudo is not available; re-run as root")
	}
	full := make([]string, 0, len(args)+2)
	full = append(full, "--", resolvedCmd)
	full = append(full, args...)
	return sudoPath, full, nil
}
