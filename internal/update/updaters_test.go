package update

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func testTime() time.Time {
	return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
}

func TestAPTUpdaterCheckAndApply(t *testing.T) {
	t.Run("held_package_respected", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"apt-mark": "/usr/bin/apt-mark", "apt-cache": "/usr/bin/apt-cache"},
			responses: map[string]CommandResult{
				"apt-mark showhold lasa": {Stdout: "lasa\n", ExitCode: 0},
			},
		}
		u := aptUpdater{env: Env{EUID: 1000, Runner: r}}
		res, err := u.Check(context.Background(), Installation{Method: MethodAPT, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusHeld {
			t.Fatalf("status = %s, want held", res.Status)
		}
		if err := u.Apply(context.Background(), Installation{Method: MethodAPT, Version: "0.2.2"}, res); err == nil {
			t.Fatal("expected held package Apply to fail")
		}
	})

	t.Run("cached_update_available_and_apply", func(t *testing.T) {
		policyOut := "lasa:\n  Installed: 0.2.2\n  Candidate: 0.3.0\n  Version table:\n     0.3.0 500\n        500 https://lasa.secureobs.com/apt stable/main amd64 Packages\n"
		r := &fakeRunner{
			paths: map[string]string{
				"apt-mark":  "/usr/bin/apt-mark",
				"apt-cache": "/usr/bin/apt-cache",
				"apt-get":   "/usr/bin/apt-get",
				"sudo":      "/usr/bin/sudo",
			},
			handler: func(name string, args []string) (CommandResult, error) {
				full := name + " " + strings.Join(args, " ")
				switch {
				case full == "apt-mark showhold lasa":
					return CommandResult{Stdout: "", ExitCode: 0}, nil
				case full == "apt-cache policy lasa":
					return CommandResult{Stdout: policyOut, ExitCode: 0}, nil
				case strings.HasPrefix(full, "/usr/bin/sudo -- /usr/bin/apt-get update"):
					return CommandResult{ExitCode: 0}, nil
				case full == "/usr/bin/sudo -- /usr/bin/apt-get install --only-upgrade -y lasa":
					return CommandResult{ExitCode: 0}, nil
				default:
					return CommandResult{ExitCode: 1}, fmt.Errorf("unexpected call: %s", full)
				}
			},
		}
		env := Env{
			EUID:   1000,
			Runner: r,
			Stat: func(path string) (os.FileInfo, error) {
				if path == aptSourceFile {
					return fakeFileInfo{name: "lasa.list", mode: 0644}, nil
				}
				return nil, os.ErrNotExist
			},
		}
		u := aptUpdater{env: env}
		res, err := u.Check(context.Background(), Installation{Method: MethodAPT, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusUpdateAvailable || !res.MetadataCached || res.AvailableVersion != "0.3.0" {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if err := u.Apply(context.Background(), Installation{Method: MethodAPT, Version: "0.2.2"}, res); err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
	})

	t.Run("lock_error_classified", func(t *testing.T) {
		err := classifyPMError("apt-get install", fmt.Errorf("exit 100: Could not get lock /var/lib/dpkg/lock-frontend"))
		if !strings.Contains(err.Error(), "package-manager lock") {
			t.Fatalf("expected lock classification, got: %v", err)
		}
	})
}

func TestRPMUpdaterDNFAndZypper(t *testing.T) {
	t.Run("dnf_update_available", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"dnf": "/usr/bin/dnf"},
			handler: func(name string, args []string) (CommandResult, error) {
				full := name + " " + strings.Join(args, " ")
				switch {
				case strings.Contains(full, "versionlock"):
					return CommandResult{ExitCode: 1}, fmt.Errorf("no versionlock plugin")
				case strings.Contains(full, "check-update"):
					return CommandResult{Stdout: "lasa.x86_64   0.3.0-1   lasa\n", ExitCode: 100}, fmt.Errorf("exit status 100")
				default:
					return CommandResult{ExitCode: 0}, nil
				}
			},
		}
		u := rpmUpdater{env: Env{EUID: 0, Runner: r, Stat: func(p string) (os.FileInfo, error) {
			if p == "/etc/yum.repos.d/lasa.repo" {
				return fakeFileInfo{name: "lasa.repo"}, nil
			}
			return nil, os.ErrNotExist
		}}}
		res, err := u.Check(context.Background(), Installation{Method: MethodRPMDNF, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusUpdateAvailable || res.AvailableVersion != "0.3.0-1" {
			t.Fatalf("unexpected DNF check result: %+v", res)
		}
	})

	t.Run("zypper_lock_respected", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"zypper": "/usr/bin/zypper"},
			responses: map[string]CommandResult{
				"zypper locks": {Stdout: "1 | lasa | package | (any)\n", ExitCode: 0},
			},
		}
		u := rpmUpdater{env: Env{EUID: 0, Runner: r}}
		res, err := u.Check(context.Background(), Installation{Method: MethodRPMZypper, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusHeld {
			t.Fatalf("status = %s, want held", res.Status)
		}
	})

	t.Run("zypper_single_and_multi_repo_formats", func(t *testing.T) {
		singleRepo := "S  | Name | Current Version | Available Version | Arch\n---+------+-----------------+-------------------+--------\nv  | lasa | 0.9.1-1         | 0.9.2-1           | aarch64\n"
		if got := parseZypperUpdates(singleRepo); got != "0.9.2-1" {
			t.Fatalf("single-repo parseZypperUpdates = %q, want 0.9.2-1", got)
		}
		multiRepo := "S | Repository | Name | Current Version | Available Version | Arch\n--+------------+------+-----------------+-------------------+-------\nv | lasa       | lasa | 0.9.1-1         | 0.9.2-1           | x86_64\n"
		if got := parseZypperUpdates(multiRepo); got != "0.9.2-1" {
			t.Fatalf("multi-repo parseZypperUpdates = %q, want 0.9.2-1", got)
		}
	})
}

func TestPacmanUpdaterRefusesPartialUpgrade(t *testing.T) {
	r := &fakeRunner{
		paths: map[string]string{"pacman": "/usr/bin/pacman"},
		responses: map[string]CommandResult{
			"pacman -Si lasa": {Stdout: "Repository      : lasa\nName            : lasa\nVersion         : 0.3.0-1\n", ExitCode: 0},
			"pacman -Qu":      {Stdout: "glibc 2.40-1 -> 2.41-1\nlasa 0.2.2-1 -> 0.3.0-1\n", ExitCode: 0},
		},
	}
	u := pacmanUpdater{env: Env{EUID: 0, Runner: r, Stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }}}
	res, err := u.Check(context.Background(), Installation{Method: MethodPacman, Version: "0.2.2"}, CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUpdateAvailable || len(res.Warnings) == 0 {
		t.Fatalf("expected partial-upgrade warning, got: %+v", res)
	}
	if err := u.Apply(context.Background(), Installation{Method: MethodPacman, Version: "0.2.2"}, res); err == nil || !strings.Contains(err.Error(), "pacman -Syu") {
		t.Fatalf("expected Apply to refuse unsafe partial upgrade and mention pacman -Syu, got: %v", err)
	}
}

func TestPacmanUpdaterDetectsLock(t *testing.T) {
	u := pacmanUpdater{env: Env{EUID: 0, Stat: func(p string) (os.FileInfo, error) {
		if p == pacmanLockFile {
			return fakeFileInfo{name: "db.lck"}, nil
		}
		return nil, os.ErrNotExist
	}}}
	res, err := u.Check(context.Background(), Installation{Method: MethodPacman, Version: "0.2.2"}, CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusLocked {
		t.Fatalf("status = %s, want locked", res.Status)
	}
}

func TestAPKUpdaterWorldPinAndPolicy(t *testing.T) {
	t.Run("world_pin_respected", func(t *testing.T) {
		u := apkUpdater{env: Env{
			EUID: 0,
			ReadFile: func(p string) ([]byte, error) {
				if p == "/etc/apk/world" {
					return []byte("alpine-base\nlasa=0.2.2-r0\n"), nil
				}
				return nil, os.ErrNotExist
			},
		}}
		res, err := u.Check(context.Background(), Installation{Method: MethodAPK, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusHeld {
			t.Fatalf("status = %s, want held", res.Status)
		}
	})

	t.Run("policy_detects_upgrade", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"apk": "/sbin/apk"},
			responses: map[string]CommandResult{
				"apk policy lasa": {Stdout: "lasa policy:\n  0.2.2-r0:\n    lib/apk/db/installed\n  0.3.0-r0:\n    https://lasa.secureobs.com/alpine\n", ExitCode: 0},
			},
		}
		u := apkUpdater{env: Env{EUID: 0, Runner: r, ReadFile: func(string) ([]byte, error) { return []byte("lasa\n"), nil }}}
		res, err := u.Check(context.Background(), Installation{Method: MethodAPK, Version: "0.2.2"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusUpdateAvailable || res.AvailableVersion != "0.3.0-r0" {
			t.Fatalf("unexpected APK check result: %+v", res)
		}
	})
}

func TestHomebrewUpdaterRefusesRootAndPin(t *testing.T) {
	uRoot := homebrewUpdater{env: Env{EUID: 0}}
	res, err := uRoot.Check(context.Background(), Installation{Method: MethodHomebrew, Version: "0.2.2"}, CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUnsupported || !strings.Contains(res.Detail, "root") {
		t.Fatalf("expected root refusal, got: %+v", res)
	}
	if err := uRoot.Apply(context.Background(), Installation{Method: MethodHomebrew, Version: "0.2.2"}, res); err == nil {
		t.Fatal("expected root Apply to fail")
	}

	r := &fakeRunner{
		paths: map[string]string{"brew": "/home/linuxbrew/.linuxbrew/bin/brew"},
		responses: map[string]CommandResult{
			"brew info --json=v2 jasonachkar/lasa/lasa": {
				Stdout:   `{"formulae":[{"versions":{"stable":"0.3.0"},"pinned":false}]}`,
				ExitCode: 0,
			},
			"brew update":                        {ExitCode: 0},
			"brew upgrade jasonachkar/lasa/lasa": {ExitCode: 0},
		},
	}
	uUser := homebrewUpdater{env: Env{EUID: 1000, Runner: r}}
	res, err = uUser.Check(context.Background(), Installation{Method: MethodHomebrew, Version: "0.2.2", HomebrewFormula: "jasonachkar/lasa/lasa"}, CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUpdateAvailable || res.AvailableVersion != "0.3.0" {
		t.Fatalf("unexpected brew check result: %+v", res)
	}
	if err := uUser.Apply(context.Background(), Installation{Method: MethodHomebrew, Version: "0.2.2", HomebrewFormula: "jasonachkar/lasa/lasa"}, res); err != nil {
		t.Fatalf("brew Apply failed: %v", err)
	}
}

func TestRPMZypperYUMAndAPKAndPacmanApply(t *testing.T) {
	t.Run("zypper_check_refresh_and_apply", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"zypper": "/usr/bin/zypper"},
			responses: map[string]CommandResult{
				"zypper locks": {Stdout: "", ExitCode: 0},
				"/usr/bin/zypper --non-interactive refresh lasa":            {ExitCode: 0},
				"zypper --no-refresh list-updates -r lasa":                  {Stdout: "v | lasa | lasa | 0.2.2-1 | 0.3.0-1 | x86_64\n", ExitCode: 0},
				"/usr/bin/zypper --non-interactive update --repo lasa lasa": {ExitCode: 0},
			},
		}
		u := rpmUpdater{env: Env{EUID: 0, Runner: r, Stat: func(p string) (os.FileInfo, error) {
			if p == "/etc/zypp/repos.d/lasa.repo" {
				return fakeFileInfo{name: "lasa.repo"}, nil
			}
			return nil, os.ErrNotExist
		}}}
		inst := Installation{Method: MethodRPMZypper, Version: "0.2.2"}
		res, err := u.Check(context.Background(), inst, CheckOptions{Refresh: true})
		if err != nil || res.Status != StatusUpdateAvailable || res.AvailableVersion != "0.3.0-1" {
			t.Fatalf("unexpected zypper check: %+v, %v", res, err)
		}
		if err := u.Apply(context.Background(), inst, res); err != nil {
			t.Fatalf("zypper Apply failed: %v", err)
		}
	})

	t.Run("dnf_and_yum_apply", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"dnf": "/usr/bin/dnf", "yum": "/usr/bin/yum"},
			responses: map[string]CommandResult{
				"/usr/bin/dnf upgrade -y --refresh --repo=lasa lasa":            {ExitCode: 0},
				"/usr/bin/yum update -y --disablerepo=* --enablerepo=lasa lasa": {ExitCode: 0},
			},
		}
		u := rpmUpdater{env: Env{EUID: 0, Runner: r, Stat: func(p string) (os.FileInfo, error) {
			if p == "/etc/yum.repos.d/lasa.repo" {
				return fakeFileInfo{name: "lasa.repo"}, nil
			}
			return nil, os.ErrNotExist
		}}}
		if err := u.Apply(context.Background(), Installation{Method: MethodRPMDNF, Version: "0.2.2"}, CheckResult{Status: StatusUpdateAvailable}); err != nil {
			t.Fatalf("dnf Apply: %v", err)
		}
		if err := u.Apply(context.Background(), Installation{Method: MethodRPMYUM, Version: "0.2.2"}, CheckResult{Status: StatusUpdateAvailable}); err != nil {
			t.Fatalf("yum Apply: %v", err)
		}
	})

	t.Run("apk_refresh_and_apply", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"apk": "/sbin/apk"},
			responses: map[string]CommandResult{
				"/sbin/apk update":       {ExitCode: 0},
				"/sbin/apk upgrade lasa": {ExitCode: 0},
				"apk policy lasa":        {Stdout: "lasa policy:\n  0.2.2-r0:\n  0.3.0-r0:\n", ExitCode: 0},
			},
		}
		u := apkUpdater{env: Env{EUID: 0, Runner: r, ReadFile: func(string) ([]byte, error) { return []byte("lasa\n"), nil }}}
		inst := Installation{Method: MethodAPK, Version: "0.2.2"}
		res, err := u.Check(context.Background(), inst, CheckOptions{Refresh: true})
		if err != nil || res.Status != StatusUpdateAvailable {
			t.Fatalf("apk check: %+v, %v", res, err)
		}
		if err := u.Apply(context.Background(), inst, res); err != nil {
			t.Fatalf("apk Apply: %v", err)
		}
	})

	t.Run("pacman_clean_apply", func(t *testing.T) {
		r := &fakeRunner{
			paths: map[string]string{"pacman": "/usr/bin/pacman"},
			responses: map[string]CommandResult{
				"pacman -Qu": {Stdout: "lasa 0.2.2-1 -> 0.3.0-1\n", ExitCode: 0},
				"/usr/bin/pacman -S --needed --noconfirm lasa": {ExitCode: 0},
			},
		}
		u := pacmanUpdater{env: Env{EUID: 0, Runner: r, Stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }}}
		if err := u.Apply(context.Background(), Installation{Method: MethodPacman, Version: "0.2.2"}, CheckResult{Status: StatusUpdateAvailable}); err != nil {
			t.Fatalf("pacman clean Apply: %v", err)
		}
	})
}

func TestSanitizedEnvAndNoticeCache(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("BASH_ENV", "/tmp/evil.sh")
	t.Setenv("TERM", "xterm-256color")
	env := sanitizedEnv(true, []string{"EXTRA_OK=1"})
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "LD_PRELOAD") || strings.Contains(joined, "BASH_ENV") {
		t.Fatalf("hostile env leaked into sanitizedEnv:\n%s", joined)
	}
	if !strings.Contains(joined, "DEBIAN_FRONTEND=noninteractive") || !strings.Contains(joined, "EXTRA_OK=1") {
		t.Fatalf("expected sanitized fields missing:\n%s", joined)
	}

	home := t.TempDir()
	now := t.TempDir()
	_ = now
	// Default: LASA_UPDATE_NOTICE unset => no notice.
	t.Setenv("LASA_UPDATE_NOTICE", "")
	WriteNoticeCache(home, "0.2.2", "0.3.0", testTime())
	if msg := ReadCachedNotice(home, "0.2.2", testTime()); msg != "" {
		t.Fatalf("expected empty notice without opt-in, got %q", msg)
	}
	t.Setenv("LASA_UPDATE_NOTICE", "1")
	if msg := ReadCachedNotice(home, "0.2.2", testTime()); !strings.Contains(msg, "0.3.0") {
		t.Fatalf("expected opt-in cached notice, got %q", msg)
	}
	if msg := ReadCachedNotice(home, "0.3.0", testTime()); msg != "" {
		t.Fatalf("expected no notice when already current, got %q", msg)
	}
}
