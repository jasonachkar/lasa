package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCall struct {
	name string
	args []string
}

type fakeRunner struct {
	paths     map[string]string
	responses map[string]CommandResult
	errors    map[string]error
	handler   func(name string, args []string) (CommandResult, error)
	calls     []fakeCall
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.paths != nil {
		if p, ok := f.paths[name]; ok {
			return p, nil
		}
	}
	if filepath.IsAbs(name) {
		return name, nil
	}
	return "", fmt.Errorf("not found: %s", name)
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, _ RunOptions) (CommandResult, error) {
	f.calls = append(f.calls, fakeCall{name: name, args: append([]string(nil), args...)})
	if f.handler != nil {
		return f.handler(name, args)
	}
	key := name + " " + strings.Join(args, " ")
	if err, ok := f.errors[key]; ok {
		return f.responses[key], err
	}
	if res, ok := f.responses[key]; ok {
		return res, nil
	}
	return CommandResult{ExitCode: 1}, fmt.Errorf("unexpected command: %s", key)
}

func TestParseOSReleaseMatrix(t *testing.T) {
	cases := []struct {
		name      string
		content   string
		wantID    string
		wantVerID string
	}{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n", "ubuntu", "24.04"},
		{"debian", "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n", "debian", "13"},
		{"fedora", "ID=fedora\nVERSION_ID=44\n", "fedora", "44"},
		{"rocky", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\n", "rocky", "9.9"},
		{"amzn", "ID=\"amzn\"\nVERSION_ID=\"2023\"\n", "amzn", "2023"},
		{"opensuse", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"16.0\"\n", "opensuse-leap", "16.0"},
		{"arch", "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n", "arch", ""},
		{"alpine", "ID=alpine\nVERSION_ID=3.23.0\n", "alpine", "3.23.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := ParseOSRelease([]byte(tc.content))
			if info.ID != tc.wantID || info.VersionID != tc.wantVerID {
				t.Fatalf("ParseOSRelease = %+v, want ID=%q VersionID=%q", info, tc.wantID, tc.wantVerID)
			}
		})
	}
}

func TestDetectOwnershipMatrix(t *testing.T) {
	cases := []struct {
		name       string
		exe        string
		resolved   string
		version    string
		osRelease  string
		paths      map[string]string
		responses  map[string]CommandResult
		inDocker   bool
		wantMethod Method
	}{
		{
			name:      "apt_owned",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			paths:     map[string]string{"dpkg-query": "/usr/bin/dpkg-query", "brew": "/home/linuxbrew/.linuxbrew/bin/brew"},
			responses: map[string]CommandResult{
				"dpkg-query -S /usr/bin/lasa": {Stdout: "lasa: /usr/bin/lasa\n", ExitCode: 0},
			},
			wantMethod: MethodAPT,
		},
		{
			name:      "rpm_dnf_owned",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=fedora\nVERSION_ID=44\n",
			paths:     map[string]string{"rpm": "/usr/bin/rpm", "dnf": "/usr/bin/dnf"},
			responses: map[string]CommandResult{
				"rpm -qf --queryformat %{NAME}\n /usr/bin/lasa": {Stdout: "lasa\n", ExitCode: 0},
			},
			wantMethod: MethodRPMDNF,
		},
		{
			name:      "rpm_zypper_owned",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n",
			paths:     map[string]string{"rpm": "/usr/bin/rpm", "zypper": "/usr/bin/zypper"},
			responses: map[string]CommandResult{
				"rpm -qf --queryformat %{NAME}\n /usr/bin/lasa": {Stdout: "lasa\n", ExitCode: 0},
			},
			wantMethod: MethodRPMZypper,
		},
		{
			name:      "pacman_owned",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=arch\n",
			paths:     map[string]string{"pacman": "/usr/bin/pacman"},
			responses: map[string]CommandResult{
				"pacman -Qoq /usr/bin/lasa": {Stdout: "lasa\n", ExitCode: 0},
			},
			wantMethod: MethodPacman,
		},
		{
			name:      "apk_owned",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=alpine\nVERSION_ID=3.23.0\n",
			paths:     map[string]string{"apk": "/sbin/apk"},
			responses: map[string]CommandResult{
				"apk info --who-owns /usr/bin/lasa": {Stdout: "/usr/bin/lasa is owned by lasa-0.2.2-r0\n", ExitCode: 0},
			},
			wantMethod: MethodAPK,
		},
		{
			name:       "homebrew_cellar_symlink",
			exe:        "/home/linuxbrew/.linuxbrew/bin/lasa",
			resolved:   "/home/linuxbrew/.linuxbrew/Cellar/lasa/0.2.2/bin/lasa",
			version:    "0.2.2",
			osRelease:  "ID=ubuntu\n",
			paths:      map[string]string{"dpkg-query": "/usr/bin/dpkg-query"},
			wantMethod: MethodHomebrew,
		},
		{
			name:      "ambiguous_multiple_owners",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=ubuntu\n",
			paths:     map[string]string{"dpkg-query": "/usr/bin/dpkg-query", "rpm": "/usr/bin/rpm"},
			responses: map[string]CommandResult{
				"dpkg-query -S /usr/bin/lasa":                   {Stdout: "lasa: /usr/bin/lasa\n", ExitCode: 0},
				"rpm -qf --queryformat %{NAME}\n /usr/bin/lasa": {Stdout: "lasa\n", ExitCode: 0},
			},
			wantMethod: MethodAmbiguous,
		},
		{
			name:      "unrelated_package_owner",
			exe:       "/usr/bin/lasa",
			resolved:  "/usr/bin/lasa",
			version:   "0.2.2",
			osRelease: "ID=ubuntu\n",
			paths:     map[string]string{"dpkg-query": "/usr/bin/dpkg-query"},
			responses: map[string]CommandResult{
				"dpkg-query -S /usr/bin/lasa": {Stdout: "other-pkg: /usr/bin/lasa\n", ExitCode: 0},
			},
			wantMethod: MethodAmbiguous,
		},
		{
			name:       "dev_source_build",
			exe:        "/home/alice/lasa/bin/lasa",
			resolved:   "/home/alice/lasa/bin/lasa",
			version:    "0.1.0-dev",
			wantMethod: MethodSource,
		},
		{
			name:       "container_image_binary",
			exe:        "/usr/local/bin/lasa",
			resolved:   "/usr/local/bin/lasa",
			version:    "0.2.2",
			inDocker:   true,
			wantMethod: MethodContainer,
		},
		{
			name:       "snap_managed",
			exe:        "/snap/lasa/current/bin/lasa",
			resolved:   "/snap/lasa/current/bin/lasa",
			version:    "0.2.2",
			wantMethod: MethodSnap,
		},
		{
			name:       "standalone_user_local",
			exe:        "/home/alice/.local/bin/lasa",
			resolved:   "/home/alice/.local/bin/lasa",
			version:    "0.2.2",
			wantMethod: MethodStandalone,
		},
		{
			name:       "standalone_system_local",
			exe:        "/usr/local/bin/lasa",
			resolved:   "/usr/local/bin/lasa",
			version:    "0.2.2",
			wantMethod: MethodStandalone,
		},
		{
			name:       "renamed_binary_refused",
			exe:        "/usr/local/bin/lasa-custom",
			resolved:   "/usr/local/bin/lasa-custom",
			version:    "0.2.2",
			wantMethod: MethodAmbiguous,
		},
		{
			name:       "deleted_executable_refused",
			exe:        "/usr/bin/lasa (deleted)",
			resolved:   "/usr/bin/lasa (deleted)",
			version:    "0.2.2",
			wantMethod: MethodAmbiguous,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := Env{
				GOOS:         "linux",
				GOARCH:       "amd64",
				EUID:         1000,
				Version:      tc.version,
				HomeDir:      "/home/alice",
				Executable:   func() (string, error) { return tc.exe, nil },
				EvalSymlinks: func(string) (string, error) { return tc.resolved, nil },
				ReadFile: func(path string) ([]byte, error) {
					if path == "/etc/os-release" {
						return []byte(tc.osRelease), nil
					}
					return nil, os.ErrNotExist
				},
				Stat: func(path string) (os.FileInfo, error) {
					if tc.inDocker && path == "/.dockerenv" {
						return fakeFileInfo{name: ".dockerenv"}, nil
					}
					return nil, os.ErrNotExist
				},
				Lstat: func(path string) (os.FileInfo, error) {
					return fakeFileInfo{name: filepath.Base(path), mode: 0755}, nil
				},
				Runner: &fakeRunner{paths: tc.paths, responses: tc.responses},
			}
			inst, err := Detect(context.Background(), env)
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if inst.Method != tc.wantMethod {
				t.Fatalf("Detect().Method = %s (reason=%q), want %s", inst.Method, inst.Reason, tc.wantMethod)
			}
		})
	}
}

type fakeFileInfo struct {
	name string
	mode os.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 100 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func FuzzParseStandaloneReceipt(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.install/v1","method":"standalone","binary_path":"/usr/local/bin/lasa","version":"0.2.2","arch":"amd64"}`))
	f.Add([]byte(`{"schema":"lasa.install/v1","method":"standalone","binary_path":"../evil"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseStandaloneReceipt(raw)
	})
}

func FuzzParseOSRelease(f *testing.F) {
	f.Add([]byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_ = ParseOSRelease(raw)
	})
}
