//go:build linux

package storage

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
	dirs  map[string][]string
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (m memReader) Names(p string, limit int) ([]string, bool, error) {
	if d, ok := m.dirs[p]; ok {
		return d[:min(limit, len(d))], len(d) > limit, nil
	}
	return nil, false, fs.ErrNotExist
}

type fakeFI struct{ mode fs.FileMode }

func (f fakeFI) Name() string       { return "grub.cfg" }
func (f fakeFI) Size() int64        { return 100 }
func (f fakeFI) Mode() fs.FileMode  { return f.mode }
func (f fakeFI) ModTime() time.Time { return time.Now() }
func (f fakeFI) IsDir() bool        { return false }
func (f fakeFI) Sys() any           { return nil }

func TestStorageCollectorMountsBootAndEncryption(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"proc/mounts":  "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n/dev/sda2 /home ext4 rw,nodev,nosuid 0 0\n",
			"etc/crypttab": "cryptroot UUID=1234 none luks\n",
			"sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": string([]byte{6, 0, 0, 0, 1}),
			"boot/grub/grub.cfg": "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.REDACTED\n",
			"proc/cmdline":       "BOOT_IMAGE=/vmlinuz root=/dev/mapper/cryptroot ro quiet audit=1\n",
		},
		dirs: map[string][]string{
			"sys/firmware/efi/efivars": {"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"},
		},
	}
	stat := func(rel string) (os.FileInfo, error) {
		if rel == "boot/grub/grub.cfg" {
			return fakeFI{mode: 0o600}, nil
		}
		return nil, fs.ErrNotExist
	}
	b := (Collector{Root: root, Stat: stat, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	for _, k := range []string{"mount.tmp.noexec", "mount.dev_shm.noexec", "storage.disk_encryption_detected", "boot.secure_boot", "boot.grub_perms_ok", "boot.grub_password_set", "boot.cmdline_audit_enabled"} {
		if obs[k].Value != "1" {
			t.Errorf("expected %s=1, got %+v", k, obs[k])
		}
	}
	if obs["boot.cmdline_mitigations_off"].Value != "0" {
		t.Fatalf("expected mitigations_off=0, got %+v", obs["boot.cmdline_mitigations_off"])
	}
}

type deniedEFIReader struct {
	memReader
	deny map[string]error
}

func (d deniedEFIReader) Read(p string) ([]byte, error) {
	if err, ok := d.deny[p]; ok {
		return nil, err
	}
	return d.memReader.Read(p)
}

func TestGRUBPasswordCommentsAndSecureBootDenied(t *testing.T) {
	if parseGRUBPasswordSet("# set superusers=\"admin\"\n# password_pbkdf2 admin hash\n") {
		t.Fatal("commented GRUB password lines must not count as configured")
	}
	if parseGRUBPasswordSet("set superusers=\"admin\"\n") {
		t.Fatal("superusers without password_pbkdf2 must not count as configured")
	}
	if parseGRUBPasswordSet("set superusers=\"\"\npassword_pbkdf2 admin hash\n") {
		t.Fatal("empty superusers must not count as configured")
	}
	if !parseGRUBPasswordSet("set superusers=\"admin\" # boot auth\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.REDACTED\n") {
		t.Fatal("valid superusers + password_pbkdf2 should count as configured")
	}

	const efiVar = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
	r := deniedEFIReader{
		memReader: memReader{
			dirs: map[string][]string{
				"sys/firmware/efi/efivars": {"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"},
			},
		},
		deny: map[string]error{efiVar: os.ErrPermission},
	}
	b := (Collector{Root: r, Stat: func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist }, HostID: "h1"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "boot.secure_boot" {
			if o.State != domain.Unknown || o.ErrorCode != "PERMISSION_DENIED" {
				t.Fatalf("expected Unknown(PERMISSION_DENIED) for denied SecureBoot efivar, got %+v", o)
			}
			return
		}
	}
	t.Fatal("missing boot.secure_boot observation")
}

func TestSystemdBootEditorLastWinsAndTPMEventLogDenied(t *testing.T) {
	if parseSystemdBootEditorDisabled("editor no\neditor yes\n") {
		t.Fatal("later editor=yes must override earlier editor=no")
	}
	if !parseSystemdBootEditorDisabled("editor yes\neditor no # lock boot params\n") {
		t.Fatal("later editor=no with comment must disable editor")
	}
	if parseSystemdBootEditorDisabled("# editor no\n") {
		t.Fatal("commented editor=no must not count")
	}

	stat := func(rel string) (os.FileInfo, error) {
		switch rel {
		case "sys/class/tpm/tpm0":
			return fakeFI{mode: 0o755}, nil
		case "sys/kernel/security/tpm0/binary_bios_measurements":
			return nil, os.ErrPermission
		default:
			return nil, fs.ErrNotExist
		}
	}
	b := (Collector{Root: memReader{}, Stat: stat, HostID: "h1"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "boot.tpm_eventlog_present" {
			if o.State != domain.Unknown || o.ErrorCode != "PERMISSION_DENIED" {
				t.Fatalf("expected Unknown(PERMISSION_DENIED) for denied TPM event log, got %+v", o)
			}
			return
		}
	}
	t.Fatal("missing boot.tpm_eventlog_present observation")
}

func TestStorageCmdlineLastWinsAndDMCryptUUIDDetection(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"proc/cmdline":           "audit=1 audit=0 apparmor=0 apparmor=1 selinux=0 selinux=1 enforcing=0 enforcing=1 mitigations=off mitigations=auto,nosmt\n",
			"sys/block/dm-0/dm/uuid": "CRYPT-LUKS2-1234567890-root\n",
			"sys/block/dm-0/dm/name": "root\n",
		},
		dirs: map[string][]string{
			"sys/block": {"dm-0"},
		},
	}
	b := (Collector{
		Root:   root,
		Stat:   func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist },
		HostID: "h1",
	}).Collect(context.Background())

	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["boot.cmdline_audit_enabled"].Value != "0" {
		t.Errorf("audit=0 must override earlier audit=1, got %+v", obs["boot.cmdline_audit_enabled"])
	}
	if obs["boot.cmdline_mac_disabled"].Value != "0" {
		t.Errorf("later apparmor=1/selinux=1/enforcing=1 must override earlier disables, got %+v", obs["boot.cmdline_mac_disabled"])
	}
	if obs["boot.cmdline_mitigations_off"].Value != "0" {
		t.Errorf("later mitigations=auto,nosmt must override earlier mitigations=off, got %+v", obs["boot.cmdline_mitigations_off"])
	}
	if obs["storage.dm_crypt_active"].Value != "1" {
		t.Errorf("expected storage.dm_crypt_active=1, got %+v", obs["storage.dm_crypt_active"])
	}
	if obs["storage.disk_encryption_detected"].Value != "1" {
		t.Errorf("CRYPT-* dm/uuid with custom mapper name 'root' must set storage.disk_encryption_detected=1, got %+v", obs["storage.disk_encryption_detected"])
	}
}
