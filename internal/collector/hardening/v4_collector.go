//go:build linux

package hardening

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/collector/workloads"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// V4Collector evaluates all declarative Linux v4 control specifications using
// strictly read-only, bounded, zero-subprocess filesystem and procfs/sysfs reads.
type V4Collector struct {
	Root     linux.Reader
	Proc     linux.Reader // optional: nil in offline-root mode
	Sys      linux.Reader // optional: /sys reader
	RootPath string
	HostID   string
}

func (c V4Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "hardening-v4",
		Version:  "2",
		Features: []string{"sysctl-v4", "modprobe-v4", "config-kv-v4", "file-mode-v4", "sys-v4"},
	}
}

func (c V4Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("hardening-v4", "read-only declarative Linux v4 hardening telemetry")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()

	// Cache modprobe lines, loaded modules, sysctl modules_disabled, and resolved effective configs once per scan.
	modprobeText := c.loadAllModprobeText()
	loadedMods, loadedKnown := c.readLoadedModules()
	modulesDisabled := c.readModulesDisabledSysctl()
	type effCacheEntry struct {
		source string
		dirs   map[string]string
		err    error
	}
	effCache := make(map[string]effCacheEntry)
	resolveCached := func(rel string) effCacheEntry {
		if ce, ok := effCache[rel]; ok {
			return ce
		}
		dirs, source, err := resolveEffectiveConfig(c.Root, rel)
		if source == "" {
			source = "/" + rel
		}
		ce := effCacheEntry{dirs: dirs, source: source, err: err}
		effCache[rel] = ce
		return ce
	}

	emit := func(key, val, src string, st domain.State, err error) {
		b.Coverage.Attempted++
		o := domain.Fact(c.HostID, key, val, src, "hardening-v4", st, at)
		o.OSScope = "linux"
		domain.SanitizeObservation(&o)
		switch st {
		case domain.Observed:
			b.Coverage.Successful++
			o.Confidence = "high"
		case domain.NotApplicable:
			b.Coverage.Successful++
			o.Confidence = "high"
			o.ReasonCode = domain.ReasonNotApplicable
		default:
			b.Coverage.Inconclusive++
			if errors.Is(err, workloads.ErrIncludeBudget) {
				o.ReasonCode = domain.ReasonBudgetExhausted
			} else if errors.Is(err, os.ErrPermission) {
				o.ErrorCode = "EACCES"
				o.ReasonCode = domain.ReasonPermissionDenied
			} else if errors.Is(err, os.ErrNotExist) {
				o.ErrorCode = "ENOENT"
				o.ReasonCode = domain.ReasonMissingEvidence
			} else if err != nil {
				o.ReasonCode = domain.ReasonMissingEvidence
			}
		}
		b.Observations = append(b.Observations, o)
	}

	for _, it := range controlspec.LinuxV4 {
		if ctx.Err() != nil {
			break
		}
		switch it.SourceKind {
		case controlspec.LinuxSysctl:
			if c.Proc == nil {
				emit(it.Key, "", "/proc/sys/"+it.Path, domain.Unknown, os.ErrNotExist)
				continue
			}
			raw, err := c.Proc.Read("sys/" + it.Path)
			if err != nil {
				emit(it.Key, "", "/proc/sys/"+it.Path, domain.Unknown, err)
				continue
			}
			emit(it.Key, strings.TrimSpace(string(raw)), "/proc/sys/"+it.Path, domain.Observed, nil)

		case controlspec.LinuxModprobe:
			if modprobeText.err != nil {
				emit(it.Key, "", "/etc/modprobe.d", domain.Unknown, modprobeText.err)
				continue
			}
			ms := evaluateModuleEffective(modprobeText.text, it.Target, loadedMods, loadedKnown, modulesDisabled)
			if ms.loaded {
				emit(it.Key, "false", "/proc/modules", domain.Observed, nil)
				continue
			}
			if ms.modulesDisabled || ms.installBlocked {
				emit(it.Key, "true", "/etc/modprobe.d", domain.Observed, nil)
				continue
			}
			if ms.blacklistedOnly {
				// Blacklist alone does NOT prevent explicit or dependency-triggered loading.
				b.Coverage.Attempted++
				b.Coverage.Inconclusive++
				o := domain.Fact(c.HostID, it.Key, "", "/etc/modprobe.d", "hardening-v4", domain.Unknown, at)
				o.OSScope = "linux"
				o.ReasonCode = domain.ReasonPartialEvidence
				o.Limitations = []string{"blacklist entry alone does not prevent manual or dependency-triggered module loading; add 'install " + it.Target + " /bin/false' or set kernel.modules_disabled=1"}
				b.Observations = append(b.Observations, o)
				continue
			}
			emit(it.Key, "false", "/etc/modprobe.d", domain.Observed, nil)

		case controlspec.LinuxConfigKV, controlspec.LinuxConfigPresence:
			ce := resolveCached(it.Path)
			if errors.Is(ce.err, os.ErrNotExist) && softwareAbsent(c.Root, it.Path) {
				emit(it.Key, "", ce.source, domain.NotApplicable, nil)
				continue
			}
			if ce.err != nil {
				emit(it.Key, "", ce.source, domain.Unknown, ce.err)
				continue
			}
			wantKey := strings.ToLower(it.Target)
			val, found := ce.dirs[wantKey]
			if !found {
				b.Coverage.Attempted++
				o := domain.Fact(c.HostID, it.Key, "", ce.source, "hardening-v4", domain.Unknown, at)
				o.OSScope = "linux"
				if d, ok := controlspec.Defaults[it.ID]; ok {
					o.Value, o.State, o.Derived = d.Value, domain.Observed, true
					o.Confidence, o.Assurance = "high", domain.AssuranceDeclaredConfig
					o.Limitations = []string{controlspec.NotConfiguredDefault + d.Source}
					b.Coverage.Successful++
				} else {
					o.ReasonCode = domain.ReasonNotConfigured
					o.Limitations = []string{controlspec.NotConfiguredUnknown}
					b.Coverage.Inconclusive++
				}
				domain.SanitizeObservation(&o)
				b.Observations = append(b.Observations, o)
				continue
			}
			// Centralized defense-in-depth: never emit raw credential values.
			if it.SourceKind == controlspec.LinuxConfigPresence {
				if val != domain.PresenceAbsent && val != domain.PresenceConfigured {
					emit(it.Key, "", ce.source, domain.Unknown, nil)
					continue
				}
			} else if domain.IsSensitiveKey(it.Key) || domain.IsSensitiveKey(it.Target) {
				val = domain.PresenceState(strings.TrimSpace(val) != "")
			}
			emit(it.Key, val, ce.source, domain.Observed, nil)

		case controlspec.LinuxFileMode:
			statter, ok := c.Root.(linux.Statter)
			if !ok {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, os.ErrPermission)
				continue
			}
			meta, err := statter.StatMeta(it.Path)
			if err != nil {
				if (errors.Is(err, os.ErrNotExist) || os.IsNotExist(err)) && linuxOptionalFileModePath(it.Path) {
					emit(it.Key, "path_absent", "/"+it.Path, domain.NotApplicable, err)
					continue
				}
				emit(it.Key, "", "/"+it.Path, domain.Unknown, err)
				continue
			}
			maxMode, err := strconv.ParseUint(it.Target, 8, 32)
			if err != nil {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, err)
				continue
			}
			modeOK := meta.UID == 0 && (uint64(meta.Mode.Perm())&^maxMode == 0)
			emit(it.Key, strconv.FormatBool(modeOK), "/"+it.Path, domain.Observed, nil)

		case controlspec.LinuxUnitEnabled:
			enabled, err := unitEnabled(c.Root, it.Path, strings.Split(it.Target, ","))
			if err != nil {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, err)
				continue
			}
			emit(it.Key, strconv.FormatBool(enabled), "/"+it.Path, domain.Observed, nil)

		case controlspec.LinuxSysFile:
			if c.Sys == nil {
				emit(it.Key, "", "/sys/"+it.Path, domain.Unknown, os.ErrNotExist)
				continue
			}
			raw, err := c.Sys.Read(it.Path)
			if err != nil {
				// A directory is present only when it exposes something: an
				// unmounted debugfs leaves an empty mount point behind.
				if names, _, listErr := c.Sys.Names(it.Path, 1); listErr == nil && (it.Target == "present" || it.Target == "absent") {
					value := "absent"
					if len(names) > 0 {
						value = "present"
					}
					emit(it.Key, value, "/sys/"+it.Path, domain.Observed, nil)
					continue
				}
				if errors.Is(err, os.ErrNotExist) && it.Target == "absent" {
					emit(it.Key, "absent", "/sys/"+it.Path, domain.Observed, nil)
					continue
				}
				emit(it.Key, "", "/sys/"+it.Path, domain.Unknown, err)
				continue
			}
			emit(it.Key, strings.TrimSpace(string(raw)), "/sys/"+it.Path, domain.Observed, nil)
		}
	}
	return b
}

// unitEnabled reports whether systemctl enable has linked any of the units into
// a boot target. It needs a readable unit directory to say no.
func unitEnabled(root linux.Reader, dir string, units []string) (bool, error) {
	if _, _, err := root.Names(dir, 4096); err != nil {
		return false, err
	}
	for _, target := range []string{"multi-user.target.wants", "sysinit.target.wants"} {
		names, truncated, err := root.Names(dir+"/"+target, 4096)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, name := range names {
			if slices.Contains(units, name) {
				return true, nil
			}
		}
		if truncated {
			return false, workloads.ErrIncludeBudget
		}
	}
	return false, nil
}

func linuxOptionalFileModePath(path string) bool {
	switch path {
	case "etc/at.allow", "etc/bashrc", "etc/bash.bashrc", "etc/hosts.allow", "etc/hosts.deny",
		"etc/securetty", "etc/krb5.conf", "etc/apparmor.d", "etc/docker/daemon.json",
		"etc/containerd/config.toml", "var/log/audit", "etc/pam.conf", "etc/gshadow-",
		"etc/security/opasswd", "etc/motd", "etc/issue.net",
		"etc/systemd/system.conf", "etc/systemd/journald.conf", "etc/systemd/coredump.conf",
		"etc/systemd/logind.conf", "etc/systemd/resolved.conf", "etc/systemd/timesyncd.conf":
		return true
	default:
		return false
	}
}

type cachedFile struct {
	text string
	err  error
}
