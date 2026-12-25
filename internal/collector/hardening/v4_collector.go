//go:build linux

package hardening

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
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
		Version:  "1",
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
	rootPath := c.RootPath
	if rootPath == "" {
		rootPath = "/"
	}

	// Cache modprobe lines and config file contents once per scan.
	modprobeText := c.loadModprobeText()
	fileCache := make(map[string]cachedFile)

	readCached := func(rel string) cachedFile {
		if cf, ok := fileCache[rel]; ok {
			return cf
		}
		if c.Root == nil {
			cf := cachedFile{err: os.ErrNotExist}
			fileCache[rel] = cf
			return cf
		}
		raw, err := c.Root.Read(rel)
		cf := cachedFile{text: string(raw), err: err}
		fileCache[rel] = cf
		return cf
	}

	emit := func(key, val, src string, st domain.State, err error) {
		b.Coverage.Attempted++
		o := domain.Fact(c.HostID, key, val, src, "hardening-v4", st, at)
		o.OSScope = "linux"
		switch st {
		case domain.Observed:
			b.Coverage.Successful++
			o.Confidence = "high"
		default:
			b.Coverage.Inconclusive++
			if errors.Is(err, os.ErrPermission) {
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
			disabled := isModuleDisabledInModprobe(modprobeText.text, it.Target)
			emit(it.Key, strconv.FormatBool(disabled), "/etc/modprobe.d", domain.Observed, nil)

		case controlspec.LinuxConfigKV:
			cf := readCached(it.Path)
			if cf.err != nil {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, cf.err)
				continue
			}
			val, found := lookupConfigDirective(cf.text, it.Path, it.Target)
			if !found {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, nil)
				continue
			}
			emit(it.Key, val, "/"+it.Path, domain.Observed, nil)

		case controlspec.LinuxFileMode:
			full := filepath.Join(rootPath, filepath.FromSlash(it.Path))
			fi, err := os.Lstat(full)
			if err != nil {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, err)
				continue
			}
			maxMode, err := strconv.ParseUint(it.Target, 8, 32)
			if err != nil {
				emit(it.Key, "", "/"+it.Path, domain.Unknown, err)
				continue
			}
			ok := true
			if st, okSys := fi.Sys().(*syscall.Stat_t); okSys && st.Uid != 0 {
				ok = false
			}
			if uint64(fi.Mode().Perm())&^maxMode != 0 {
				ok = false
			}
			emit(it.Key, strconv.FormatBool(ok), "/"+it.Path, domain.Observed, nil)

		case controlspec.LinuxSysFile:
			if c.Sys == nil {
				emit(it.Key, "", "/sys/"+it.Path, domain.Unknown, os.ErrNotExist)
				continue
			}
			raw, err := c.Sys.Read(it.Path)
			if err != nil {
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

type cachedFile struct {
	text string
	err  error
}

func (c V4Collector) loadModprobeText() cachedFile {
	if c.Root == nil {
		return cachedFile{err: os.ErrNotExist}
	}
	names, _, err := c.Root.Names("etc/modprobe.d", 128)
	if err != nil {
		return cachedFile{err: err}
	}
	var sb strings.Builder
	for _, n := range names {
		if !strings.HasSuffix(n, ".conf") {
			continue
		}
		if raw, rerr := c.Root.Read("etc/modprobe.d/" + n); rerr == nil {
			sb.Write(raw)
			sb.WriteByte('\n')
		}
	}
	return cachedFile{text: sb.String()}
}

func isModuleDisabledInModprobe(text, mod string) bool {
	target := strings.ToLower(strings.ReplaceAll(mod, "-", "_"))
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if l == "" {
			continue
		}
		fields := strings.Fields(strings.ToLower(l))
		if len(fields) >= 3 && fields[0] == "install" && strings.ReplaceAll(fields[1], "-", "_") == target {
			if strings.Contains(fields[2], "false") || strings.Contains(fields[2], "true") {
				return true
			}
		}
		if len(fields) >= 2 && fields[0] == "blacklist" && strings.ReplaceAll(fields[1], "-", "_") == target {
			return true
		}
	}
	return false
}

func lookupConfigDirective(text, path, directive string) (string, bool) {
	want := strings.ToLower(directive)
	isSudo := strings.HasSuffix(path, "sudoers")
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.SplitN(rawLine, "#", 2)[0])
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if isSudo {
			if !strings.HasPrefix(low, "defaults") {
				continue
			}
			for _, tok := range strings.Fields(low[len("defaults"):]) {
				tok = strings.Trim(tok, ",")
				if tok == "!"+want {
					return "0", true
				}
				if tok == want {
					return "1", true
				}
				if strings.HasPrefix(tok, want+"=") {
					return strings.TrimPrefix(tok, want+"="), true
				}
			}
			continue
		}
		// Handle key = val, key=val, or key val (sshd/login.defs/nginx/redis/etc.).
		if idx := strings.IndexByte(line, '='); idx > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:idx]))
			if k == want {
				v := strings.TrimSpace(strings.Trim(strings.TrimSpace(line[idx+1:]), `";`))
				return v, true
			}
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.ToLower(fields[0]) == want {
			v := strings.Trim(strings.TrimSpace(strings.Join(fields[1:], " ")), `";`)
			return v, true
		}
	}
	return "", false
}
