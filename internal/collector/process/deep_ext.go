//go:build linux

package process

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/elfsec"
)

const (
	maxMapsProcs   = 64
	maxELFBinaries = 32
)

// collectDeepProcessAndELFExtensions inspects bounded runtime process anomalies
// and binary hardening posture:
//   - Running processes whose on-disk executable was deleted (" (deleted)")
//   - Processes mapping deleted shared libraries (pending restart or tampering)
//   - Processes holding writable+executable (rwxp) memory regions
//   - Bounded pure-Go ELF hardening audit (PIE, NX, RELRO, unsafe RPATH) of unique running executables
func (c Collector) collectDeepProcessAndELFExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.Host.ID, key, val, src, "process", st, at))
	}

	deletedExes := []string{}
	deletedLibs := []string{}
	rwxProcs := []string{}
	uniqueExes := map[string]bool{}
	mapsChecked := 0

	for _, p := range b.Processes {
		if isDeletedExecutablePath(p.Executable) {
			deletedExes = append(deletedExes, fmt.Sprintf("%s(pid=%d):%s", p.Name, p.PID, p.Executable))
		} else if strings.HasPrefix(p.Executable, "/") && !strings.HasPrefix(p.Executable, "/proc/") && len(uniqueExes) < maxELFBinaries {
			uniqueExes[p.Executable] = true
		}

		if mapsChecked < maxMapsProcs && c.FS != nil {
			if raw, err := c.FS.Read(strconv.Itoa(p.PID) + "/maps"); err == nil {
				mapsChecked++
				hasDelLib, hasRWX := inspectProcMaps(string(raw))
				if hasDelLib {
					deletedLibs = append(deletedLibs, fmt.Sprintf("%s(pid=%d)", p.Name, p.PID))
				}
				if hasRWX {
					rwxProcs = append(rwxProcs, fmt.Sprintf("%s(pid=%d)", p.Name, p.PID))
				}
			}
		}
	}

	sort.Strings(deletedExes)
	sort.Strings(deletedLibs)
	sort.Strings(rwxProcs)
	fact("proc.deleted_executables_count", strconv.Itoa(len(deletedExes)), "/proc/*/exe", domain.Observed)
	if len(deletedExes) > 0 {
		fact("proc.deleted_executables_detail", strings.Join(capStrings(deletedExes, 10), "; "), "/proc/*/exe", domain.Observed)
	}
	if mapsChecked > 0 {
		fact("proc.deleted_mapped_libs_count", strconv.Itoa(len(deletedLibs)), "/proc/*/maps", domain.Observed)
		if len(deletedLibs) > 0 {
			fact("proc.deleted_mapped_libs_detail", strings.Join(capStrings(deletedLibs, 10), "; "), "/proc/*/maps", domain.Observed)
		}
		fact("proc.rwx_mappings_count", strconv.Itoa(len(rwxProcs)), "/proc/*/maps", domain.Observed)
		if len(rwxProcs) > 0 {
			fact("proc.rwx_mappings_detail", strings.Join(capStrings(rwxProcs, 10), "; "), "/proc/*/maps", domain.Observed)
		}
	}

	// Pure-Go ELF hardening audit of unique running executables (strictly bounded)
	exePaths := make([]string, 0, len(uniqueExes))
	for p := range uniqueExes {
		exePaths = append(exePaths, p)
	}
	sort.Strings(exePaths)

	elfAudited := 0
	nonPIE := []string{}
	execStack := []string{}
	noRELRO := []string{}
	unsafeRPath := []string{}

	for _, ep := range exePaths {
		rep, err := elfsec.AnalyzeFile(ep)
		if err != nil {
			continue
		}
		elfAudited++
		if rep.PIE == elfsec.StateDisabled {
			nonPIE = append(nonPIE, ep)
		}
		if rep.NX == elfsec.StateDisabled {
			execStack = append(execStack, ep)
		}
		if rep.RELRO == "none" {
			noRELRO = append(noRELRO, ep)
		}
		if len(rep.UnsafeRPath) > 0 {
			unsafeRPath = append(unsafeRPath, ep+"("+strings.Join(rep.UnsafeRPath, ",")+")")
		}
	}
	if elfAudited > 0 {
		fact("elf.binaries_audited", strconv.Itoa(elfAudited), "elfsec", domain.Observed)
		fact("elf.non_pie_count", strconv.Itoa(len(nonPIE)), "elfsec", domain.Observed)
		fact("elf.executable_stack_count", strconv.Itoa(len(execStack)), "elfsec", domain.Observed)
		fact("elf.no_relro_count", strconv.Itoa(len(noRELRO)), "elfsec", domain.Observed)
		fact("elf.unsafe_rpath_count", strconv.Itoa(len(unsafeRPath)), "elfsec", domain.Observed)
		if len(unsafeRPath) > 0 {
			fact("elf.unsafe_rpath_detail", strings.Join(capStrings(unsafeRPath, 8), "; "), "elfsec", domain.Observed)
		}
	}
}

func isDeletedExecutablePath(exe string) bool {
	return strings.HasSuffix(exe, " (deleted)")
}

func inspectProcMaps(raw string) (hasDeletedLib bool, hasRWX bool) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		perms := fields[1]
		if len(perms) >= 3 && perms[0] == 'r' && perms[1] == 'w' && perms[2] == 'x' {
			hasRWX = true
		}
		if len(fields) >= 6 {
			pathname := strings.Join(fields[5:], " ")
			if orig, ok := strings.CutSuffix(pathname, " (deleted)"); ok {
				name := path.Base(orig)
				if strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.") {
					hasDeletedLib = true
				}
			}
		}
	}
	return hasDeletedLib, hasRWX
}

func capStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
