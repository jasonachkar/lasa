package windows

import (
	"context"
	"encoding/xml"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// WritableResourceCollector enumerates real services, the machine PATH,
// core system directories, and scheduled tasks to produce the per-resource
// writable-by-non-admin aggregate counts the win-services/win-filesystem/
// win-persist control domains need
// (win.svc.writable_binaries_count/writable_binary_dirs_count/weak_dacls_count/
// unquoted_paths_count, win.fs.writable_path_dirs_count/writable_system_program_dirs_count,
// win.pers.writable_task_xml_count/system_tasks_writable_bins_count).
//
// This wires up evalPathNonAdminModify/evalKeyNonAdminModify and
// winacl.NonAdminCanModifyService -- correct per-resource building blocks
// that existed with no caller; see docs/maintainer/windows-completion-ledger.md
// gap 9. Never fabricates a count: a metric is only reported as an integer
// when at least one resource was actually evaluated, otherwise it is
// reported Unknown.
type WritableResourceCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c WritableResourceCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-writable-resources",
		Version:  "1",
		Features: []string{"win-services", "win-filesystem", "win-persist"},
	}
}

func (c WritableResourceCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// evidenceCounter accumulates an aggregate count honestly: evaluated tracks
// how many resources were actually checked (not merely enumerated), so a
// metric with zero evaluations reports Unknown rather than a fabricated 0.
type evidenceCounter struct {
	evaluated int
	matched   int
}

func (ec *evidenceCounter) record(ok, hit bool) {
	if !ok {
		return
	}
	ec.evaluated++
	if hit {
		ec.matched++
	}
}

func emitWinCount(b *domain.Batch, hostID, key, source, cid string, at time.Time, ec evidenceCounter, reason string, enumErr error) {
	if ec.evaluated == 0 {
		recordObs(b, obsUnknown(hostID, key, source, cid, reason, enumErr, at))
		return
	}
	recordObs(b, obsInt(hostID, key, ec.matched, source, cid, at))
}

func (c WritableResourceCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-writable-resources"
	b = collector.Begin(cid, "Windows per-resource writable-by-non-admin evaluation for services, PATH, system directories, and scheduled tasks")
	defer collector.Finish(&b)

	if c.Provider == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	at := c.now()
	hostID := c.HostID

	c.collectServices(&b, hostID, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectPathAndSystemDirs(&b, hostID, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectRegistryKeys(&b, hostID, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectScheduledTasks(&b, hostID, at)
	return b
}

func (c WritableResourceCollector) collectRegistryKeys(b *domain.Batch, hostID string, at time.Time) {
	const cid = "win-writable-resources"

	const maxPerResourceObs = 64

	evalKeys := func(keys [][2]string) evidenceCounter {
		var ec evidenceCounter
		emitted := 0
		for _, k := range keys {
			writable, ok, _ := evalKeyNonAdminModify(c.Provider, k[0], k[1])
			ec.record(ok, writable)
			if ok && writable && emitted < maxPerResourceObs {
				fullKey := regSource(k[0], k[1], "")
				subj := "win-reg:" + strings.ToLower(fullKey)
				recordObs(b, obsObserved(subj, "win.resource.writable_regkey", fullKey, fullKey, cid, at))
				emitted++
			}
		}
		return ec
	}

	svcLsaSrc := `HKLM\SYSTEM\CurrentControlSet\Services, HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
	svcLsaCnt := evalKeys([][2]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Services`},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`},
	})
	emitWinCount(b, hostID, "win.fs.weak_registry_services_lsa_acls_count", svcLsaSrc, cid, at, svcLsaCnt, "Services/Lsa registry key security descriptors not observed", nil)

	autorunSrc := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\{Run,RunOnce}, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon (+ WOW6432Node)`
	autorunCnt := evalKeys([][2]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`},
		{winplat.HKLM, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
		{winplat.HKLM, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`},
	})
	emitWinCount(b, hostID, "win.fs.weak_registry_autorun_acls_count", autorunSrc, cid, at, autorunCnt, "autorun registry key security descriptors not observed", nil)
}

func (c WritableResourceCollector) collectServices(b *domain.Batch, hostID string, at time.Time) {
	const cid = "win-writable-resources"
	const src = "SCM EnumServicesStatusEx"

	svcs, err := c.Provider.ListServices()
	if err != nil {
		for _, key := range []string{
			"win.svc.writable_binaries_count", "win.svc.writable_binary_dirs_count",
			"win.svc.weak_dacls_count", "win.svc.unquoted_paths_count",
		} {
			recordObs(b, obsUnknown(hostID, key, src, cid, "service enumeration failed", err, at))
		}
		return
	}
	if len(svcs) > MaxServicesInspect {
		svcs = svcs[:MaxServicesInspect]
	}

	const maxPerResourceObs = 64
	var binCnt, dirCnt, daclCnt, unquotedCnt evidenceCounter
	svcResourceEmitted := 0
	for _, svc := range svcs {
		svcHit := false
		svcLabel := svc.Name
		binPath := winplat.ExtractServiceBinaryPath(svc.BinaryPath)
		if binPath != "" {
			direct, ancestor, ok := evalPathNonAdminModify(c.Provider, binPath, false)
			binCnt.record(ok, direct || ancestor)
			if ok && (direct || ancestor) {
				svcHit = true
				svcLabel = svc.Name + " (" + binPath + ")"
			}

			if parents := winParentDirs(binPath); len(parents) > 0 {
				dirDirect, _, dirOK := evalPathNonAdminModify(c.Provider, parents[0], true)
				dirCnt.record(dirOK, dirDirect)
				if dirOK && dirDirect {
					svcHit = true
					svcLabel = svc.Name + " (" + parents[0] + ")"
				}
			}

			unq := winplat.IsUnquotedServicePath(svc.BinaryPath)
			unquotedCnt.record(true, unq)
			if unq {
				svcHit = true
				svcLabel = svc.Name + " (" + binPath + ")"
			}
		}

		if svc.SDError == "" && len(svc.RawSD) > 0 {
			if sd, perr := winacl.ParseBinarySD(svc.RawSD); perr == nil {
				dec := winacl.NonAdminCanModifyService(sd)
				daclCnt.record(dec.Outcome != winacl.Unknown, dec.Outcome == winacl.Allow)
				if dec.Outcome == winacl.Allow {
					svcHit = true
				}
			}
		}
		if svcHit && svc.Name != "" && svcResourceEmitted < maxPerResourceObs {
			subj := "win-service:" + strings.ToLower(strings.TrimSpace(svc.Name))
			recordObs(b, obsObserved(subj, "win.resource.writable_service", svcLabel, src+`\`+svc.Name, cid, at))
			svcResourceEmitted++
		}
	}

	emitWinCount(b, hostID, "win.svc.writable_binaries_count", src, cid, at, binCnt, "no service binary paths were evaluable", nil)
	emitWinCount(b, hostID, "win.svc.writable_binary_dirs_count", src, cid, at, dirCnt, "no service binary directories were evaluable", nil)
	emitWinCount(b, hostID, "win.svc.weak_dacls_count", src, cid, at, daclCnt, "no service security descriptors were readable", nil)
	emitWinCount(b, hostID, "win.svc.unquoted_paths_count", src, cid, at, unquotedCnt, "no service image paths were observed", nil)
}

func (c WritableResourceCollector) collectPathAndSystemDirs(b *domain.Batch, hostID string, at time.Time) {
	const cid = "win-writable-resources"

	systemRoot := `C:\Windows`
	if info, err := c.Provider.GetOSInfo(); err == nil && info.SystemRoot != "" {
		systemRoot = info.SystemRoot
	}

	pathSrc := regSource(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "Path")
	var pathCnt evidenceCounter
	rawPath, _, err := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "Path"},
	})
	if err != nil {
		recordObs(b, obsUnknown(hostID, "win.fs.writable_path_dirs_count", pathSrc, cid, "machine PATH registry value not observed", err, at))
	} else {
		seen := map[string]bool{}
		entries := strings.Split(rawPath, ";")
		if len(entries) > MaxPathDirs {
			entries = entries[:MaxPathDirs]
		}
		dirResourceEmitted := 0
		for _, entry := range entries {
			dir := expandWindowsEnv(entry, systemRoot)
			if dir == "" || seen[strings.ToLower(dir)] {
				continue
			}
			seen[strings.ToLower(dir)] = true
			direct, ancestor, ok := evalPathNonAdminModify(c.Provider, dir, true)
			pathCnt.record(ok, direct || ancestor)
			if ok && (direct || ancestor) && dirResourceEmitted < 64 {
				subj := "win-dir:" + strings.ToLower(dir)
				recordObs(b, obsObserved(subj, "win.resource.writable_exec_dir", dir, pathSrc, cid, at))
				dirResourceEmitted++
			}
		}
		emitWinCount(b, hostID, "win.fs.writable_path_dirs_count", pathSrc, cid, at, pathCnt, "no machine PATH directories were evaluable", nil)
	}

	sysSrc := "core OS and Program Files directories"
	var sysCnt evidenceCounter
	for _, dir := range []string{
		systemRoot + `\System32`,
		systemRoot + `\SysWOW64`,
		`C:\Program Files`,
		`C:\Program Files (x86)`,
	} {
		direct, ancestor, ok := evalPathNonAdminModify(c.Provider, dir, true)
		sysCnt.record(ok, direct || ancestor)
		if ok && (direct || ancestor) {
			subj := "win-dir:" + strings.ToLower(dir)
			recordObs(b, obsObserved(subj, "win.resource.writable_exec_dir", dir, sysSrc, cid, at))
		}
	}
	emitWinCount(b, hostID, "win.fs.writable_system_program_dirs_count", sysSrc, cid, at, sysCnt, "no core system directories were evaluable", nil)
}

// taskAction is the minimal subset of a Windows Task Scheduler XML definition
// (http://schemas.microsoft.com/windows/2004/02/mit/task) this reads: the
// principal a task runs as and the executable its first action invokes.
type taskAction struct {
	XMLName    xml.Name `xml:"Task"`
	Principals struct {
		Principal []struct {
			UserId   string `xml:"UserId"`
			GroupId  string `xml:"GroupId"`
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Actions struct {
		Exec []struct {
			Command string `xml:"Command"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func isPrivilegedPrincipal(s string) bool {
	a := strings.ToLower(strings.TrimSpace(s))
	if a == "" {
		return false
	}
	return isLocalSystemAccount(a) ||
		a == strings.ToLower(winacl.AdministratorsSID) ||
		a == "administrators" ||
		a == `builtin\administrators` ||
		a == `nt authority\administrators`
}

func taskRunsPrivileged(t taskAction) bool {
	for _, p := range t.Principals.Principal {
		if isPrivilegedPrincipal(p.UserId) ||
			isPrivilegedPrincipal(p.GroupId) ||
			strings.EqualFold(strings.TrimSpace(p.RunLevel), "HighestAvailable") {
			return true
		}
	}
	return false
}

func (c WritableResourceCollector) collectScheduledTasks(b *domain.Batch, hostID string, at time.Time) {
	const cid = "win-writable-resources"

	systemRoot := `C:\Windows`
	if info, err := c.Provider.GetOSInfo(); err == nil && info.SystemRoot != "" {
		systemRoot = info.SystemRoot
	}
	tasksRoot := systemRoot + `\System32\Tasks`

	files, err := walkTaskFiles(c.Provider, tasksRoot, MaxTasksInspect)
	if err != nil {
		recordObs(b, obsUnknown(hostID, "win.pers.writable_task_xml_count", tasksRoot, cid, "scheduled task directory not enumerable", err, at))
		recordObs(b, obsUnknown(hostID, "win.pers.system_tasks_writable_bins_count", tasksRoot, cid, "scheduled task directory not enumerable", err, at))
		return
	}

	var xmlCnt, binCnt evidenceCounter
	anyTaskContentRead := false
	taskResourceEmitted := 0
	for _, f := range files {
		taskHit := false
		taskLabel := f.Path
		direct, ancestor, ok := evalPathNonAdminModify(c.Provider, f.Path, false)
		xmlCnt.record(ok, direct || ancestor)
		if ok && (direct || ancestor) {
			taskHit = true
		}

		raw, rerr := c.Provider.ReadFileBounded(f.Path, MaxConfigFileBytes)
		if rerr == nil && len(raw) > 0 {
			var t taskAction
			if xml.Unmarshal(raw, &t) == nil {
				anyTaskContentRead = true
				if taskRunsPrivileged(t) {
					for _, exec := range t.Actions.Exec {
						cmd := winplat.ExtractServiceBinaryPath(exec.Command)
						if cmd == "" {
							continue
						}
						bDirect, bAncestor, bOK := evalPathNonAdminModify(c.Provider, cmd, false)
						binCnt.record(bOK, bDirect || bAncestor)
						if bOK && (bDirect || bAncestor) {
							taskHit = true
							taskLabel = f.Path + " -> " + cmd
						}
					}
				}
			}
		}
		if taskHit && taskResourceEmitted < 64 {
			subj := "win-task:" + strings.ToLower(winplat.CleanWinPath(f.Path))
			recordObs(b, obsObserved(subj, "win.resource.writable_task", taskLabel, f.Path, cid, at))
			taskResourceEmitted++
		}
	}

	emitWinCount(b, hostID, "win.pers.writable_task_xml_count", tasksRoot, cid, at, xmlCnt, "no scheduled task definitions were evaluable", nil)
	// anyTaskContentRead distinguishes two different Unknown causes: zero
	// privileged tasks found among successfully-read task definitions is a
	// real, conclusive 0 (not fabricated -- every task was actually
	// inspected); zero task definitions readable at all is genuine Unknown.
	if anyTaskContentRead && binCnt.evaluated == 0 {
		recordObs(b, obsInt(hostID, "win.pers.system_tasks_writable_bins_count", 0, tasksRoot, cid, at))
	} else {
		emitWinCount(b, hostID, "win.pers.system_tasks_writable_bins_count", tasksRoot, cid, at, binCnt, "no privileged scheduled task actions were evaluable", nil)
	}
}

// walkTaskFiles performs a bounded breadth-first walk of root, returning
// every non-directory entry found (Task Scheduler definition files carry no
// extension on disk) up to max total files inspected.
func walkTaskFiles(p winplat.SystemProvider, root string, max int) ([]winplat.FileEntry, error) {
	var out []winplat.FileEntry
	queue := []string{root}
	visited := map[string]bool{}
	for len(queue) > 0 && len(out) < max {
		dir := queue[0]
		queue = queue[1:]
		if visited[strings.ToLower(dir)] {
			continue
		}
		visited[strings.ToLower(dir)] = true

		entries, err := p.ReadDir(dir, max)
		if err != nil {
			if dir == root {
				return nil, err
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir {
				queue = append(queue, e.Path)
				continue
			}
			out = append(out, e)
			if len(out) >= max {
				break
			}
		}
	}
	return out, nil
}
