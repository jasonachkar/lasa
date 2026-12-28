//go:build linux

package workloads

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

// PresenceInventory is built once from completed earlier collection stages.
// A package or unit name can rule out an absence inference. It cannot by
// itself establish service activation or a secure runtime configuration.
type PresenceInventory struct {
	complete   bool
	candidates map[string]bool
}

func NewPresenceInventory(s *domain.Snapshot) *PresenceInventory {
	idx := &PresenceInventory{candidates: map[string]bool{}}
	if s == nil {
		return idx
	}
	completed := map[string]bool{}
	for _, c := range s.Coverage {
		_, duplicate := completed[c.Collector]
		completed[c.Collector] = !duplicate && c.Complete && c.Skipped == 0 && c.Inconclusive == 0 && c.Unsupported == 0
	}
	idx.complete = completed["process"] && completed["packages"] && completed["services"]
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		name, _, _ = strings.Cut(name, "@")
		name = strings.TrimSuffix(name, ".service")
		idx.candidates[name] = true
		if first, _, ok := strings.Cut(name, "-"); ok {
			idx.candidates[first] = true
		}
	}
	for _, p := range s.Packages {
		add(p.Name)
	}
	for _, u := range s.Services {
		add(u.Name)
	}
	return idx
}

func (c Collector) absence(key string, at time.Time, tokens []string) domain.Observation {
	name := strings.TrimSuffix(strings.TrimPrefix(key, "workload."), ".present")
	known := c.Inventory != nil && c.Inventory.complete
	if known {
		for _, t := range append([]string{name}, tokens...) {
			if c.Inventory.candidates[t] {
				known = false
				break
			}
		}
		if name == "mysql" && c.Inventory.candidates["mariadb"] {
			known = false
		}
	}
	const source = "config, service, package and process inventory"
	if known {
		return domain.Fact(c.HostID, key, "0", source, "workloads", domain.Observed, at)
	}
	o := domain.Fact(c.HostID, key, "", source, "workloads", domain.Unknown, at)
	o.ReasonCode = domain.ReasonIncomplete
	o.Limitations = []string{"A missing default configuration cannot establish absence. Check installation paths and package, service and process inventory coverage."}
	return o
}

func (c Collector) emitProvenWorkloadAbsence(b *domain.Batch, at time.Time) {
	seen := map[string]domain.Observation{}
	for _, o := range b.Observations {
		if strings.HasSuffix(o.Key, ".present") {
			seen[o.Key] = o
		}
	}
	for _, ad := range AdapterRegistry() {
		key := "workload." + strings.ReplaceAll(ad.ID, "-", "_") + ".present"
		if _, ok := seen[key]; ok {
			continue
		}
		if c.workloadProcessRunning(ad.ProcessTokens) {
			b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", "process", "workloads", domain.Observed, at))
			continue
		}
		found, unknown, perm := c.inspectWorkloadPaths(ad)
		switch {
		case found:
			b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", "config", "workloads", domain.Observed, at))
		case unknown:
			o := domain.Fact(c.HostID, key, "", "config", "workloads", domain.Unknown, at)
			if perm {
				o.ErrorCode = "PERMISSION_DENIED"
				o.ReasonCode = domain.ReasonPermissionDenied
			} else {
				o.ReasonCode = domain.ReasonMissingEvidence
			}
			b.Observations = append(b.Observations, o)
		default:
			b.Observations = append(b.Observations, c.absence(key, at, ad.ProcessTokens))
		}
	}
	c.emitRuntimePresence(b, at, "workload.docker.present", c.runtimePresencePaths("etc/docker/daemon.json", "etc/docker", "docker.sock"), []string{"dockerd", "docker-proxy"})
	c.emitRuntimePresence(b, at, "workload.containerd.present", c.runtimePresencePaths("etc/containerd/config.toml", "etc/containerd", "containerd/containerd.sock"), []string{"containerd"})
}

func (c Collector) runtimePresencePaths(configFile, configDir, socketRel string) []string {
	paths := []string{configFile, configDir, "run/" + socketRel}
	// /var/run is normally a symlink to /run. linux.FS refuses to follow that
	// symlink, so inspect the alias only when /var/run is a real directory.
	if _, _, err := c.Root.Names("var/run", 1); err == nil {
		paths = append(paths, "var/run/"+socketRel)
	}
	return paths
}

func (c Collector) emitRuntimePresence(b *domain.Batch, at time.Time, key string, paths, tokens []string) {
	for _, o := range b.Observations {
		if o.Key == key {
			return
		}
	}
	if c.workloadProcessRunning(tokens) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", "process", "workloads", domain.Observed, at))
		return
	}
	found, unknown, perm := false, false, false
	if c.Root == nil {
		unknown = true
	} else {
		for _, p := range paths {
			switch c.pathVisibility(p) {
			case pathPresent:
				found = true
			case pathUnreadable:
				unknown = true
				perm = true
			case pathUncertain:
				unknown = true
			}
			if found {
				break
			}
		}
	}
	switch {
	case found:
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", "config", "workloads", domain.Observed, at))
	case unknown:
		o := domain.Fact(c.HostID, key, "", "config", "workloads", domain.Unknown, at)
		if perm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	default:
		b.Observations = append(b.Observations, c.absence(key, at, tokens))
	}
}

func (c Collector) workloadProcessRunning(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	want := map[string]bool{}
	for _, tok := range tokens {
		want[strings.ToLower(tok)] = true
	}
	for _, p := range c.Processes {
		if want[strings.ToLower(p.Name)] || want[strings.ToLower(filepath.Base(p.Executable))] {
			return true
		}
	}
	return false
}

func (c Collector) inspectWorkloadPaths(ad AdapterMetadata) (found, unknown, perm bool) {
	if c.Root == nil {
		return false, true, false
	}
	for _, p := range ad.ConfigPaths {
		state := c.pathVisibility(p)
		switch state {
		case pathPresent:
			return true, false, false
		case pathUnreadable:
			unknown = true
			perm = true
		case pathUncertain:
			unknown = true
		}
	}
	for _, dir := range ad.IncludeDirs {
		names, _, err := c.Root.Names(dir, 32)
		if err == nil {
			if len(names) > 0 {
				return true, false, false
			}
			continue
		}
		if isPermissionErr(err) {
			unknown = true
			perm = true
			continue
		}
		if !isNotExistErr(err) {
			unknown = true
		}
	}
	return false, unknown, perm
}

type pathState int

const (
	pathAbsent pathState = iota
	pathPresent
	pathUnreadable
	pathUncertain
)

func (c Collector) pathVisibility(rel string) pathState {
	if st, ok := c.Root.(linux.Statter); ok {
		_, err := st.StatMeta(rel)
		if err == nil {
			return pathPresent
		}
		if isPermissionErr(err) {
			return pathUnreadable
		}
		if isNotExistErr(err) {
			return pathAbsent
		}
		if isSymlinkErr(err) {
			return pathUncertain
		}
	}
	_, err := c.Root.Read(rel)
	if err == nil {
		return pathPresent
	}
	if isPermissionErr(err) {
		return pathUnreadable
	}
	names, _, nerr := c.Root.Names(rel, 1)
	if nerr == nil {
		_ = names
		return pathPresent
	}
	if isPermissionErr(nerr) {
		return pathUnreadable
	}
	if isNotExistErr(err) || isNotExistErr(nerr) {
		return pathAbsent
	}
	return pathUncertain
}

func isNotExistErr(err error) bool {
	return err != nil && (errors.Is(err, os.ErrNotExist) || os.IsNotExist(err))
}

func isPermissionErr(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) || os.IsPermission(err))
}

func isSymlinkErr(err error) bool {
	return err != nil && (errors.Is(err, unix.ELOOP) || strings.Contains(err.Error(), "too many levels of symbolic links"))
}
