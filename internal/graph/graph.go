// Package graph builds a bounded, indexed, provenance-aware in-memory graph.
package graph

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
)

type Index struct {
	nodes   map[string]domain.Node
	out     map[string][]domain.Edge
	edgeSet map[string]bool
	edges   int
}

func New() *Index {
	return &Index{
		nodes:   map[string]domain.Node{},
		out:     map[string][]domain.Edge{},
		edgeSet: map[string]bool{},
	}
}
func (g *Index) AddNode(n domain.Node) { g.nodes[n.ID] = n }
func (g *Index) AddEdge(e domain.Edge, observations map[string]bool) error {
	if len(e.Evidence) == 0 {
		return fmt.Errorf("edge %s: missing provenance", e.Type)
	}
	if _, ok := g.nodes[e.From]; !ok {
		return fmt.Errorf("unknown source %s", e.From)
	}
	if _, ok := g.nodes[e.To]; !ok {
		return fmt.Errorf("unknown target %s", e.To)
	}
	for _, id := range e.Evidence {
		if !observations[id] {
			return fmt.Errorf("edge references unknown evidence %s", id)
		}
	}
	// Deterministic edge deduplication by (from, type, to).
	dedupKey := e.From + "\x00" + e.Type + "\x00" + e.To
	if g.edgeSet[dedupKey] {
		return nil
	}
	if g.edges >= 200000 {
		return fmt.Errorf("graph edge budget exceeded")
	}
	if e.Derivation == "" {
		e.Derivation = DerivationObserved
	}
	g.edgeSet[dedupKey] = true
	g.out[e.From] = append(g.out[e.From], e)
	g.edges++
	return nil
}
func (g *Index) Walk(start string, depth, budget int) []string {
	if budget <= 0 || depth < 0 {
		return nil
	}
	type step struct {
		id string
		d  int
	}
	q := []step{{start, 0}}
	seen := map[string]bool{}
	var out []string
	for len(q) > 0 && len(out) < budget {
		s := q[0]
		q = q[1:]
		if seen[s.id] {
			continue
		}
		if _, ok := g.nodes[s.id]; !ok {
			continue
		}
		seen[s.id] = true
		out = append(out, s.id)
		if s.d >= depth {
			continue
		}
		edges := append([]domain.Edge(nil), g.out[s.id]...)
		sort.Slice(edges, func(i, j int) bool { return edges[i].To < edges[j].To })
		for _, e := range edges {
			if !seen[e.To] {
				q = append(q, step{e.To, s.d + 1})
			}
		}
	}
	return out
}
func (g *Index) Export() domain.Graph {
	out := domain.Graph{}
	for _, n := range g.nodes {
		out.Nodes = append(out.Nodes, n)
	}
	for _, edges := range g.out {
		out.Edges = append(out.Edges, edges...)
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	sort.Slice(out.Edges, func(i, j int) bool {
		a, b := out.Edges[i], out.Edges[j]
		return a.From+a.Type+a.To < b.From+b.Type+b.To
	})
	return out
}
func Build(s *domain.Snapshot) (*Index, error) {
	return BuildContext(context.Background(), s)
}

// BuildContext is the one production entry point (internal/application/scan.go,
// internal/remediation/remediation.go) and dispatches by s.Host.OS: darwin and
// windows snapshots get their OS-native trust-graph enrichment on top of the
// shared base graph; anything else (linux, or OS left unset for backward
// compatibility with pre-cross-platform snapshots) gets the base graph alone,
// exactly as before this dispatch existed.
//
// Before this existed, every snapshot -- Linux, Darwin, Windows alike -- went
// through buildLinuxGraph directly, which labels the host node "visible Linux
// host scope" unconditionally. BuildDarwin was reachable only from its own
// tests, never from a real scan.
func BuildContext(ctx context.Context, s *domain.Snapshot) (*Index, error) {
	switch s.Host.OS {
	case "darwin":
		return BuildDarwin(s)
	case "windows":
		return BuildWindows(s)
	default:
		return buildLinuxGraph(ctx, s)
	}
}

// buildLinuxGraph constructs the provenance-backed security trust graph with
// context cancellation, namespace-scoped resource identities, MAC-aware
// effective authorization edges, and explicit truncation statistics. Despite
// the name, this is also the shared foundation BuildDarwin and BuildWindows
// layer their OS-native enrichment on top of (see the comment on those
// functions): the node/edge-building logic below operates on the portable
// domain.Observation/domain.Node contract, not Linux-specific types. Only the
// host-node label and the SELinux/AppArmor correlation below are genuinely
// Linux-specific, and the latter is a no-op when those observation keys are
// absent, as they always are for a non-Linux snapshot.
func buildLinuxGraph(ctx context.Context, s *domain.Snapshot) (*Index, error) {
	g := New()
	g.AddNode(domain.Node{ID: s.Host.ID, StableID: s.Host.ID, Kind: "host", Label: "visible Linux host scope"})
	facts := map[string]map[string][]domain.Observation{}
	known := map[string]bool{}
	positions := map[string]int{}
	hostMACSystem, hostMACState := "", ""
	var hostMACEvIDs []string
	for pos, o := range s.Observations {
		positions[o.ID] = pos
		known[o.ID] = true
		if facts[o.Subject] == nil {
			facts[o.Subject] = map[string][]domain.Observation{}
		}
		facts[o.Subject][o.Key] = append(facts[o.Subject][o.Key], o)
		if o.State == domain.Observed {
			if o.Key == "mac.selinux_mode" && strings.EqualFold(strings.TrimSpace(o.Value), "enforcing") {
				hostMACSystem = "selinux"
				hostMACState = "enforcing"
				hostMACEvIDs = append(hostMACEvIDs, o.ID)
			} else if o.Key == "mac.apparmor_enabled" && (o.Value == "1" || strings.EqualFold(o.Value, "true")) && hostMACState == "" {
				hostMACSystem = "apparmor"
				hostMACState = "enforcing"
				hostMACEvIDs = append(hostMACEvIDs, o.ID)
			}
		}
	}
	refs := func(subject, key string) []string {
		var ids []string
		for _, o := range facts[subject][key] {
			if o.State == domain.Observed {
				ids = append(ids, o.ID)
			}
		}
		sort.Strings(ids)
		return ids
	}
	derived := func(subject, key string, value bool, state domain.State, support []string) {
		o := domain.Fact(subject, key, strconv.FormatBool(value), "graph correlation", "graph", state, s.Completed)
		o.Derived = true
		o.Evidence = support
		if pos, ok := positions[o.ID]; ok {
			seen := map[string]bool{}
			for _, id := range append(s.Observations[pos].Evidence, support...) {
				seen[id] = true
			}
			s.Observations[pos].Evidence = nil
			for id := range seen {
				s.Observations[pos].Evidence = append(s.Observations[pos].Evidence, id)
			}
			sort.Strings(s.Observations[pos].Evidence)
			return
		}
		positions[o.ID] = len(s.Observations)
		s.Observations = append(s.Observations, o)
		known[o.ID] = true
		if facts[subject] == nil {
			facts[subject] = map[string][]domain.Observation{}
		}
		facts[subject][key] = append(facts[subject][key], o)
	}
	edge := func(from, to, kind string, ids []string) error {
		return g.AddEdge(domain.Edge{From: from, To: to, Type: kind, Derivation: DerivationObserved, Evidence: ids}, known)
	}
	typedEdge := func(from, to, kind, derivation string, ids []string) error {
		if len(ids) == 0 {
			return nil
		}
		return g.AddEdge(domain.Edge{From: from, To: to, Type: kind, Derivation: derivation, Evidence: ids}, known)
	}

	files := map[string]domain.File{}
	filesByPath := map[string]domain.File{}
	fileMetas := map[string]authz.FileMeta{}
	for _, f := range s.Files {
		clean := filepath.Clean(f.Path)
		scopedKey := nsPathKey(f.MountNamespace, clean)
		files[scopedKey] = f
		if _, exists := filesByPath[clean]; !exists {
			filesByPath[clean] = f
		}
		nodeKind := "file"
		if f.Kind == "directory" || (f.Mode&0o170000 == 0o040000) {
			nodeKind = "directory"
		}
		g.AddNode(domain.Node{ID: f.ID, StableID: domain.Hash(s.Host.ID, f.MountNamespace, clean), Kind: nodeKind, Label: clean})
		meta := buildAuthzFileMeta(f, s.Mounts)
		fileMetas[scopedKey] = meta
		// Record ownedBy edge to the owning UID identity node when file metadata is observed.
		if fRefs := refs(f.ID, "file.metadata"); len(fRefs) > 0 {
			ownerID := domain.Hash(s.Host.UserNamespace, strconv.FormatUint(uint64(f.UID), 10))
			g.AddNode(domain.Node{ID: ownerID, StableID: ownerID, Kind: "identity", Label: "uid " + strconv.FormatUint(uint64(f.UID), 10)})
			if err := typedEdge(f.ID, ownerID, EdgeOwnedBy, DerivationObserved, fRefs); err != nil {
				return nil, err
			}
			// Record restrictedBy edge when mount restricts this file (ro/nosuid/nodev/noexec).
			if meta.Mount != nil && (meta.Mount.ReadOnly || meta.Mount.NoExec || meta.Mount.NoSUID || meta.Mount.NoDev) {
				for _, m := range s.Mounts {
					if m.Target == meta.Mount.Target && (meta.Mount.Namespace == "" || m.Namespace == meta.Mount.Namespace) {
						g.AddNode(domain.Node{ID: m.ID, StableID: domain.Hash(s.Host.ID, m.Namespace, m.Target, m.Source), Kind: "mount", Label: m.Target})
						if mRefs := refs(m.ID, "mount.options"); len(mRefs) > 0 {
							if err := typedEdge(f.ID, m.ID, EdgeRestrictedBy, DerivationObserved, append(fRefs, mRefs...)); err != nil {
								return nil, err
							}
						}
						break
					}
				}
			}
		}
	}
	for _, sock := range s.Sockets {
		g.AddNode(domain.Node{ID: sock.ID, StableID: domain.Hash(s.Host.ID, sock.Namespace, sock.Protocol, sock.Address, strconv.Itoa(int(sock.Port))), Kind: "socket", Label: sock.Protocol + " " + sock.Address + ":" + strconv.Itoa(int(sock.Port))})
	}
	for _, iface := range s.Interfaces {
		g.AddNode(domain.Node{ID: iface.ID, StableID: domain.Hash(s.Host.ID, "iface", iface.Name), Kind: "interface", Label: iface.Name})
	}
	for _, m := range s.Mounts {
		g.AddNode(domain.Node{ID: m.ID, StableID: domain.Hash(s.Host.ID, m.Target, m.Source), Kind: "mount", Label: m.Target})
	}
	for _, k := range s.Controls {
		g.AddNode(domain.Node{ID: k.ID, StableID: k.ID, Kind: "control", Label: k.Name})
	}
	for _, ct := range s.Containers {
		g.AddNode(domain.Node{ID: ct.ID, StableID: ct.ID, Kind: "container", Label: ct.Hint + " (hint)"})
	}
	for _, svc := range s.Services {
		g.AddNode(domain.Node{ID: svc.ID, StableID: svc.ID, Kind: "service", Label: svc.Name})
	}
	// Expand graph with package & vulnerability entities (bounded for large hosts).
	pkgNodes := map[string]string{}
	for i, pkg := range s.Packages {
		if i >= 4096 {
			break
		}
		pid := domain.Hash(s.Host.ID, "package", pkg.Manager, pkg.Name, pkg.Version)
		pkgNodes[strings.ToLower(pkg.Name)] = pid
		g.AddNode(domain.Node{ID: pid, StableID: domain.Hash(s.Host.ID, "package", pkg.Name), Kind: "package", Label: pkg.Name + " " + pkg.Version})
	}
	pkgEv := refs(s.Host.ID, "pkg.count")
	for i, v := range s.Vulnerabilities {
		if i >= 2048 {
			break
		}
		vid := domain.Hash(s.Host.ID, "vuln", v.ID, v.Package)
		g.AddNode(domain.Node{ID: vid, StableID: vid, Kind: "vulnerability", Label: v.ID + " (" + v.Package + ")"})
		if pid, ok := pkgNodes[strings.ToLower(v.Package)]; ok && len(pkgEv) > 0 {
			if err := typedEdge(pid, vid, EdgeVerifiedAgainst, DerivationDerived, pkgEv); err != nil {
				return nil, err
			}
		}
	}

	socketsByOwner := map[string][]domain.Socket{}
	for _, sock := range s.Sockets {
		for _, owner := range sock.Owners {
			socketsByOwner[owner] = append(socketsByOwner[owner], sock)
		}
	}
	networkComplete := false
	for _, c := range s.Coverage {
		if c.Collector == "network" {
			networkComplete = c.Complete
		}
	}

	// Collect candidate sensitive/executable files deterministically and track explicit completeness stats.
	var allCandidates []domain.File
	for _, f := range s.Files {
		if f.Kind == "sudoers" || f.Kind == "service_config" || f.Kind == "authorized_keys" || f.Kind == "cron" || f.Kind == "pam" || f.Kind == "runtime_socket" || f.Mode&0o111 != 0 {
			allCandidates = append(allCandidates, f)
		}
	}
	sort.Slice(allCandidates, func(i, j int) bool {
		if allCandidates[i].Path != allCandidates[j].Path {
			return allCandidates[i].Path < allCandidates[j].Path
		}
		return allCandidates[i].MountNamespace < allCandidates[j].MountNamespace
	})
	stats := &domain.GraphStats{AuthzCandidates: len(allCandidates)}
	authzTargets := allCandidates
	if len(authzTargets) > 128 {
		stats.AuthzOmitted = len(authzTargets) - 128
		authzTargets = authzTargets[:128]
	}
	stats.AuthzEvaluated = len(authzTargets)
	authzEdgesAdded := 0
	const maxAuthzEdges = 2048

	for _, p := range s.Processes {
		if ctx.Err() != nil {
			stats.Cancelled = true
			break
		}
		g.AddNode(domain.Node{ID: p.ID, StableID: p.StableID, Kind: "process", Label: p.Executable})
		id := domain.Hash(p.Namespaces["user"], strconv.FormatUint(uint64(p.Identity.UID[1]), 10))
		g.AddNode(domain.Node{ID: id, StableID: id, Kind: "identity", Label: "euid " + strconv.FormatUint(uint64(p.Identity.UID[1]), 10)})
		euidRefs := refs(p.ID, "identity.euid")
		if e := edge(p.ID, id, "RUNS_AS", euidRefs); e != nil {
			return nil, e
		}
		if e := typedEdge(p.ID, id, EdgeRunsAs, DerivationObserved, euidRefs); e != nil {
			return nil, e
		}
		for _, gid := range p.Identity.Groups {
			gidNode := domain.Hash(p.Namespaces["user"], "group", strconv.FormatUint(uint64(gid), 10))
			g.AddNode(domain.Node{ID: gidNode, StableID: gidNode, Kind: "group", Label: "gid " + strconv.FormatUint(uint64(gid), 10)})
		}
		for ns, val := range p.Namespaces {
			nid := domain.Hash(ns, val)
			g.AddNode(domain.Node{ID: nid, StableID: nid, Kind: "namespace", Label: val})
			if e := edge(p.ID, nid, "IN_NAMESPACE", refs(p.ID, "namespace."+ns)); e != nil {
				return nil, e
			}
		}
		var potential, management bool
		var supports []string
		for _, sock := range socketsByOwner[p.ID] {
			ids := append(refs(p.ID, "process.identity"), refs(sock.ID, "socket.endpoint")...)
			supports = append(supports, ids...)
			kind := "HOLDS_SOCKET"
			if sock.Protocol != "unix" {
				kind = "LISTENS_ON"
				if sock.Exposure == domain.Potential {
					potential = true
					switch sock.Port {
					case 22, 2375, 2376, 3389, 5432, 6379, 6443, 9200, 10250, 27017:
						management = true
					}
				}
			}
			if e := edge(p.ID, sock.ID, kind, ids); e != nil {
				return nil, e
			}
			if sock.Protocol != "unix" {
				if e := typedEdge(p.ID, sock.ID, EdgeListensOn, DerivationObserved, ids); e != nil {
					return nil, e
				}
			}
		}
		st := domain.Observed
		if !networkComplete || !p.FDComplete {
			st = domain.Unknown
		}
		if potential {
			derived(p.ID, "network.potential", true, domain.Observed, supports)
		} else {
			derived(p.ID, "network.potential", false, st, append(supports, refs(p.ID, "descriptor.complete")...))
		}
		if management {
			derived(p.ID, "network.management", true, domain.Observed, supports)
		} else {
			derived(p.ID, "network.management", false, st, supports)
		}
		derived(p.ID, "network.confirmed", false, domain.Unknown, nil)
		derived(p.ID, "container.host_pid", p.Namespaces["pid"] == "pid:[4026531836]", state(p.Namespaces["pid"] != ""), refs(p.ID, "namespace.pid"))
		for _, ct := range s.Containers {
			if ct.Process == p.ID {
				if e := edge(p.ID, ct.ID, "BELONGS_TO_CONTAINER", refs(p.ID, "container.hint")); e != nil {
					return nil, e
				}
			}
		}
		if p.Executable != "" && p.ExecutableInode != 0 {
			xid := domain.Hash(s.Host.ID, "executable", p.Executable, fmt.Sprint(p.ExecutableDevice, p.ExecutableInode))
			g.AddNode(domain.Node{ID: xid, StableID: domain.Hash(s.Host.ID, p.Executable), Kind: "executable", Label: p.Executable})
			exeRefs := refs(p.ID, "process.executable_inode")
			if e := edge(p.ID, xid, "EXECUTES", exeRefs); e != nil {
				return nil, e
			}
			if e := typedEdge(p.ID, xid, EdgeLoadedFrom, DerivationObserved, exeRefs); e != nil {
				return nil, e
			}
		}
		if cap, ok := p.Capabilities["CapEff"]; ok {
			for bit := 0; bit < 64; bit++ {
				if cap&(uint64(1)<<bit) == 0 {
					continue
				}
				cid := domain.Hash(p.Namespaces["user"], "capability", strconv.Itoa(bit))
				g.AddNode(domain.Node{ID: cid, StableID: cid, Kind: "capability", Label: fmt.Sprintf("effective capability %d in %s", bit, p.Namespaces["user"])})
				if e := edge(p.ID, cid, "HAS_CAPABILITY", refs(p.ID, "capability.mask")); e != nil {
					return nil, e
				}
			}
		}
		for _, control := range []struct {
			key     string
			enabled bool
		}{{"isolation.seccomp", p.Seccomp > 0}, {"isolation.no_new_privs", p.NoNewPrivs == 1}} {
			if control.enabled {
				ctrlID := domain.Hash(p.ID, control.key)
				g.AddNode(domain.Node{ID: ctrlID, StableID: domain.Hash(p.StableID, control.key), Kind: "control", Label: control.key + " configured (effectiveness not proven)"})
				cRefs := refs(p.ID, control.key)
				if e := edge(p.ID, ctrlID, "PROTECTED_BY", cRefs); e != nil {
					return nil, e
				}
				if e := typedEdge(p.ID, ctrlID, EdgeConfinedBy, DerivationObserved, cRefs); e != nil {
					return nil, e
				}
			}
		}
		if f, ok := files[nsPathKey(p.Namespaces["mnt"], filepath.Clean(p.Executable))]; ok || func() bool { f, ok = filesByPath[filepath.Clean(p.Executable)]; return ok }() {
			ids := append(refs(p.ID, "process.executable_inode"), refs(f.ID, "file.metadata")...)
			if p.ExecutableInode == f.Inode && p.ExecutableDevice == f.Device && p.ExecutableInode != 0 {
				if e := edge(p.ID, f.ID, "EXECUTES", ids); e != nil {
					return nil, e
				}
				if e := typedEdge(p.ID, f.ID, EdgeDependsOn, DerivationObserved, ids); e != nil {
					return nil, e
				}
				priv := false
				for _, o := range facts[p.ID]["privilege.host_root"] {
					priv = priv || o.State == domain.Observed && o.Value == "true"
				}
				if priv {
					derived(f.ID, "file.privileged_execution", true, domain.Observed, append(ids, refs(p.ID, "privilege.host_root")...))
				}
			}
		}

		// Derive effective authorization edges (canRead, canWrite, canExecute) via internal/authz,
		// incorporating MAC confinement and complete ancestor/mount evidence references.
		// Never emit a confirmed edge from incomplete metadata!
		if len(authzTargets) > 0 && len(euidRefs) > 0 {
			subj := buildAuthzSubject(p, s.Host.UserNamespace, hostMACSystem, hostMACState)
			for _, tf := range authzTargets {
				if authzEdgesAdded >= maxAuthzEdges {
					stats.AuthzEdgesTruncated = true
					break
				}
				if tf.MountNamespace != "" && p.Namespaces["mnt"] != "" && tf.MountNamespace != p.Namespaces["mnt"] {
					continue
				}
				cleanPath := filepath.Clean(tf.Path)
				meta := fileMetas[nsPathKey(tf.MountNamespace, cleanPath)]
				ancs, ancKeys := ancestorsForFileScoped(tf.MountNamespace, cleanPath, fileMetas)
				fRefs := refs(tf.ID, "file.metadata")
				if len(fRefs) == 0 {
					continue
				}
				evIDs := append(append([]string(nil), euidRefs...), fRefs...)
				for _, ak := range ancKeys {
					if af, ok := files[ak]; ok {
						evIDs = append(evIDs, refs(af.ID, "file.metadata")...)
					}
				}
				evIDs = append(evIDs, hostMACEvIDs...)
				wDec := authz.CanWrite(subj, meta, ancs)
				if wDec.Outcome == authz.OutcomeAllow || wDec.Outcome == authz.OutcomeConditional {
					deriv := DerivationDerived
					if wDec.Outcome == authz.OutcomeConditional {
						deriv = DerivationConditional
					}
					if err := typedEdge(p.ID, tf.ID, EdgeCanWrite, deriv, evIDs); err != nil {
						return nil, err
					}
					authzEdgesAdded++
				}
				xDec := authz.CanExecute(subj, meta, ancs)
				if (tf.Mode&0o111 != 0) && (xDec.Outcome == authz.OutcomeAllow || xDec.Outcome == authz.OutcomeConditional) {
					deriv := DerivationDerived
					if xDec.Outcome == authz.OutcomeConditional {
						deriv = DerivationConditional
					}
					if err := typedEdge(p.ID, tf.ID, EdgeCanExecute, deriv, evIDs); err != nil {
						return nil, err
					}
					authzEdgesAdded++
				}
				rDec := authz.CanRead(subj, meta, ancs)
				if (tf.Kind == "sudoers" || tf.Kind == "authorized_keys" || tf.Kind == "pam") && (rDec.Outcome == authz.OutcomeAllow || rDec.Outcome == authz.OutcomeConditional) {
					deriv := DerivationDerived
					if rDec.Outcome == authz.OutcomeConditional {
						deriv = DerivationConditional
					}
					if err := typedEdge(p.ID, tf.ID, EdgeCanRead, deriv, evIDs); err != nil {
						return nil, err
					}
					authzEdgesAdded++
				}
			}
		}

		sensitive := false
		var mountrefs []string
		mountKnown := false
		for _, m := range s.Mounts {
			if m.Namespace != p.Namespaces["mnt"] {
				continue
			}
			mountKnown = true
			if strings.HasPrefix(m.Target, "/host/") && (strings.Contains(m.Target, "/etc") || strings.Contains(m.Target, "/proc") || strings.Contains(m.Target, "/sys")) {
				sensitive = true
				mountrefs = append(mountrefs, refs(m.ID, "mount.options")...)
				if e := edge(p.ID, m.ID, "MOUNTS", refs(m.ID, "mount.options")); e != nil {
					return nil, e
				}
			}
		}
		derived(p.ID, "container.sensitive_mount", sensitive, state(mountKnown), mountrefs)
	}
	representatives := map[string]domain.Process{}
	ps := append([]domain.Process(nil), s.Processes...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].ID < ps[j].ID })
	for _, p := range ps {
		keys := make([]string, 0, len(p.Namespaces))
		for k := range p.Namespaces {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, ns := range keys {
			val := p.Namespaces[ns]
			key := ns + val
			if rep, ok := representatives[key]; ok {
				ids := append(refs(p.ID, "namespace."+ns), refs(rep.ID, "namespace."+ns)...)
				if e := edge(p.ID, rep.ID, "SHARES_NAMESPACE_WITH", ids); e != nil {
					return nil, e
				}
				if e := typedEdge(p.ID, rep.ID, EdgeSharesNamespaceWith, DerivationObserved, ids); e != nil {
					return nil, e
				}
			} else {
				representatives[key] = p
			}
		}
	}

	// Evaluate unsafe writable parent directories using authz.NonRootWritableAncestor
	// scoped to each file's mount namespace.
	for _, f := range s.Files {
		clean := filepath.Clean(f.Path)
		ancs, ancKeys := ancestorsForFileScoped(f.MountNamespace, clean, fileMetas)
		writableAncs, ancACLUnknown := authz.NonRootWritableAncestorStatus(clean, ancs)
		var ids []string
		for _, ap := range writableAncs {
			if pf, ok := files[nsPathKey(f.MountNamespace, ap)]; ok {
				ids = append(ids, refs(pf.ID, "file.metadata")...)
			} else if pf2, ok2 := filesByPath[ap]; ok2 {
				ids = append(ids, refs(pf2.ID, "file.metadata")...)
			}
		}
		allAncestorsKnown := !ancACLUnknown
		// Walk up to the root, stopping at the fixed point filepath.Dir reaches
		// there (itself) rather than comparing against the literal "/": on
		// Windows, filepath.Dir normalizes to backslash, so cur never equals
		// "/" and this loop ran forever -- a real 10-minute CI hang caught by
		// the first actual windows-latest run, not a cross-compile artifact.
		// filepath.Dir("/") == "/" on POSIX already, so this is a no-op change
		// for Linux/Darwin.
		for cur := filepath.Dir(clean); allAncestorsKnown && cur != "."; {
			if _, ok := fileMetas[nsPathKey(f.MountNamespace, cur)]; !ok {
				if _, ok2 := fileMetas[nsPathKey("", cur)]; !ok2 {
					allAncestorsKnown = false
					break
				}
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		_ = ancKeys
		writableParent := len(writableAncs) > 0
		st := domain.Unknown
		if writableParent {
			st = domain.Observed
		} else if allAncestorsKnown {
			st = domain.Observed
			ids = refs(f.ID, "file.metadata")
		}
		derived(f.ID, "file.unsafe_parent", writableParent, st, ids)
	}
	exported := g.Export()
	exported.Stats = stats
	s.Graph = exported
	return g, nil
}
func state(ok bool) domain.State {
	if ok {
		return domain.Observed
	}
	return domain.Unknown
}
