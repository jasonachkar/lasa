package graph

import (
	"context"
	"path"
	"sort"
	"strconv"
	"strings"

	darwinauthz "github.com/jasonachkar/lasa/internal/authz/darwin"
	"github.com/jasonachkar/lasa/internal/domain"
)

// Canonical Darwin-native trust graph edge types.
const (
	EdgeExecutes              = "executes"
	EdgeCanModifyLaunchItem   = "canModifyLaunchItem"
	EdgeCanModifyAppBundle    = "canModifyAppBundle"
	EdgeWeakenedCodeIntegrity = "weakenedCodeIntegrity"
	EdgeExposesService        = "exposesService"
)

const (
	darwinNonAdminPrincipalID = "darwin-principal:non-admin"
	darwinPrivilegeBoundaryID = "darwin-boundary:privileged-execution"
	darwinCodeIntegrityNodeID = "darwin-boundary:code-integrity"
)

// BuildDarwin constructs the base trust graph (via the shared buildLinuxGraph
// foundation -- not Build/BuildContext, which dispatches to BuildDarwin for a
// darwin snapshot and would recurse) and enriches it with Darwin-native trust
// relationships, re-exporting s.Graph deterministically. Reachable from a real
// scan via BuildContext's dispatch as of the OS-aware dispatcher in graph.go;
// previously only this package's own tests ever called it.
func BuildDarwin(s *domain.Snapshot) (*Index, error) {
	g, err := buildLinuxGraph(context.Background(), s)
	if err != nil {
		return nil, err
	}
	obsIDs := make(map[string]bool, len(s.Observations))
	for _, o := range s.Observations {
		if o.ID != "" {
			obsIDs[o.ID] = true
		}
	}
	if err := BuildDarwinExtensions(g, s, obsIDs); err != nil {
		return nil, err
	}
	stats := s.Graph.Stats
	exported := g.Export()
	exported.Stats = stats
	s.Graph = exported
	return g, nil
}

// EnrichDarwinTrustGraph is an alias for BuildDarwinExtensions for callers
// enriching an existing graph Index with Darwin-native trust edges.
func EnrichDarwinTrustGraph(g *Index, snap *domain.Snapshot, obsIDs map[string]bool) error {
	return BuildDarwinExtensions(g, snap, obsIDs)
}

// BuildDarwinExtensions models macOS-native security trust relationships on g
// with strict observation provenance and zero fabricated edges:
//   - LaunchDaemon / LaunchAgent -> executes -> binary (executes, observed)
//   - Non-admin writable path/plist/bundle -> canModifyLaunchItem / canModifyAppBundle -> privilege boundary (derived from authz/darwin)
//   - App bundle / binary with disable-library-validation or allow-dyld-environment-variables -> weakenedCodeIntegrity (observed)
//   - Process / listening or sharing service -> exposesService (observed)
//   - Homebrew / macOS package -> verifiedAgainst -> vulnerability (observed)
func BuildDarwinExtensions(g *Index, snap *domain.Snapshot, obsIDs map[string]bool) error {
	if g == nil || snap == nil {
		return nil
	}
	if obsIDs == nil {
		obsIDs = make(map[string]bool, len(snap.Observations))
		for _, o := range snap.Observations {
			if o.ID != "" {
				obsIDs[o.ID] = true
			}
		}
	}

	hostID := snap.Host.ID
	if hostID != "" && snap.Host.OS == "darwin" {
		g.AddNode(domain.Node{ID: hostID, StableID: hostID, Kind: "host", Label: "visible macOS host scope"})
	}

	// Index observed facts by subject -> key -> []Observation.
	facts := make(map[string]map[string][]domain.Observation)
	for _, o := range snap.Observations {
		if o.State != domain.Observed || !obsIDs[o.ID] {
			continue
		}
		if facts[o.Subject] == nil {
			facts[o.Subject] = make(map[string][]domain.Observation)
		}
		facts[o.Subject][o.Key] = append(facts[o.Subject][o.Key], o)
	}
	refs := func(subject, key string) []string {
		var ids []string
		for _, o := range facts[subject][key] {
			ids = append(ids, o.ID)
		}
		sort.Strings(ids)
		return ids
	}

	// Index files by clean path and ID, and construct Darwin authz FileMeta maps.
	filesByPath := make(map[string]domain.File, len(snap.Files))
	filesByID := make(map[string]domain.File, len(snap.Files))
	darwinMetas := make(map[string]darwinauthz.FileMeta, len(snap.Files))
	for _, f := range snap.Files {
		clean := path.Clean(strings.ReplaceAll(f.Path, "\\", "/"))
		filesByPath[clean] = f
		filesByID[f.ID] = f
		darwinMetas[clean] = toDarwinAuthzMeta(f, snap.Mounts)
		nodeKind := f.Kind
		if nodeKind == "" {
			nodeKind = "file"
		}
		if _, exists := g.nodes[f.ID]; !exists {
			g.AddNode(domain.Node{ID: f.ID, StableID: domain.Hash(hostID, clean), Kind: nodeKind, Label: clean})
		}
	}

	// 1. LaunchDaemon / LaunchAgent -> executes -> binary (executes, observed).
	for _, svc := range snap.Services {
		if _, exists := g.nodes[svc.ID]; !exists {
			kind := "service"
			if isDarwinLaunchSource(svc.Source) {
				kind = "launch_item"
			}
			g.AddNode(domain.Node{ID: svc.ID, StableID: svc.ID, Kind: kind, Label: svc.Name})
		}

		progObs := facts[svc.ID]["darwin.launch.program"]
		for _, po := range progObs {
			execPath := path.Clean(strings.ReplaceAll(strings.TrimSpace(po.Value), "\\", "/"))
			if execPath == "" || execPath == "." {
				continue
			}
			var targetID string
			if f, ok := filesByPath[execPath]; ok {
				targetID = f.ID
			} else {
				targetID = domain.Hash(hostID, "darwin-exec", execPath)
				g.AddNode(domain.Node{ID: targetID, StableID: targetID, Kind: "executable", Label: execPath})
			}
			if err := g.AddEdge(domain.Edge{
				From:       svc.ID,
				To:         targetID,
				Type:       EdgeExecutes,
				Derivation: DerivationObserved,
				Evidence:   []string{po.ID},
			}, obsIDs); err != nil {
				return err
			}
		}

		// Exposed sharing service (SSH, Screen Sharing, ARD, SMB) -> exposesService (observed).
		if expRefs := refs(svc.ID, "darwin.sharing.exposed"); len(expRefs) > 0 && hostID != "" {
			if _, exists := g.nodes[hostID]; !exists {
				g.AddNode(domain.Node{ID: hostID, StableID: hostID, Kind: "host", Label: "visible macOS host scope"})
			}
			if err := g.AddEdge(domain.Edge{
				From:       hostID,
				To:         svc.ID,
				Type:       EdgeExposesService,
				Derivation: DerivationObserved,
				Evidence:   expRefs,
			}, obsIDs); err != nil {
				return err
			}
		}
	}

	// 2. Non-admin writable launch items & app bundles -> canModifyLaunchItem / canModifyAppBundle
	// evaluated via internal/authz/darwin with strict evidence provenance.
	ensureNonAdminNode := func() {
		g.AddNode(domain.Node{
			ID:       darwinNonAdminPrincipalID,
			StableID: darwinNonAdminPrincipalID,
			Kind:     "identity",
			Label:    "unprivileged non-admin macOS user (staff)",
		})
	}
	ensurePrivBoundaryNode := func() {
		g.AddNode(domain.Node{
			ID:       darwinPrivilegeBoundaryID,
			StableID: darwinPrivilegeBoundaryID,
			Kind:     "privilege_boundary",
			Label:    "macOS privileged execution boundary",
		})
	}

	for _, f := range snap.Files {
		fRefs := refs(f.ID, "file.metadata")
		if len(fRefs) == 0 {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(f.Path, "\\", "/"))
		meta := darwinMetas[clean]

		switch f.Kind {
		case "launch_daemon", "launch_agent", "launch_executable", "privileged_helper":
			ancs, ancRefs := darwinAncestors(clean, darwinMetas, filesByPath, refs)
			dec := darwinauthz.NonAdminCanModifyPath(ancs, meta)
			ev := append(append([]string(nil), fRefs...), ancRefs...)
			if explicitRefs := refs(f.ID, "darwin.authz.non_admin_modifiable"); len(explicitRefs) > 0 {
				ev = append(ev, explicitRefs...)
			}
			if dec.Outcome == darwinauthz.Allow || dec.Outcome == darwinauthz.Conditional {
				deriv := DerivationDerived
				if dec.Outcome == darwinauthz.Conditional {
					deriv = DerivationConditional
				}
				ensureNonAdminNode()
				if err := g.AddEdge(domain.Edge{
					From:       darwinNonAdminPrincipalID,
					To:         f.ID,
					Type:       EdgeCanModifyLaunchItem,
					Derivation: deriv,
					Evidence:   dedupSorted(ev),
				}, obsIDs); err != nil {
					return err
				}
				if f.Kind == "launch_daemon" || f.Kind == "privileged_helper" || f.Kind == "launch_executable" {
					ensurePrivBoundaryNode()
					if err := g.AddEdge(domain.Edge{
						From:       f.ID,
						To:         darwinPrivilegeBoundaryID,
						Type:       EdgeCanModifyLaunchItem,
						Derivation: deriv,
						Evidence:   dedupSorted(ev),
					}, obsIDs); err != nil {
						return err
					}
				}
			}

		case "app_bundle":
			var dec darwinauthz.Decision
			ev := append([]string(nil), fRefs...)
			if execObs := facts[f.ID]["darwin.app.executable"]; len(execObs) > 0 {
				execPath := path.Clean(strings.ReplaceAll(strings.TrimSpace(execObs[0].Value), "\\", "/"))
				if ef, ok := filesByPath[execPath]; ok {
					execMeta := darwinMetas[execPath]
					dec = darwinauthz.NonAdminCanModifyAppBundle(meta, execMeta)
					ev = append(ev, execObs[0].ID)
					ev = append(ev, refs(ef.ID, "file.metadata")...)
				} else {
					dec = darwinauthz.NonAdminCanModify(meta)
				}
			} else {
				dec = darwinauthz.NonAdminCanModify(meta)
			}
			if explicitRefs := refs(f.ID, "darwin.authz.non_admin_modifiable_bundle"); len(explicitRefs) > 0 {
				ev = append(ev, explicitRefs...)
			}
			if dec.Outcome == darwinauthz.Allow || dec.Outcome == darwinauthz.Conditional {
				deriv := DerivationDerived
				if dec.Outcome == darwinauthz.Conditional {
					deriv = DerivationConditional
				}
				ensureNonAdminNode()
				if err := g.AddEdge(domain.Edge{
					From:       darwinNonAdminPrincipalID,
					To:         f.ID,
					Type:       EdgeCanModifyAppBundle,
					Derivation: deriv,
					Evidence:   dedupSorted(ev),
				}, obsIDs); err != nil {
					return err
				}
			}
		}
	}

	// 3. App bundles / binaries with weakened code integrity
	// (disable-library-validation / allow-dyld-environment-variables) -> weakenedCodeIntegrity (observed).
	for _, o := range snap.Observations {
		if o.State != domain.Observed || o.Key != "darwin.macho.weakened_code_integrity" || !obsIDs[o.ID] {
			continue
		}
		if _, exists := g.nodes[o.Subject]; !exists {
			label := o.Source
			if label == "" {
				label = o.Subject
			}
			g.AddNode(domain.Node{ID: o.Subject, StableID: o.Subject, Kind: "app_bundle", Label: label})
		}
		g.AddNode(domain.Node{
			ID:       darwinCodeIntegrityNodeID,
			StableID: darwinCodeIntegrityNodeID,
			Kind:     "security_control",
			Label:    "macOS Hardened Runtime / Library Validation",
		})
		if err := g.AddEdge(domain.Edge{
			From:       o.Subject,
			To:         darwinCodeIntegrityNodeID,
			Type:       EdgeWeakenedCodeIntegrity,
			Derivation: DerivationObserved,
			Evidence:   []string{o.ID},
		}, obsIDs); err != nil {
			return err
		}
	}

	// 4. Process / listening socket -> exposesService (observed).
	for _, sock := range snap.Sockets {
		if sock.Protocol == "unix" || len(sock.Owners) == 0 {
			continue
		}
		if _, exists := g.nodes[sock.ID]; !exists {
			g.AddNode(domain.Node{
				ID:       sock.ID,
				StableID: domain.Hash(hostID, sock.Protocol, sock.Address, strconv.Itoa(int(sock.Port))),
				Kind:     "socket",
				Label:    sock.Protocol + " " + sock.Address + ":" + strconv.Itoa(int(sock.Port)),
			})
		}
		sockRefs := refs(sock.ID, "socket.endpoint")
		for _, ownerID := range sock.Owners {
			if _, exists := g.nodes[ownerID]; !exists {
				continue
			}
			ev := append(append([]string(nil), sockRefs...), refs(ownerID, "identity.euid")...)
			ev = append(ev, refs(ownerID, "process.identity")...)
			ev = dedupSorted(ev)
			if len(ev) == 0 {
				continue
			}
			if err := g.AddEdge(domain.Edge{
				From:       ownerID,
				To:         sock.ID,
				Type:       EdgeExposesService,
				Derivation: DerivationObserved,
				Evidence:   ev,
			}, obsIDs); err != nil {
				return err
			}
		}
	}

	// 5. Homebrew / macOS package -> verifiedAgainst -> vulnerability (observed).
	pkgNodes := make(map[string]string, len(snap.Packages))
	for i, pkg := range snap.Packages {
		if i >= 4096 {
			break
		}
		pid := domain.Hash(hostID, "package", pkg.Manager, pkg.Name, pkg.Version)
		pkgNodes[strings.ToLower(pkg.Name)] = pid
		if _, exists := g.nodes[pid]; !exists {
			g.AddNode(domain.Node{
				ID:       pid,
				StableID: domain.Hash(hostID, "package", pkg.Name),
				Kind:     "package",
				Label:    pkg.Name + " " + pkg.Version,
			})
		}
	}
	pkgEv := refs(hostID, "pkg.count")
	if len(pkgEv) == 0 {
		pkgEv = refs(hostID, "macos.software.homebrew.installed")
	}
	for i, v := range snap.Vulnerabilities {
		if i >= 2048 {
			break
		}
		vid := domain.Hash(hostID, "vuln", v.ID, v.Package)
		if _, exists := g.nodes[vid]; !exists {
			g.AddNode(domain.Node{
				ID:       vid,
				StableID: vid,
				Kind:     "vulnerability",
				Label:    v.ID + " (" + v.Package + ")",
			})
		}
		if pid, ok := pkgNodes[strings.ToLower(v.Package)]; ok && len(pkgEv) > 0 {
			if err := g.AddEdge(domain.Edge{
				From:       pid,
				To:         vid,
				Type:       EdgeVerifiedAgainst,
				Derivation: DerivationObserved,
				Evidence:   pkgEv,
			}, obsIDs); err != nil {
				return err
			}
		}
	}

	_ = filesByID
	return nil
}

func isDarwinLaunchSource(src string) bool {
	switch src {
	case "launch_daemon", "launch_agent", "user_launch_agent", "privileged_helper":
		return true
	default:
		return false
	}
}

func toDarwinAuthzMeta(f domain.File, mounts []domain.Mount) darwinauthz.FileMeta {
	clean := path.Clean(strings.ReplaceAll(f.Path, "\\", "/"))
	var bsdFlags uint32
	if f.Immutable {
		bsdFlags |= darwinauthz.FlagSFImmutable
	}
	if f.AppendOnly {
		bsdFlags |= darwinauthz.FlagSFAppend
	}
	var mntFlags uint32
	if f.ReadOnly == domain.Observed {
		mntFlags |= darwinauthz.MntReadOnly
	}
	var best *domain.Mount
	bestLen := -1
	for i := range mounts {
		m := &mounts[i]
		if m.Target == "" {
			continue
		}
		cleanT := path.Clean(strings.ReplaceAll(m.Target, "\\", "/"))
		if cleanT == "/" || clean == cleanT || strings.HasPrefix(clean, cleanT+"/") {
			if len(cleanT) > bestLen {
				best = m
				bestLen = len(cleanT)
			}
		}
	}
	if best != nil {
		for _, opt := range best.Options {
			switch opt {
			case "ro":
				mntFlags |= darwinauthz.MntReadOnly
			case "noexec":
				mntFlags |= darwinauthz.MntNoExec
			case "nosuid":
				mntFlags |= darwinauthz.MntNoSUID
			case "nodev":
				mntFlags |= darwinauthz.MntNoDev
			}
		}
	}
	return darwinauthz.FileMeta{
		Path:       clean,
		Device:     f.Device,
		Inode:      f.Inode,
		Mode:       f.Mode & 0o7777,
		UID:        f.UID,
		GID:        f.GID,
		IsDir:      f.Kind == "directory" || f.Kind == "app_bundle" || (f.Mode&0o170000 == 0o040000),
		BSDFlags:   bsdFlags,
		MountFlags: mntFlags,
		ACLKnown:   f.ACL == domain.NotObserved,
	}
}

func darwinAncestors(
	clean string,
	metas map[string]darwinauthz.FileMeta,
	filesByPath map[string]domain.File,
	refs func(string, string) []string,
) ([]darwinauthz.FileMeta, []string) {
	var paths []string
	cur := path.Dir(clean)
	for cur != "." && cur != "" {
		if _, ok := metas[cur]; ok {
			paths = append(paths, cur)
		}
		if cur == "/" {
			break
		}
		next := path.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	// Reverse to outermost-first order required by authz/darwin.NonAdminCanModifyPath.
	for i, j := 0, len(paths)-1; i < j; i, j = i+1, j-1 {
		paths[i], paths[j] = paths[j], paths[i]
	}
	out := make([]darwinauthz.FileMeta, 0, len(paths))
	var ev []string
	for _, ap := range paths {
		out = append(out, metas[ap])
		if af, ok := filesByPath[ap]; ok {
			ev = append(ev, refs(af.ID, "file.metadata")...)
		}
	}
	return out, ev
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
