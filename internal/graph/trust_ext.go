package graph

import (
	"context"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
)

// Canonical typed evidence-backed authorization & trust graph edge types.
const (
	EdgeCanRead             = "canRead"
	EdgeCanWrite            = "canWrite"
	EdgeCanExecute          = "canExecute"
	EdgeRunsAs              = "runsAs"
	EdgeConfinedBy          = "confinedBy"
	EdgeDependsOn           = "dependsOn"
	EdgeListensOn           = "listensOn"
	EdgeRestrictedBy        = "restrictedBy"
	EdgeOwnedBy             = "ownedBy"
	EdgeLoadedFrom          = "loadedFrom"
	EdgeSharesNamespaceWith = "sharesNamespaceWith"
	EdgeProtectedBy         = "protectedBy"
	EdgeVerifiedAgainst     = "verifiedAgainst"
)

// Edge derivation certainty levels.
const (
	DerivationObserved    = "observed"
	DerivationDerived     = "derived"
	DerivationConditional = "conditional"
	DerivationUnknown     = "unknown"
)

// TrustPath represents a bounded, deterministic, cycle-free chain of edges
// backed by observation IDs.
type TrustPath struct {
	Nodes       []string      `json:"nodes"`
	Edges       []domain.Edge `json:"edges"`
	Evidence    []string      `json:"evidence"`
	Conditional bool          `json:"conditional,omitempty"`
}

// TraceResult returns bounded paths along with explicit truncation metadata.
type TraceResult struct {
	Paths        []TrustPath `json:"paths"`
	Truncated    bool        `json:"truncated"`
	Cancelled    bool        `json:"cancelled,omitempty"`
	VisitedNodes int         `json:"visited_nodes"`
}

// TracePaths enumerates cycle-free directed paths starting at from, strictly
// bounded by maxDepth and maxPaths to prevent combinatorial explosion on dense graphs.
func (g *Index) TracePaths(from string, maxDepth, maxPaths int) []TrustPath {
	return g.TracePathsContext(context.Background(), from, maxDepth, maxPaths).Paths
}

// TracePathsContext enumerates cycle-free directed paths with context
// cancellation, traversal budgets, and explicit truncation indicators.
func (g *Index) TracePathsContext(ctx context.Context, from string, maxDepth, maxPaths int) TraceResult {
	res := TraceResult{}
	if maxDepth <= 0 || maxPaths <= 0 {
		return res
	}
	if _, ok := g.nodes[from]; !ok {
		return res
	}
	const maxStepBudget = 50000
	steps := 0
	visited := map[string]bool{from: true}
	seenNodes := map[string]bool{from: true}

	var dfs func(cur string, nodes []string, edges []domain.Edge)
	dfs = func(cur string, nodes []string, edges []domain.Edge) {
		if ctx.Err() != nil {
			res.Cancelled = true
			res.Truncated = true
			return
		}
		if len(res.Paths) >= maxPaths || steps >= maxStepBudget {
			res.Truncated = true
			return
		}
		steps++
		if len(edges) > 0 {
			evSet := map[string]bool{}
			var ev []string
			cond := false
			for _, e := range edges {
				if e.Derivation == DerivationConditional || e.Derivation == DerivationUnknown {
					cond = true
				}
				for _, id := range e.Evidence {
					if !evSet[id] {
						evSet[id] = true
						ev = append(ev, id)
					}
				}
			}
			sort.Strings(ev)
			res.Paths = append(res.Paths, TrustPath{
				Nodes:       append([]string(nil), nodes...),
				Edges:       append([]domain.Edge(nil), edges...),
				Evidence:    ev,
				Conditional: cond,
			})
		}
		if len(edges) >= maxDepth {
			if len(g.out[cur]) > 0 {
				res.Truncated = true
			}
			return
		}
		nextEdges := append([]domain.Edge(nil), g.out[cur]...)
		sort.Slice(nextEdges, func(i, j int) bool {
			if nextEdges[i].To != nextEdges[j].To {
				return nextEdges[i].To < nextEdges[j].To
			}
			return nextEdges[i].Type < nextEdges[j].Type
		})
		for _, e := range nextEdges {
			if visited[e.To] {
				continue
			}
			seenNodes[e.To] = true
			visited[e.To] = true
			dfs(e.To, append(nodes, e.To), append(edges, e))
			delete(visited, e.To)
			if len(res.Paths) >= maxPaths || steps >= maxStepBudget || ctx.Err() != nil {
				res.Truncated = true
				return
			}
		}
	}

	dfs(from, []string{from}, nil)
	res.VisitedNodes = len(seenNodes)
	return res
}

// buildAuthzFileMeta converts a collected domain.File plus matching mount info
// into an authz.FileMeta without fabricating missing ACL or mount evidence.
func buildAuthzFileMeta(f domain.File, mounts []domain.Mount) authz.FileMeta {
	meta := authz.FileMeta{
		Path:               filepath.Clean(f.Path),
		IsDir:              f.Kind == "directory" || (f.Mode&0o170000 == 0o040000),
		IsDevice:           f.Mode&0o170000 == 0o020000 || f.Mode&0o170000 == 0o060000,
		Mode:               f.Mode & 0o7777,
		UID:                f.UID,
		GID:                f.GID,
		Immutable:          f.Immutable,
		AppendOnly:         f.AppendOnly,
		ExtendedACLPresent: f.ACL == domain.Observed,
		ACLKnown:           f.ACL == domain.NotObserved || (f.ACL == domain.Observed && len(f.ACLEntries) > 0),
	}
	for _, ae := range f.ACLEntries {
		meta.ACL = append(meta.ACL, authz.ACLEntry{
			Tag:     authz.ACLTag(ae.Tag),
			ID:      ae.ID,
			Perms:   ae.Perms,
			Default: ae.Default,
		})
	}
	// Match longest mount target prefix within the same mount namespace (if known).
	cleanF := path.Clean(f.Path)
	var best *domain.Mount
	bestLen := -1
	for i := range mounts {
		m := &mounts[i]
		if f.MountNamespace != "" && m.Namespace != "" && f.MountNamespace != m.Namespace {
			continue
		}
		if m.Target == "" {
			continue
		}
		cleanT := path.Clean(m.Target)
		if cleanT == "/" || cleanF == cleanT || strings.HasPrefix(cleanF, cleanT+"/") {
			if len(cleanT) > bestLen {
				best = m
				bestLen = len(cleanT)
			}
		}
	}
	if best != nil {
		mi := &authz.MountInfo{
			Target:     best.Target,
			Namespace:  best.Namespace,
			Filesystem: best.Filesystem,
		}
		for _, opt := range best.Options {
			switch opt {
			case "ro":
				mi.ReadOnly = true
			case "nosuid":
				mi.NoSUID = true
			case "nodev":
				mi.NoDev = true
			case "noexec":
				mi.NoExec = true
			case "idmapped":
				mi.IDMapped = true
			}
		}
		if f.ReadOnly == domain.Observed {
			mi.ReadOnly = true
		}
		meta.Mount = mi
	} else if f.ReadOnly == domain.Observed {
		meta.Mount = &authz.MountInfo{Target: "/", ReadOnly: true}
	}
	return meta
}

// buildAuthzSubject constructs an authz.Subject from a collected domain.Process
// plus observed MAC confinement context from the host snapshot so enforcing
// SELinux/AppArmor makes DAC-permitted access Conditional rather than unconditional.
func buildAuthzSubject(p domain.Process, initialUserNS string, hostMACSystem, hostMACState string) authz.Subject {
	s := authz.Subject{
		RealUID:           p.Identity.UID[0],
		EffectiveUID:      p.Identity.UID[1],
		SavedUID:          p.Identity.UID[2],
		FSUID:             p.Identity.UID[3],
		HasFSUID:          true,
		RealGID:           p.Identity.GID[0],
		EffectiveGID:      p.Identity.GID[1],
		SavedGID:          p.Identity.GID[2],
		FSGID:             p.Identity.GID[3],
		HasFSGID:          true,
		SupplementaryGIDs: p.Identity.Groups,
		UserNamespace:     p.Namespaces["user"],
		InitialUserNS:     initialUserNS,
		MountNamespace:    p.Namespaces["mnt"],
		UIDMap:            authz.ParseIDMap(p.Identity.UIDMap),
		GIDMap:            authz.ParseIDMap(p.Identity.GIDMap),
		MACSystem:         hostMACSystem,
		MACState:          hostMACState,
	}
	if v, ok := p.Capabilities["CapEff"]; ok {
		s.CapEffective = v
	} else if v, ok := p.Capabilities["eff"]; ok {
		s.CapEffective = v
	}
	if v, ok := p.Capabilities["CapPrm"]; ok {
		s.CapPermitted = v
	}
	if v, ok := p.Capabilities["CapBnd"]; ok {
		s.CapBounding = v
	}
	return s
}

func nsPathKey(mntNS, cleanPath string) string {
	return mntNS + "\x00" + cleanPath
}

func ancestorsForFileScoped(mntNS, targetPath string, allMeta map[string]authz.FileMeta) ([]authz.FileMeta, []string) {
	clean := filepath.Clean(targetPath)
	var out []authz.FileMeta
	var keys []string
	cur := filepath.Dir(clean)
	for {
		k := nsPathKey(mntNS, cur)
		if m, ok := allMeta[k]; ok {
			out = append(out, m)
			keys = append(keys, k)
		} else if mntNS != "" {
			// Fallback to unscoped root metadata only if mount-namespace-specific entry wasn't tagged.
			if m2, ok2 := allMeta[nsPathKey("", cur)]; ok2 {
				out = append(out, m2)
				keys = append(keys, nsPathKey("", cur))
			}
		}
		if cur == "/" || cur == "." {
			break
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return out, keys
}
