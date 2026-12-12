package graph

import (
	"sort"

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

// TrustPath represents a bounded, deterministic, cycle-free chain of edges
// backed by observation IDs.
type TrustPath struct {
	Nodes     []string      `json:"nodes"`
	Edges     []domain.Edge `json:"edges"`
	Evidence  []string      `json:"evidence"`
}

// TracePaths enumerates cycle-free directed paths starting at from, strictly
// bounded by maxDepth and maxPaths to prevent combinatorial explosion on dense graphs.
func (g *Index) TracePaths(from string, maxDepth, maxPaths int) []TrustPath {
	if maxDepth <= 0 || maxPaths <= 0 {
		return nil
	}
	if _, ok := g.nodes[from]; !ok {
		return nil
	}
	var out []TrustPath
	visited := map[string]bool{from: true}

	var dfs func(cur string, nodes []string, edges []domain.Edge)
	dfs = func(cur string, nodes []string, edges []domain.Edge) {
		if len(out) >= maxPaths {
			return
		}
		if len(edges) > 0 {
			evSet := map[string]bool{}
			var ev []string
			for _, e := range edges {
				for _, id := range e.Evidence {
					if !evSet[id] {
						evSet[id] = true
						ev = append(ev, id)
					}
				}
			}
			sort.Strings(ev)
			out = append(out, TrustPath{
				Nodes:    append([]string(nil), nodes...),
				Edges:    append([]domain.Edge(nil), edges...),
				Evidence: ev,
			})
		}
		if len(edges) >= maxDepth {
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
			visited[e.To] = true
			dfs(e.To, append(nodes, e.To), append(edges, e))
			delete(visited, e.To)
			if len(out) >= maxPaths {
				return
			}
		}
	}

	dfs(from, []string{from}, nil)
	return out
}
