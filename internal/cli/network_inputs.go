package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
)

const (
	maxNetworkInputs = 256
	maxNetworkBytes  = 128 << 20
)

type networkInputs struct {
	reports, imports, signed []string
	trustDir                 string
}

func (in networkInputs) count() int {
	return len(in.reports) + len(in.imports) + len(in.signed)
}

func (in networkInputs) policy(output string) (*netsec.ImportPolicy, error) {
	if len(in.signed) == 0 {
		if in.trustDir != "" {
			return nil, errors.New("use --trust-dir with --signed")
		}
		return nil, nil
	}
	if in.trustDir == "" {
		return nil, errors.New("signed imports require an independent --trust-dir")
	}
	dir, err := filepath.Abs(in.trustDir)
	if err != nil {
		return nil, errors.New("invalid network trust directory")
	}
	if output != "" && pathWithinDir(dir, output) {
		return nil, errors.New("keep network exports outside the trust directory")
	}
	st, err := storage.OpenExistingState(dir)
	if err != nil {
		return nil, errors.New("cannot open private network trust directory")
	}
	defer func() { _ = st.Close() }()
	raw, err := st.ReadPrivateFile("network-grants.json", netsec.MaxNetworkGrantsBytes, storage.PrivateFilePolicy{MaxModeBits: 0600, RequireOwnerEUID: true})
	if err != nil {
		return nil, errors.New("a private network-grants.json is required")
	}
	keys, err := evidence.LoadTrustStore(dir)
	if err != nil {
		return nil, errors.New("cannot load trusted network keys")
	}
	return netsec.ParseImportPolicy(raw, keys)
}

func pathWithinDir(dir, target string) bool {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return true
	}
	inside := func(a, b string) bool {
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			a = strings.ToLower(a)
			b = strings.ToLower(b)
		}
		rel, rerr := filepath.Rel(a, b)
		if rerr != nil {
			return true
		}
		return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	if inside(absDir, absTarget) {
		return true
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return false
	}
	// Resolve the nearest existing ancestor of target so symlinked aliases into
	// trust-dir are detected even when the output file or subdirectories do not yet exist.
	cur := absTarget
	var tail []string
	for {
		if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
			full := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			return inside(realDir, full)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return false
}

func (in networkInputs) load(ctx context.Context, output string, remaining int64) (netsec.Environment, error) {
	if in.count() > maxNetworkInputs {
		return netsec.Environment{}, fmt.Errorf("supply at most %d files", maxNetworkInputs)
	}
	policy, err := in.policy(output)
	if err != nil {
		return netsec.Environment{}, err
	}
	var snaps []domain.Snapshot
	for i, rp := range in.reports {
		if err := ctx.Err(); err != nil {
			return netsec.Environment{}, err
		}
		if remaining <= 0 {
			return netsec.Environment{}, fmt.Errorf("aggregate network input budget exhausted")
		}
		raw, err := storage.Read(rp, min(remaining, report.MaxInput))
		if err != nil {
			return netsec.Environment{}, fmt.Errorf("report %d requires a readable regular file within input limits", i+1)
		}
		remaining -= int64(len(raw))
		s, err := report.Decode(raw)
		if err != nil {
			return netsec.Environment{}, fmt.Errorf("report %d failed schema or evidence validation", i+1)
		}
		if len(s.Interfaces) > 128 {
			return netsec.Environment{}, fmt.Errorf("report interface limit exceeded")
		}
		for _, iface := range s.Interfaces {
			if len(iface.Addresses) > 128 {
				return netsec.Environment{}, fmt.Errorf("report address limit exceeded")
			}
		}
		part := domain.Snapshot{Host: s.Host, Profile: s.Profile, ScanID: s.ScanID, Completed: s.Completed, Assessment: s.Assessment, Interfaces: s.Interfaces}
		if in.count() == 1 {
			part.Sockets = s.Sockets
		}
		snaps = append(snaps, part)
	}
	var imports []netsec.TopologyImport
	assets, connections, relationships, segments, evidence := len(snaps), 0, 0, 0, 0
	now := time.Now().UTC()
	for i := range len(in.imports) + len(in.signed) {
		if err := ctx.Err(); err != nil {
			return netsec.Environment{}, err
		}
		var imp netsec.TopologyImport
		var n int64
		if i < len(in.imports) {
			imp, n, err = netsec.ReadTopology(in.imports[i], remaining)
		} else {
			imp, n, err = policy.ReadSignedImport(in.signed[i-len(in.imports)], remaining, now)
		}
		if err != nil {
			return netsec.Environment{}, err
		}
		remaining -= n
		assets += len(imp.Assets)
		connections += len(imp.Connections)
		relationships += len(imp.Relationships)
		segments += len(imp.Segments)
		for _, a := range imp.Assets {
			evidence += len(a.Evidence) + len(a.DeviceEvidence)
		}
		for _, c := range imp.Connections {
			if c.Evidence != nil {
				evidence++
			}
		}
		for _, r := range imp.Relationships {
			if r.Evidence != nil {
				evidence++
			}
		}
		if assets > netsec.MaxTopologyAssets || connections > netsec.MaxTopologyConnections || segments > netsec.MaxTopologySegments || relationships > netsec.MaxTopologyRelationships || evidence > netsec.MaxTopologyEvidence {
			return netsec.Environment{}, fmt.Errorf("aggregate topology or evidence budget exceeded")
		}
		imports = append(imports, imp)
	}
	if err := ctx.Err(); err != nil {
		return netsec.Environment{}, err
	}
	if len(imports) == 0 && len(snaps) == 1 {
		return netsec.BuildLocalPassiveEnvironment(snaps[0], now), nil
	}
	if len(snaps) == 0 && len(imports) == 0 {
		return netsec.Environment{}, fmt.Errorf("supply at least one --report <lasa.json>, --import <topology.json> or --signed <envelope.json>")
	}
	return netsec.CombineNetworkInputs(snaps, imports, now)
}
