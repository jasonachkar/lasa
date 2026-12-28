package netsec

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

const (
	NetworkGrantsSchema   = "lasa.network.grants/v1"
	MaxNetworkGrantsBytes = 2 << 20
)

type NetworkGrants struct {
	Schema     string          `json:"schema"`
	Devices    []DeviceGrant   `json:"devices,omitempty"`
	Topologies []TopologyGrant `json:"topologies,omitempty"`
}

// ImportPolicy is created only from the operator's private grant file and
// local key store. An envelope can select a grant but cannot create one.
type ImportPolicy struct {
	devices    map[string]DeviceGrant
	topologies map[string]TopologyGrant
	trust      evidence.TrustStore
}

func ParseImportPolicy(raw []byte, trust evidence.TrustStore) (*ImportPolicy, error) {
	var grants NetworkGrants
	if len(raw) == 0 || len(raw) > MaxNetworkGrantsBytes || jsonv2.Unmarshal(raw, &grants, jsonv2.RejectUnknownMembers(true)) != nil || grants.Schema != NetworkGrantsSchema ||
		len(grants.Devices) > MaxTopologyAssets || len(grants.Topologies) > MaxTopologySegments || len(grants.Devices)+len(grants.Topologies) == 0 {
		return nil, errors.New("invalid network grant file")
	}
	keys := make(map[string]bool)
	for _, k := range trust.Keys {
		if k.KeyID == "" || keys[k.KeyID] || !k.Revoked && !k.RevokedAt.IsZero() {
			return nil, errors.New("invalid or duplicate trusted key")
		}
		keys[k.KeyID] = true
	}
	out := &ImportPolicy{devices: map[string]DeviceGrant{}, topologies: map[string]TopologyGrant{}, trust: trust}
	for _, g := range grants.Devices {
		if _, ok := out.devices[g.AssetID]; ok || !validID.MatchString(g.AssetID) {
			return nil, errors.New("missing or duplicate device grant identity")
		}
		out.devices[g.AssetID] = g
	}
	for _, g := range grants.Topologies {
		if _, ok := out.topologies[g.Scope]; ok || !validID.MatchString(g.Scope) {
			return nil, errors.New("missing or duplicate network policy grant scope")
		}
		out.topologies[g.Scope] = g
	}
	return out, nil
}

// ReadSignedImport uses the same byte budget and regular-file constraints as
// unsigned topology files. Each verifier rechecks its own domain and scope.
func (p *ImportPolicy) ReadSignedImport(path string, remaining int64, now time.Time) (TopologyImport, int64, error) {
	raw, err := readTopologyBytes(path, remaining)
	if err != nil {
		return TopologyImport{}, 0, err
	}
	imp, err := p.verify(raw, now)
	return imp, int64(len(raw)), err
}

func (p *ImportPolicy) verify(raw []byte, now time.Time) (TopologyImport, error) {
	var env evidence.Envelope
	if p == nil || len(raw) > maxImportBytes || jsonv2.Unmarshal(raw, &env, jsonv2.RejectUnknownMembers(true)) != nil {
		return TopologyImport{}, errors.New("invalid signed network envelope")
	}
	switch env.PayloadType {
	case DeviceEvidencePayload:
		g := p.devices[env.HostID]
		a, err := VerifyDeviceEvidence(raw, g, p.trust, now)
		if err != nil {
			return TopologyImport{}, err
		}
		return TopologyImport{Schema: NetworkReportSchema, Source: g.CollectorID, Scope: g.Scope, CollectedAt: a.LastAssessed, Assets: []Asset{a}}, nil
	case TopologyPayload:
		return VerifyTopologyImport(raw, p.topologies[env.HostID], p.trust, now)
	default:
		return TopologyImport{}, errors.New("unsupported signed network payload")
	}
}

// CombineNetworkInputs checks identity uniqueness across files before any graph
// analysis. The only permitted duplicate is a device receipt bound to a single
// independently signed inventory member in the same scope. Unsigned inventory
// is never allowed to supply context for a verified protection.
func CombineNetworkInputs(snaps []domain.Snapshot, imports []TopologyImport, now time.Time) (Environment, error) {
	type subject struct {
		index  int
		scope  string
		signed bool
	}
	inventory := map[string]subject{}
	devices := map[string]subject{}
	for _, s := range snaps {
		id := "host:" + s.Host.ID
		if s.Host.ID == "" {
			return Environment{}, errors.New("host report has no stable identity")
		}
		if _, ok := inventory[id]; ok {
			return Environment{}, errors.New("multiple reports for one host identity")
		}
		inventory[id] = subject{index: -1}
	}
	seen := map[string]bool{}
	add := func(kind, id string) bool {
		key := kind + id
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	var joined TopologyImport
	joined.Schema, joined.Source = NetworkReportSchema, "combined"
	for _, imp := range imports {
		if imp.receipt != nil {
			joined.receipt = imp.receipt
		}
		for _, a := range imp.Assets {
			sub := subject{len(joined.Assets), imp.Scope, imp.signedPolicy}
			if len(a.receipts) > 0 {
				if _, ok := devices[a.ID]; ok {
					return Environment{}, errors.New("multiple signed bundles for one device")
				}
				devices[a.ID] = sub
			} else {
				if _, ok := inventory[a.ID]; ok {
					return Environment{}, errors.New("duplicate asset identity across network inputs")
				}
				inventory[a.ID] = sub
			}
			if a.LastObserved.IsZero() {
				a.LastObserved = imp.CollectedAt
			}
			joined.Assets = append(joined.Assets, a)
		}
		for _, s := range imp.Segments {
			if !add("s", s.ID) {
				return Environment{}, errors.New("duplicate network segment across files")
			}
			joined.Segments = append(joined.Segments, s)
		}
		for _, c := range imp.Connections {
			if !add("c", c.ID) {
				return Environment{}, errors.New("duplicate network connection across files")
			}
			joined.Connections = append(joined.Connections, c)
		}
		for _, r := range imp.Relationships {
			if !add("r", r.ID) {
				return Environment{}, errors.New("duplicate trust relationship across files")
			}
			joined.Relationships = append(joined.Relationships, r)
		}
	}
	for id, d := range devices {
		inv, ok := inventory[id]
		if !ok {
			continue
		}
		if !inv.signed || inv.scope != d.scope {
			return Environment{}, errors.New("device and inventory identities require the same signed scope")
		}
		target, source := &joined.Assets[inv.index], &joined.Assets[d.index]
		if target.Class != source.Class || target.Enrollment == EnrollmentRevoked || target.Stale || len(target.Conflicts)+len(target.Evidence)+len(target.DeviceEvidence) > 0 {
			return Environment{}, errors.New("conflicting or revoked inventory and device evidence")
		}
		target.Evidence, target.receipts = source.Evidence, source.receipts
		target.LastAssessed, target.EvidenceSource = source.LastAssessed, source.EvidenceSource
		target.AssessmentCapable, target.ClassificationState = source.AssessmentCapable, source.ClassificationState
		source.ID = ""
	}
	unique := joined.Assets[:0]
	for _, a := range joined.Assets {
		if a.ID != "" {
			unique = append(unique, a)
		}
	}
	joined.Assets = unique
	return CombineOfflineReports(snaps, []TopologyImport{joined}, now), nil
}
