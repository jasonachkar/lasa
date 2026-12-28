package netsec

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// PolicyCoverage is a signer's statement about the bounded inventory in this
// document. A JSON field alone never supplies coverage to the evaluator.
type PolicyCoverage struct {
	Inventory   bool `json:"inventory"`
	Segments    bool `json:"segments"`
	Connections bool `json:"connections"`
	Backups     bool `json:"backups"`
}
type policyReceipt struct {
	digest             [32]byte
	collected, expires time.Time
	coverage           PolicyCoverage
}

// Bind membership, endpoints and the full record set. A subset selected for
// display cannot inherit the original document's completeness. A separately
// granted device reading may enrich an existing member without changing it.
func inventoryDigest(assets []Asset, segments []NetworkSegment, connections []ConnectionRecord, relationships []TrustRelationship) [32]byte {
	type member struct {
		ID, Identity, Criticality string
		Class                     AssetClass
		Enrollment                EnrollmentStatus
		Segments                  []string
	}
	members := make([]member, 0, len(assets))
	for _, a := range assets {
		members = append(members, member{a.ID, a.StableHostID, a.Criticality, a.Class, a.Enrollment, a.Segments})
	}
	slices.SortFunc(members, func(a, b member) int { return strings.Compare(a.ID, b.ID) })
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, item := range []any{members, segments, connections, relationships} {
		if err := enc.Encode(item); err != nil {
			return [32]byte{}
		}
	}
	return [32]byte(h.Sum(nil))
}

func (t *TopologyImport) bindCoverage(grant TopologyGrant) error {
	if t.Coverage == nil {
		return nil
	}
	if !t.Coverage.Inventory || len(t.Assets) != len(grant.AssetIDs) {
		return errors.New("complete policy inventory must enumerate every granted subject")
	}
	assets := map[string]bool{}
	seg := map[string]bool{}
	for _, s := range t.Segments {
		seg[s.ID] = true
	}
	for _, a := range t.Assets {
		assets[a.ID] = true
		if t.Coverage.Segments {
			if len(a.Segments) == 0 {
				return errors.New("complete segment membership is missing")
			}
			for _, sid := range a.Segments {
				if !seg[sid] {
					return errors.New("unknown signed segment")
				}
			}
		}
	}
	for _, c := range t.Connections {
		if !assets[c.SourceAssetID] || !assets[c.DestAssetID] {
			return errors.New("signed connection lacks a declared endpoint")
		}
	}
	for _, r := range t.Relationships {
		if !assets[r.FromAssetID] || !assets[r.ToAssetID] {
			return errors.New("signed relationship lacks a declared endpoint")
		}
	}
	digest := inventoryDigest(t.Assets, t.Segments, t.Connections, t.Relationships)
	if digest == [32]byte{} {
		return errors.New("policy digest unavailable")
	}
	t.receipt = &policyReceipt{digest, t.CollectedAt, t.ExpiresAt, *t.Coverage}
	return nil
}

func (e Environment) verifiedCoverage(now time.Time) PolicyCoverage {
	p := e.receipt
	if p == nil || e.Truncated || now.Before(p.collected) || !now.Before(p.expires) || now.Sub(p.collected) >= DefaultEvidenceAge {
		return PolicyCoverage{}
	}
	for _, a := range e.Assets {
		if a.Stale || a.Enrollment == EnrollmentRevoked || len(a.Conflicts) != 0 {
			return PolicyCoverage{}
		}
	}
	if p.digest != inventoryDigest(e.Assets, e.Segments, e.Connections, e.Relationships) {
		return PolicyCoverage{}
	}
	return p.coverage
}
