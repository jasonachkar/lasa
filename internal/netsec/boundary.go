package netsec

import (
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

const TopologyPayload = "lasa_network_policy"

type TopologyGrant struct {
	Scope       string    `json:"scope"`
	CollectorID string    `json:"collector_id"`
	KeyID       string    `json:"key_id"`
	AssetIDs    []string  `json:"asset_ids"`
	ValidFrom   time.Time `json:"valid_from"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked,omitempty"`
}

type boundaryProof struct {
	digest  [32]byte
	expires time.Time
}

func sealBoundary(value any, expires time.Time) (*boundaryProof, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return &boundaryProof{digest: sha256.Sum256(b), expires: expires}, nil
}
func (p *boundaryProof) valid(value any, r *domain.EvidenceRecord, now time.Time) bool {
	if p == nil || r == nil || !now.Before(p.expires) || !r.Current(now, DefaultEvidenceAge) {
		return false
	}
	digest, err := sealBoundary(value, p.expires)
	return err == nil && digest.digest == p.digest
}
func (c ConnectionRecord) verified(now time.Time) bool {
	return c.proof != nil && c.proof.valid(c, c.Evidence, now)
}
func (r TrustRelationship) verified(now time.Time) bool {
	return r.proof != nil && r.proof.valid(r, r.Evidence, now)
}

// VerifyTopologyImport accepts explicit measurements from an independently
// authorized signer. A signature on an inventory never enrolls its subjects.
// Each measured boundary must bind the source, destination (in the signed
// document), record ID, grant, collection window and positive verification.
func VerifyTopologyImport(raw []byte, g TopologyGrant, trust evidence.TrustStore, now time.Time) (TopologyImport, error) {
	var envelope evidence.Envelope
	if len(raw) == 0 || len(raw) > maxImportBytes || g.Revoked || g.ValidFrom.IsZero() || now.Before(g.ValidFrom) || !now.Before(g.ExpiresAt) || !validID.MatchString(g.Scope) || !validID.MatchString(g.CollectorID) || g.KeyID == "" || len(g.AssetIDs) == 0 || len(g.AssetIDs) > MaxTopologyAssets {
		return TopologyImport{}, errors.New("invalid policy grant, time or size")
	}
	if err := jsonv2.Unmarshal(raw, &envelope, jsonv2.RejectUnknownMembers(true)); err != nil || envelope.HostID != g.Scope || envelope.KeyID != g.KeyID || envelope.Sequence == 0 || envelope.SignedAt.Before(g.ValidFrom) || envelope.SignedAt.After(now) {
		return TopologyImport{}, errors.New("policy envelope outside grant")
	}
	if err := verifyNetworkSigner(envelope, TopologyPayload, trust); err != nil {
		return TopologyImport{}, err
	}
	var imp TopologyImport
	if err := jsonv2.Unmarshal(envelope.Payload, &imp, jsonv2.RejectUnknownMembers(true)); err != nil {
		return TopologyImport{}, errors.New("malformed policy evidence")
	}
	if err := validateTopology(imp); err != nil {
		return TopologyImport{}, err
	}
	if g.Scope != imp.Scope || g.CollectorID != imp.Source || imp.CollectedAt.Before(g.ValidFrom) || imp.CollectedAt.After(envelope.SignedAt) || now.Sub(imp.CollectedAt) >= DefaultEvidenceAge || !now.Before(imp.ExpiresAt) || imp.ExpiresAt.After(g.ExpiresAt) {
		return TopologyImport{}, errors.New("wrong policy source or collection window")
	}
	allowed := make(map[string]bool, len(g.AssetIDs))
	for _, id := range g.AssetIDs {
		if !validID.MatchString(id) || allowed[id] {
			return TopologyImport{}, errors.New("invalid or duplicate authorized asset")
		}
		allowed[id] = true
	}
	for i, a := range imp.Assets {
		if !allowed[a.ID] {
			return TopologyImport{}, errors.New("unauthorized asset in network policy")
		}
		imp.Assets[i] = offlineAsset(a)
	}
	valid := func(r *domain.EvidenceRecord, source, resource, key string, observed time.Time) bool {
		return r != nil && r.AssetID == source && r.ResourceID == resource && r.Key == key && r.AuthorizationScope == g.Scope && r.CollectorID == g.CollectorID && r.Boolean != nil && (*r.Boolean || key == "backup.immutable_or_isolated") && r.Count == nil && r.Source == domain.SourceSignedImport && r.Verification == domain.Verified && r.Integrity == domain.Verified && r.Confidence == domain.ConfidenceHigh && len(r.Limitations) == 0 && r.CollectedAt.Equal(observed) && !r.CollectedAt.Before(g.ValidFrom) && !r.CollectedAt.After(imp.CollectedAt) && !r.ExpiresAt.After(imp.ExpiresAt) && r.Current(now, DefaultEvidenceAge)
	}
	for i := range imp.Connections {
		c := &imp.Connections[i]
		if !allowed[c.SourceAssetID] || !allowed[c.DestAssetID] {
			return TopologyImport{}, errors.New("unauthorized connection endpoint")
		}
		if c.Evidence == nil {
			*c = untrustedConnection(*c)
			continue
		}
		if !valid(c.Evidence, c.SourceAssetID, c.ID, "boundary.connection", c.ObservedAt) {
			return TopologyImport{}, errors.New("invalid connection attestation")
		}
		c.EvidenceSource = imp.Source
		proof, err := sealBoundary(c, imp.ExpiresAt)
		if err != nil {
			return TopologyImport{}, err
		}
		c.proof = proof
	}
	for i := range imp.Relationships {
		r := &imp.Relationships[i]
		if !allowed[r.FromAssetID] || !allowed[r.ToAssetID] {
			return TopologyImport{}, errors.New("unauthorized relationship endpoint")
		}
		if r.Evidence == nil {
			*r = untrustedRelationship(*r)
			continue
		}
		key := "boundary.relationship"
		if r.Type == "backup_target" && r.Evidence.Key == "backup.immutable_or_isolated" {
			key = r.Evidence.Key
		}
		if !valid(r.Evidence, r.FromAssetID, r.ID, key, r.ObservedAt) {
			return TopologyImport{}, errors.New("invalid relationship attestation")
		}
		r.EvidenceSource = imp.Source
		proof, err := sealBoundary(r, imp.ExpiresAt)
		if err != nil {
			return TopologyImport{}, err
		}
		r.proof = proof
	}
	if err := imp.bindCoverage(g); err != nil {
		return TopologyImport{}, err
	}
	imp.signedPolicy = true
	return imp, nil
}
