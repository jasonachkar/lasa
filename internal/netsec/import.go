package netsec

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func validateTopology(t TopologyImport) error {
	if t.Schema != NetworkReportSchema || strings.TrimSpace(t.Source) == "" || len(t.Source) > 256 || len(t.Scope) > 256 {
		return errors.New("unsupported topology schema or source")
	}
	if len(t.Assets) > MaxTopologyAssets || len(t.Connections) > MaxTopologyConnections || len(t.Relationships) > MaxTopologyRelationships || len(t.Segments) > MaxTopologySegments {
		return errors.New("topology exceeds the structural budget")
	}
	ids := map[string]bool{}
	add := func(kind, id string) bool {
		if !validID.MatchString(id) || ids[kind+id] {
			return false
		}
		ids[kind+id] = true
		return true
	}
	count := 0
	for _, a := range t.Assets {
		if !add("a", a.ID) || !slices.Contains(AllAssetClasses, a.Class) || len(a.Interfaces) > 128 || len(a.Segments) > 64 || len(a.ObservedAddresses) > 512 || len(a.DeviceEvidence)+len(a.Evidence) > MaxDeviceEvidence {
			return errors.New("invalid, oversized or duplicate topology asset")
		}
		for _, ni := range a.Interfaces {
			if len(ni.Addresses) > 128 || ni.VLAN < 0 || ni.VLAN > 4094 {
				return errors.New("invalid network interface")
			}
		}
		count += len(a.DeviceEvidence) + len(a.Evidence)
		if count > MaxTopologyEvidence {
			return errors.New("device evidence budget exceeded")
		}
		for _, r := range a.Evidence {
			if !recordShape(a.Class, r) || r.AssetID != a.ID || !add("e", r.ID) || r.CollectedAt.IsZero() || !r.ExpiresAt.After(r.CollectedAt) {
				return errors.New("invalid device evidence, resource or type")
			}
		}
	}
	for _, s := range t.Segments {
		if !add("s", s.ID) || s.VLAN < 0 || s.VLAN > 4094 {
			return errors.New("invalid or duplicate network segment")
		}
	}
	for _, c := range t.Connections {
		if !add("c", c.ID) || !validID.MatchString(c.SourceAssetID) || !validID.MatchString(c.DestAssetID) {
			return errors.New("invalid or duplicate connection")
		}
		if c.Evidence != nil && !add("e", c.Evidence.ID) {
			return errors.New("invalid or duplicate boundary evidence")
		}
		switch c.Direction {
		case "", "inbound", "outbound", "bidirectional":
		default:
			return errors.New("unsupported connection direction")
		}
		switch c.State {
		case "", ConnObserved, ConnConfigured, ConnPotential, ConnVerifiedPolicyReachable, ConnBlockedByPolicy, ConnUnknown:
		default:
			return errors.New("unsupported connection state")
		}
		for _, s := range []EvidenceState{c.TransportSecurity, c.EndpointAuth, c.Authorization, c.Isolation, c.HostPosture} {
			switch s {
			case "", EvUnknown, EvPartial, EvVerifiedStrong, EvVerifiedWeak, EvNotApplicable:
			default:
				return errors.New("unsupported connection evidence state")
			}
		}
	}
	for _, r := range t.Relationships {
		if !add("r", r.ID) || !validID.MatchString(r.FromAssetID) || !validID.MatchString(r.ToAssetID) {
			return errors.New("invalid or duplicate relationship")
		}
		if r.Evidence != nil && !add("e", r.Evidence.ID) {
			return errors.New("invalid or duplicate relationship evidence")
		}
	}
	return nil
}

func offlineAsset(a Asset) Asset {
	a.receipts = nil
	a.fleet = nil
	a.EvidenceSource = string(domain.SourceOffline)
	if a.Enrollment != EnrollmentRevoked && a.Enrollment != EnrollmentUnverified {
		a.Enrollment = EnrollmentImported
	}
	a.AssessmentCapable = false
	a.LastAssessed = time.Time{}
	a.PostureSummary = nil
	a.Model = ""
	a.ClassificationState = ClassInferred
	if a.Class == AssetUnmanaged {
		a.ClassificationState = ClassUnknown
	}
	a.Hostname = domain.ScrubText(a.Hostname)
	a.Vendor = domain.ScrubText(a.Vendor)
	a.Evidence = slices.Clone(a.Evidence)
	for i := range a.Evidence {
		r := &a.Evidence[i]
		r.Source = domain.SourceOffline
		r.Verification = domain.Unverified
		r.Integrity = domain.Unverified
		r.AuthorizationScope = ""
		r.Limitations = []string{"Unverified offline observation."}
	}
	if a.DeviceEvidence != nil {
		safe := map[string]string{}
		for key, raw := range a.DeviceEvidence {
			sp, ok := deviceSpecs[a.Class][key]
			if !ok {
				continue
			}
			switch sp.Eval {
			case controlspec.EvalBool:
				if raw == "true" || raw == "false" {
					safe[key] = raw
				}
			case controlspec.EvalEq:
				if n, err := strconv.ParseUint(raw, 10, 32); err == nil && strconv.FormatUint(n, 10) == raw {
					safe[key] = raw
				}
			}
		}
		a.DeviceEvidence = safe
	}
	return a
}
func untrustedConnection(c ConnectionRecord) ConnectionRecord {
	c.proof = nil
	c.Evidence = nil
	c.EvidenceSource = string(domain.SourceOffline)
	if c.State == ConnBlockedByPolicy || c.State == ConnVerifiedPolicyReachable || c.State == "" {
		c.State = ConnUnknown
	}
	c.TransportSecurity = EvUnknown
	c.EndpointAuth = EvUnknown
	c.Authorization = EvUnknown
	c.Isolation = EvUnknown
	c.HostPosture = EvUnknown
	c.Notes = []string{"Offline claim. Reachability and security properties are unverified."}
	return c
}
func untrustedRelationship(r TrustRelationship) TrustRelationship {
	r.proof = nil
	r.Evidence = nil
	r.Mitigated = false
	r.MitigationNote = ""
	r.Confidence = "unknown"
	r.EvidenceSource = string(domain.SourceOffline)
	return r
}
func (a Asset) hasPolicyEvidence(now time.Time) bool {
	for _, r := range a.Evidence {
		if (strings.HasPrefix(r.Key, "dev.fw.") || strings.HasPrefix(r.Key, "dev.mgmt.")) && a.recordProblem(r, now) == domain.ReasonOK {
			return true
		}
	}
	return false
}
