package netsec

import "github.com/jasonachkar/lasa/internal/domain"

func cloneEnvironment(env Environment) Environment {
	out := env
	out.Assets = cloneAssets(env.Assets)
	out.Segments = cloneSegments(env.Segments)
	out.Connections = cloneConnections(env.Connections)
	out.Relationships = cloneRelationships(env.Relationships)
	out.DeviceResults = cloneDeviceResults(env.DeviceResults)
	out.SegmentationFindings = cloneFindings(env.SegmentationFindings)
	out.CrossAssetResults = append([]CrossAssetResult(nil), env.CrossAssetResults...)
	out.MissingVisibilityHints = append([]string(nil), env.MissingVisibilityHints...)
	out.InventorySummary = cloneInventory(env.InventorySummary)
	return out
}

func cloneAssets(in []Asset) []Asset {
	if len(in) == 0 {
		return nil
	}
	out := make([]Asset, len(in))
	for i, a := range in {
		a.Interfaces = append([]NetworkInterface(nil), a.Interfaces...)
		for j := range a.Interfaces {
			a.Interfaces[j].Addresses = append([]string(nil), a.Interfaces[j].Addresses...)
		}
		a.Segments = append([]string(nil), a.Segments...)
		a.ObservedAddresses = append([]string(nil), a.ObservedAddresses...)
		a.Conflicts = append([]string(nil), a.Conflicts...)
		a.Tags = append([]string(nil), a.Tags...)
		a.Evidence = append([]domain.EvidenceRecord(nil), a.Evidence...)
		if a.DeviceEvidence != nil {
			cp := make(map[string]string, len(a.DeviceEvidence))
			for k, v := range a.DeviceEvidence {
				cp[k] = v
			}
			a.DeviceEvidence = cp
		}
		if a.PostureSummary != nil {
			p := *a.PostureSummary
			a.PostureSummary = &p
		}
		out[i] = a
	}
	return out
}

func cloneSegments(in []NetworkSegment) []NetworkSegment {
	if len(in) == 0 {
		return nil
	}
	out := make([]NetworkSegment, len(in))
	for i, s := range in {
		s.PolicyRefs = append([]string(nil), s.PolicyRefs...)
		out[i] = s
	}
	return out
}

func cloneConnections(in []ConnectionRecord) []ConnectionRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]ConnectionRecord, len(in))
	for i, c := range in {
		c.Notes = append([]string(nil), c.Notes...)
		if c.Evidence != nil {
			ev := *c.Evidence
			c.Evidence = &ev
		}
		out[i] = c
	}
	return out
}

func cloneRelationships(in []TrustRelationship) []TrustRelationship {
	if len(in) == 0 {
		return nil
	}
	out := make([]TrustRelationship, len(in))
	for i, r := range in {
		if r.Evidence != nil {
			ev := *r.Evidence
			r.Evidence = &ev
		}
		out[i] = r
	}
	return out
}

func cloneDeviceResults(in []DeviceControlResult) []DeviceControlResult {
	if len(in) == 0 {
		return nil
	}
	out := make([]DeviceControlResult, len(in))
	for i, r := range in {
		r.EvidenceIDs = append([]string(nil), r.EvidenceIDs...)
		out[i] = r
	}
	return out
}

func cloneFindings(in []SegmentationFinding) []SegmentationFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]SegmentationFinding, len(in))
	for i, f := range in {
		f.AssetIDs = append([]string(nil), f.AssetIDs...)
		f.SegmentIDs = append([]string(nil), f.SegmentIDs...)
		out[i] = f
	}
	return out
}

func cloneInventory(in InventorySummary) InventorySummary {
	out := in
	if in.ByClass != nil {
		out.ByClass = make(map[AssetClass]int, len(in.ByClass))
		for k, v := range in.ByClass {
			out.ByClass[k] = v
		}
	}
	if in.ByEnrollment != nil {
		out.ByEnrollment = make(map[EnrollmentStatus]int, len(in.ByEnrollment))
		for k, v := range in.ByEnrollment {
			out.ByEnrollment[k] = v
		}
	}
	if in.ByClassification != nil {
		out.ByClassification = make(map[ClassificationState]int, len(in.ByClassification))
		for k, v := range in.ByClassification {
			out.ByClassification[k] = v
		}
	}
	if len(in.Conflicts) > 0 {
		out.Conflicts = make([]IdentityConflict, len(in.Conflicts))
		for i, c := range in.Conflicts {
			c.AssetIDs = append([]string(nil), c.AssetIDs...)
			out.Conflicts[i] = c
		}
	}
	return out
}
