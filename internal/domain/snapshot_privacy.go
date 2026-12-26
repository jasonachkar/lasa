package domain

import (
	"reflect"
	"slices"
	"strconv"
)

// Legacy reports included a credential in both the observation and its
// evaluated result. Fact also included the raw value in its ID. Removing just
// the text leaves an offline verifier for that value in every referring edge.
const redisAuthenticationControl = "LASA-LNX-CFG-0498"

type evidenceReplacements map[string]string

func (m evidenceReplacements) observations(in []Observation, scan, scope string) []Observation {
	out := slices.Clone(in)
	for i := range out {
		o := &out[i]
		SanitizeObservation(o)
		_, linked := m[o.ID]
		if (o.Value != in[i].Value || linked) && o.ID != "" {
			id := Hash("lasa.redacted-observation/v1", scan, scope, strconv.Itoa(i), o.Subject, o.Key, o.Source)
			m[o.ID] = id
			o.ID = id
		}
	}
	return out
}

func (m evidenceReplacements) refs(ids []string) []string {
	if len(m) == 0 {
		return ids
	}
	var out []string
	for i, id := range ids {
		if v, ok := m[id]; ok {
			if out == nil {
				out = slices.Clone(ids)
			}
			out[i] = v
		}
	}
	if out != nil {
		return slices.DeleteFunc(out, func(id string) bool { return id == "" })
	}
	return ids
}

func (m evidenceReplacements) affected(ids []string) bool {
	if len(m) == 0 {
		return false
	}
	for _, id := range ids {
		if m[id] != "" {
			return true
		}
	}
	return false
}

func (m evidenceReplacements) edges(in []Edge) []Edge {
	if len(m) == 0 {
		return in
	}
	out := slices.Clone(in)
	for i := range out {
		out[i].Evidence = m.refs(out[i].Evidence)
	}
	return out
}

// Results exported without the original observation can still contain raw
// helper commands, passwords and their original observation digests.
func legacyCredential(c *ControlResult) bool {
	if c.Actual == "" || c.Actual == RedactedValue || (c.Status != ControlPass && c.Status != ControlFail) {
		return false
	}
	switch c.ID {
	case redisAuthenticationControl:
		return c.Actual != PresenceConfigured && c.Actual != PresenceAbsent
	case "LASA-MACOS-WKL-009":
		return !IsGitHelperClass(c.Actual)
	}
	return false
}

func (m evidenceReplacements) result(c *ControlResult) {
	sensitive := legacyCredential(c) || m.affected(c.Evidence)
	if sensitive {
		c.Actual = RedactedValue
		c.Reason = "Sensitive evidence was removed. Run a fresh assessment to verify this historical result."
	} else {
		c.Actual = ScrubText(c.Actual)
		c.Reason = ScrubText(c.Reason)
	}
	c.Limitations = scrubStrings(c.Limitations)
	c.Evidence = m.refs(c.Evidence)
	c.ResourceOutcomes = slices.Clone(c.ResourceOutcomes)
	for i := range c.ResourceOutcomes {
		r := &c.ResourceOutcomes[i]
		if sensitive || m.affected(r.Evidence) {
			r.Actual, r.Reason = RedactedValue, RedactedValue
		} else {
			r.Actual, r.Reason = ScrubText(r.Actual), ScrubText(r.Reason)
		}
		r.Evidence = m.refs(r.Evidence)
	}
	if receipt := c.Reassessment; receipt != nil && m.affected(receipt.EvidenceIDs) {
		updated := *receipt
		updated.EvidenceIDs = m.refs(receipt.EvidenceIDs)
		slices.Sort(updated.EvidenceIDs)
		c.Reassessment = &updated
	}
}

func (m evidenceReplacements) finding(f *Finding) {
	if m.affected(f.Evidence) || m.affected(f.Path.Evidence) {
		f.Description = "Sensitive supporting evidence was removed. Review a fresh scan before taking action."
	} else {
		f.Description = ScrubText(f.Description)
	}
	f.Title = ScrubText(f.Title)
	f.Remediation = ScrubText(f.Remediation)
	f.Warnings = scrubStrings(f.Warnings)
	f.Prerequisites = scrubStrings(f.Prerequisites)
	f.SuppressionReason = ScrubText(f.SuppressionReason)
	f.Evidence = m.refs(f.Evidence)
	f.Path.Evidence = m.refs(f.Path.Evidence)
	f.Path.Edges = m.edges(f.Path.Edges)
}

// SanitizeSnapshot returns a copy suitable for persistence and rendering.
// A signature is kept only if the signed data is unchanged.
func SanitizeSnapshot(in Snapshot) Snapshot {
	s := in
	ids := make(evidenceReplacements)
	// Remap all linked evidence, even if an earlier re-export already scrubbed
	// the observation value. Drop orphaned IDs instead of inventing evidence.
	for i := range in.ControlResults {
		c := &in.ControlResults[i]
		if legacyCredential(c) {
			for _, id := range c.Evidence {
				ids[id] = ""
			}
			for _, r := range c.ResourceOutcomes {
				for _, id := range r.Evidence {
					ids[id] = ""
				}
			}
		}
	}
	s.Observations = ids.observations(in.Observations, s.ScanID, "current")
	s.HistoricalObservations = ids.observations(in.HistoricalObservations, s.ScanID, "historical")
	if len(ids) > 0 {
		for _, obs := range [][]Observation{s.Observations, s.HistoricalObservations} {
			for i := range obs {
				obs[i].Evidence = ids.refs(obs[i].Evidence)
			}
		}
		s.Graph.Edges = ids.edges(s.Graph.Edges)
	}
	s.Findings = slices.Clone(in.Findings)
	for i := range s.Findings {
		ids.finding(&s.Findings[i])
	}
	s.Diagnostics = slices.Clone(in.Diagnostics)
	for i := range s.Diagnostics {
		d := &s.Diagnostics[i]
		d.Cause = ScrubText(d.Cause)
		d.Impact = ScrubText(d.Impact)
		d.Remediation = ScrubText(d.Remediation)
		d.Target = ScrubText(d.Target)
	}
	s.ControlResults = slices.Clone(in.ControlResults)
	for i := range s.ControlResults {
		ids.result(&s.ControlResults[i])
	}
	s.Evaluations = slices.Clone(in.Evaluations)
	for i := range s.Evaluations {
		e := &s.Evaluations[i]
		if ids.affected(e.Evidence) {
			e.Reason = RedactedValue
		} else {
			e.Reason = ScrubText(e.Reason)
		}
		e.Evidence = ids.refs(e.Evidence)
	}
	if s.EvidenceManifest != nil && !reflect.DeepEqual(s, in) {
		s.EvidenceManifest = nil
	}
	return s
}
