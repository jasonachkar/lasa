// Package report renders saved evidence without accessing the scanned system.
package report

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jasonachkar/lasa/internal/compliance"
	"github.com/jasonachkar/lasa/internal/domain"
)

const MaxInput = 64 << 20

func Safe(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[0])
			s = s[1:]
			continue
		}
		s = s[size:]
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			quoted := strconv.QuoteRuneToASCII(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ErrExportLimit reports a JSON export that cannot be written or read back.
var ErrExportLimit = fmt.Errorf("report exceeds the %d MiB export limit even after reducing file scope; narrow --roots or lower --max-files/--max-processes", MaxInput>>20)

// Marshal produces the canonical JSON export: sorted, with empty collections
// encoded as [] or {} rather than null.
func Marshal(s domain.Snapshot) ([]byte, error) {
	s = domain.SanitizeSnapshot(s)
	s.Sort()
	domain.EmptyCollections(&s)
	return json.MarshalIndent(s, "", "  ")
}

func Render(s domain.Snapshot, format string) ([]byte, error) {
	s = domain.SanitizeSnapshot(s)
	s.Sort()
	domain.EmptyCollections(&s)
	switch format {
	case "json":
		raw, e := Marshal(s)
		if e == nil && len(raw) > MaxInput {
			return nil, ErrExportLimit
		}
		return raw, e
	case "terminal":
		return renderTerminal(s, TerminalOptions{}), nil
	case "html":
		return html(s)
	case "sarif":
		return sarif(s)
	case "cyclonedx":
		return RenderCycloneDX(s)
	case "secureobs":
		return RenderSecureObsJSON(s)
	case "compliance":
		return compliance.RenderJSON(compliance.Evaluate(s))
	default:
		return nil, fmt.Errorf("unsupported format %q; choose terminal, json, html, sarif, cyclonedx, compliance or secureobs", format)
	}
}
func Decode(raw []byte) (domain.Snapshot, error) {
	var s domain.Snapshot
	if len(raw) > MaxInput {
		return s, fmt.Errorf("report exceeds 64MiB")
	}
	if e := jsonv2.Unmarshal(raw, &s, jsonv2.RejectUnknownMembers(true)); e != nil {
		return s, fmt.Errorf("invalid report JSON: %w", e)
	}
	if s.Schema != domain.SchemaVersion || s.ScanID == "" || s.Host.ID == "" {
		return s, fmt.Errorf("report requires supported schema %s, scan_id and host.id", domain.SchemaVersion)
	}
	if len(s.Observations)+len(s.HistoricalObservations) > 200000 || len(s.Graph.Edges) > 200000 || len(s.Findings) > 65536 {
		return s, fmt.Errorf("report structural budget exceeded")
	}
	nodes := map[string]bool{}
	for _, n := range s.Graph.Nodes {
		if n.ID == "" || nodes[n.ID] {
			return s, fmt.Errorf("empty or duplicate graph node %q", n.ID)
		}
		nodes[n.ID] = true
	}
	if len(s.Processes) > 65536 || len(s.Sockets) > 65536 || len(s.Mounts) > 32768 || len(s.Files) > 100000 || len(s.Evaluations) > 2000000 || len(s.Packages) > 65536 || len(s.ControlResults) > 4096 || len(s.Vulnerabilities) > 65536 {
		return s, fmt.Errorf("report entity budget exceeded")
	}
	for _, cr := range s.ControlResults {
		switch cr.Status {
		case domain.ControlPass, domain.ControlFail, domain.ControlUnknown, domain.ControlNotApplicable, domain.ControlError, domain.ControlNotAssessed:
		default:
			return s, fmt.Errorf("invalid control status %q", cr.Status)
		}
	}
	if s.Assessment != nil {
		switch s.Assessment.Verdict {
		case domain.VerdictPass, domain.VerdictFail, domain.VerdictInconclusive:
		default:
			return s, fmt.Errorf("invalid baseline verdict %q", s.Assessment.Verdict)
		}
	}
	for _, c := range s.Coverage {
		if s.Complete && !c.Complete {
			return s, fmt.Errorf("complete snapshot has incomplete collector coverage")
		}
	}
	ids := map[string]bool{}
	for _, o := range s.Observations {
		if o.ID == "" || ids[o.ID] {
			return s, fmt.Errorf("missing or duplicate observation ID %q", o.ID)
		}
		ids[o.ID] = true
		switch o.State {
		case domain.Observed, domain.NotObserved, domain.Unknown, domain.NotApplicable:
		default:
			return s, fmt.Errorf("invalid observation state %q", o.State)
		}
	}
	for _, o := range s.Observations {
		for _, id := range o.Evidence {
			if !ids[id] {
				return s, fmt.Errorf("observation %s references missing evidence %s", o.ID, id)
			}
		}
	}
	if err := validateReceipts(s, ids); err != nil {
		return s, err
	}
	findingIDs := map[string]bool{}
	for _, f := range s.Findings {
		if f.ID == "" || findingIDs[f.ID] || !nodes[f.Subject] {
			return s, fmt.Errorf("invalid, duplicate, or missing-subject finding %q", f.ID)
		}
		findingIDs[f.ID] = true
		if f.Priority < 0 || f.Priority > 100 {
			return s, fmt.Errorf("invalid priority in finding %s", f.ID)
		}
		switch f.Severity {
		case "critical", "high", "medium", "low", "informational":
		default:
			return s, fmt.Errorf("invalid severity in finding %s", f.ID)
		}
		switch f.Confidence {
		case "confirmed", "high", "medium", "low", "unknown":
		default:
			return s, fmt.Errorf("invalid confidence in finding %s", f.ID)
		}
		switch f.Exposure {
		case domain.Confirmed, domain.Potential, domain.Local, domain.UnknownExposure:
		default:
			return s, fmt.Errorf("invalid exposure in finding %s", f.ID)
		}
		for _, subject := range f.Subjects {
			if !nodes[subject] {
				return s, fmt.Errorf("finding references unknown affected subject %s", subject)
			}
		}
		for _, id := range f.Path.Entities {
			if !nodes[id] {
				return s, fmt.Errorf("attack scenario references unknown entity %s", id)
			}
		}
		for _, id := range f.Evidence {
			if !ids[id] {
				return s, fmt.Errorf("finding %s references missing evidence %s", f.ID, id)
			}
		}
	}
	for _, e := range s.Graph.Edges {
		if !nodes[e.From] || !nodes[e.To] {
			return s, fmt.Errorf("graph edge references unknown endpoint")
		}
		if len(e.Evidence) == 0 {
			return s, fmt.Errorf("graph edge missing provenance")
		}
		for _, id := range e.Evidence {
			if !ids[id] {
				return s, fmt.Errorf("graph references missing evidence %s", id)
			}
		}
	}
	return domain.SanitizeSnapshot(s), nil
}

func sarif(s domain.Snapshot) ([]byte, error) {
	v := newView(s)
	byRule := map[string]domain.Finding{}
	for _, f := range s.Findings {
		if _, ok := byRule[f.RuleID]; !ok {
			byRule[f.RuleID] = f
		}
	}
	keys := make([]string, 0, len(byRule))
	for id := range byRule {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	descriptors := []any{}
	for _, id := range keys {
		f := byRule[id]
		descriptors = append(descriptors, map[string]any{"id": id, "name": id, "shortDescription": map[string]string{"text": f.Title}, "fullDescription": map[string]string{"text": f.Description}, "help": map[string]string{"text": f.Remediation}, "properties": map[string]any{"security-severity-label": f.Severity}})
	}
	results := []any{}
	for _, f := range s.Findings {
		level := "warning"
		if f.Severity == "critical" || f.Severity == "high" {
			level = "error"
		} else if f.Severity == "low" || f.Severity == "informational" {
			level = "note"
		}
		subject := v.subject(f)
		text := f.Title + ": " + subject + "."
		if why := v.why(f); why != "" {
			text += " " + why + "."
		}
		text += " " + f.Path.ConditionalStep + " Remediation: " + f.Remediation
		kind := v.kinds[f.Subject]
		if kind == "" {
			kind = "resource"
		}
		location := map[string]any{"logicalLocations": []any{map[string]string{"name": subject, "fullyQualifiedName": kind + ":" + subject, "kind": "resource"}}}
		properties := map[string]any{"confidence": f.Confidence, "exposure": f.Exposure, "priority": f.Priority, "evidence": f.Evidence, "warnings": f.Warnings, "subject_id": f.Subject, "stable_subject": f.StableSubject, "host_id": s.Host.ID}
		if file, ok := v.files[f.Subject]; ok {
			// A host file is a real artifact location, not a fabricated
			// source-code position.
			location["physicalLocation"] = map[string]any{"artifactLocation": map[string]string{"uri": (&url.URL{Scheme: "file", Path: file.Path}).String()}}
			properties["mode"] = fmt.Sprintf("%04o", file.Mode&0o7777)
			properties["uid"] = file.UID
			properties["gid"] = file.GID
		}
		r := map[string]any{"ruleId": f.RuleID, "level": level, "message": map[string]string{"text": text}, "partialFingerprints": map[string]string{"lasa/v1": f.ID}, "locations": []any{location}, "properties": properties}
		if f.Suppressed {
			r["suppressions"] = []any{map[string]string{"kind": "external", "justification": f.SuppressionReason, "status": "accepted"}}
		}
		results = append(results, r)
	}
	return json.MarshalIndent(map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "LASA", "version": domain.Version, "informationUri": "https://github.com/jasonachkar/lasa", "rules": descriptors}}, "results": results, "invocations": []any{map[string]any{"executionSuccessful": true, "properties": map[string]any{"collectionComplete": s.Complete}}}}}}, "", "  ")
}
