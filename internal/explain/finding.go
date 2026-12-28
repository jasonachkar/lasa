package explain

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// controlScoreVersion marks findings synthesized from a baseline control.
const controlScoreVersion = "lasa.control/v1"

// Finding explains one finding. A baseline finding is explained by its control
// result. Vulnerability, custom-rule, correlation and older findings are
// explained from their own recorded evidence.
func (s *Service) Finding(f domain.Finding) Detail {
	if f.ScoreVersion == controlScoreVersion {
		if d, ok := s.Control(f.RuleID); ok && d.RuleVersion == f.RuleVersion {
			return d
		}
	}
	for _, v := range s.snap.Vulnerabilities {
		if f.StableSubject == fmt.Sprintf("package:%s:%s:%s", v.Package, v.InstalledVersion, v.ID) {
			return s.vulnerability(f, v)
		}
	}
	return s.recorded(f)
}

func (s *Service) findingFacts(d *Detail, f domain.Finding) {
	for _, id := range f.Evidence {
		if len(d.Facts) >= maxFacts {
			break
		}
		o, ok := s.current[id]
		if !ok {
			o, ok = s.historical[id]
		}
		if !ok {
			d.Notes = append(d.Notes, "Evidence "+short(id)+" is cited but is not in this report.")
			continue
		}
		x := fact(o)
		d.Facts = append(d.Facts, x)
		d.Steps = append(d.Steps, Step{Text: "Read " + x.Key + " = " + x.Value + " (" + string(x.Kind) + ", " + x.Layer + " state).", Evidence: ids(x)})
	}
}

func (s *Service) vulnerability(f domain.Finding, v domain.Vulnerability) Detail {
	d := Detail{
		Subject: v.Package, RuleID: f.RuleID, RuleVersion: f.RuleVersion, Title: f.Title, Status: "FAIL", Severity: f.Severity,
		Observed: s.snap.Completed, Strategy: Strategy{Evaluation: "installed version within advisory range", Source: "package_inventory", Mechanism: "installed software", Remediation: "package_update", Graph: "decision-path"},
	}
	s.findingFacts(&d, f)
	fixed := v.FixedVersion
	d.Lead = v.Package + " " + v.InstalledVersion + " matches advisory " + v.ID
	if fixed != "" {
		d.Lead += ", which lists " + fixed + " as fixed."
		d.Fix.Change = []string{"Update " + v.Package + " to " + fixed + " or later with the system package manager."}
	} else {
		d.Lead += ". The advisory lists no fixed version."
		d.Fix.Change = []string{"Follow the vendor advisory for " + v.ID + "; restrict or remove " + v.Package + " if the risk is not acceptable."}
	}
	d.Expected = "no installed version inside the affected range"
	d.Steps = append(d.Steps, Step{Text: "Compare: installed " + v.InstalledVersion + " falls in the affected range of " + v.ID + " (source " + v.AdvisorySource + ").", Evidence: f.Evidence})
	d.Risk = Risk{
		Target:      "Whatever uses " + v.Package + " on this host.",
		Consequence: clip(f.Path.PotentialImpact),
		Conditions:  []string{"The vulnerable component is built, loaded and used in this configuration."},
		Unknowns:    []Gap{{Missing: "Whether the vulnerable code is reachable, and whether the distribution backported a fix.", Effect: "A version match is not proof of exploitability.", Resolve: "Check the distribution's security tracker for " + v.ID + "."}},
	}
	if d.Risk.Consequence == "" {
		d.Risk.Consequence = "Impact depends on the defect described in the advisory."
	}
	d.Fix.Manual = []string{"Ask the system package manager for the installed version of " + v.Package + "; it should read " + v.InstalledVersion + "."}
	d.Fix.Owner = "The owner of package updates for this host."
	d.Fix.Effects = "Services using the package may need a restart."
	d.Fix.Backup = "Record the installed version and take the usual snapshot before updating."
	d.Fix.Rollback = "Reinstall " + v.InstalledVersion + " if the update breaks a dependent service."
	d.Fix.Verify = []string{"Rescan with a current advisory database; " + v.ID + " should no longer match."}
	b := newBuilder()
	pkg := b.node("package", v.Package+" "+v.InstalledVersion)
	adv := b.node("advisory", "Affected range of "+v.ID)
	b.edge(Edge{From: pkg, To: adv, Verb: "falls within", State: EdgeDerived, Reason: "Version comparison against the offline advisory database.", Evidence: f.Evidence, Basis: "version match"})
	b.edge(Edge{From: adv, To: b.node("use", "Vulnerable code is used"), Verb: "matters only if", State: EdgeUnknown, Reason: "LASA does not test reachability of the defect.", Basis: "not tested"})
	d.Graph = b.g
	d.Recheck = []string{"lasa db status", "lasa scan --format json --output refreshed.json", "lasa diff host.json refreshed.json"}
	return d
}

func (s *Service) recorded(f domain.Finding) Detail {
	d := Detail{
		Subject: f.Subject, RuleID: f.RuleID, RuleVersion: f.RuleVersion, Title: f.Title, Status: "FAIL", Severity: f.Severity,
		Observed: s.snap.Completed, Lead: clip(f.Description),
		Strategy: Strategy{Evaluation: "recorded rule " + f.RuleID, Source: "finding_record", Mechanism: "recorded", Remediation: "recorded", Graph: "recorded-path"},
	}
	if d.Lead == "" {
		d.Lead = f.Title + " matched the recorded evidence."
	}
	s.findingFacts(&d, f)
	for _, e := range s.snap.Evaluations {
		if e.RuleID == f.RuleID && e.Subject == f.Subject {
			d.Steps = append(d.Steps, Step{Text: "Evaluation: " + strings.TrimSpace(string(e.State)+" "+e.Reason), Evidence: e.Evidence})
		}
	}
	d.Risk = Risk{Conditions: f.Prerequisites, Consequence: clip(f.Path.PotentialImpact), Access: clip(strings.Join(f.Path.EntryConditions, "; "))}
	if len(d.Risk.Conditions) == 0 {
		d.Risk.Conditions = f.Path.EntryConditions
	}
	seen := map[string]bool{}
	for _, w := range append(append([]string(nil), f.Path.Uncertainties...), f.Warnings...) {
		if w != "" && !seen[w] {
			seen[w] = true
			d.Risk.Unknowns = append(d.Risk.Unknowns, Gap{Missing: clip(w)})
		}
	}
	if f.Remediation != "" {
		d.Fix.Change = []string{clip(f.Remediation)}
	}
	for _, file := range s.snap.Files {
		if file.ID == f.Subject {
			d.Fix.Manual = append(d.Fix.Manual, "Inspect ownership, permissions, ACLs and mount options on "+file.Path+" (for example with stat, getfacl and findmnt).")
		}
	}
	for _, p := range s.snap.Processes {
		if p.ID == f.Subject {
			name := p.Executable
			if name == "" {
				name = p.Name
			}
			d.Fix.Manual = append(d.Fix.Manual, fmt.Sprintf("Inspect process %s (PID %d), its service unit, listening sockets and effective capabilities before changing runtime privileges.", name, p.PID))
		}
	}
	for _, x := range d.Facts {
		if len(d.Fix.Manual) == 0 && x.Source != "" {
			d.Fix.Manual = append(d.Fix.Manual, "Without editing it, inspect "+x.Source+" for "+x.Label+".")
			break
		}
	}
	d.Fix.Verify = []string{"Rescan the same host with the same profile; the finding should be resolved with complete coverage."}
	d.Recheck = []string{"lasa scan --format json --output refreshed.json", "lasa diff host.json refreshed.json"}
	return d
}
