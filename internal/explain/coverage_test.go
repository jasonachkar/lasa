package explain_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
)

var fixtureTime = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func fixture(osName string, values map[string]string) domain.Snapshot {
	snap := domain.Snapshot{Host: domain.Host{ID: "fixture-host", OS: osName, Architecture: "amd64"}, Started: fixtureTime, Completed: fixtureTime}
	for key, value := range values {
		snap.Observations = append(snap.Observations, domain.Observation{
			ID: "obs-" + key, Key: key, Value: value, State: domain.Observed, Subject: "fixture-host",
			Source: "fixture:" + key, Collector: "fixture", At: fixtureTime,
		})
	}
	return snap
}

func candidates(p assessment.Predicate) (pass, fail string) {
	want := ""
	if len(p.Want) > 0 {
		want = p.Want[0]
	}
	n, numErr := strconv.Atoi(want)
	other := func() string {
		switch {
		case numErr == nil:
			return strconv.Itoa(n + 1)
		case want == "true":
			return "false"
		case want == "false":
			return "true"
		case want == "yes":
			return "no"
		case want == "no":
			return "yes"
		}
		return "fixture-other"
	}
	switch p.Op {
	case "=":
		return want, other()
	case "!=":
		return other(), want
	case ">=":
		return want, strconv.Itoa(n - 1)
	case "<=":
		return want, strconv.Itoa(n + 1)
	case "between":
		hi, _ := strconv.Atoi(p.Want[len(p.Want)-1])
		return want, strconv.Itoa(hi + 1)
	case "one_of":
		return want, "fixture-other"
	case "none_of":
		return "fixture-other", want
	case "presence":
		return domain.PresenceConfigured, domain.PresenceAbsent
	}
	return "true", "false"
}

// variants add the snapshot collections that some rules read instead of, or
// besides, observations.
var variants = []func(*domain.Snapshot){
	func(*domain.Snapshot) {},
	func(s *domain.Snapshot) {
		s.Files = []domain.File{{ID: "file-dir", Path: "/usr/bin", Mode: 0o40755}, {ID: "file-safe", Path: "/usr/bin/fixture", Mode: 0o755}}
		s.VulnDB = &domain.VulnDBStatus{Available: true, DistroCovered: true, UpdatedAt: fixtureTime}
	},
	func(s *domain.Snapshot) {
		s.Files = []domain.File{
			{ID: "file-dir", Path: "/usr/bin", Mode: 0o40777},
			{ID: "file-writable", Path: "/usr/bin/fixture", Mode: 0o777},
			{ID: "file-capability", Path: "/usr/local/bin/fixture-cap", Mode: 0o755, Capabilities: "cap_sys_admin+ep"},
			{ID: "file-socket", Path: "/var/run/docker.sock", Mode: 0o660},
		}
		s.VulnDB = &domain.VulnDBStatus{Available: true, DistroCovered: true, UpdatedAt: fixtureTime}
		s.Vulnerabilities = []domain.Vulnerability{{ID: "FIXTURE-1", Package: "fixture", Severity: "critical"}}
	},
	func(s *domain.Snapshot) {
		s.Coverage = []domain.Coverage{{Collector: "filesystem", Complete: true}, {Collector: "process", Complete: true}}
		s.Files = []domain.File{{ID: "file-dir", Path: "/usr/bin", Mode: 0o40755, Inode: 1, Device: 1}, {ID: "file-safe", Path: "/usr/bin/fixture", Mode: 0o755, Inode: 2, Device: 1}}
		s.Processes = []domain.Process{{ID: "process-safe", PID: 1, Name: "fixture", Capabilities: map[string]uint64{"CapEff": 0}, Seccomp: 2, NoNewPrivs: 1, Identity: domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}}}}
		s.VulnDB = &domain.VulnDBStatus{Available: true, DistroCovered: true, UpdatedAt: fixtureTime}
		s.Packages = []domain.Package{{Name: "fixture", Version: "1"}}
		identified(s)
		s.Observations = append(s.Observations, domain.Observation{ID: "obs-pkg-count", Key: "pkg.count", Value: "1", State: domain.Observed, Subject: "fixture-host", At: fixtureTime})
	},
	func(s *domain.Snapshot) {
		s.Coverage = []domain.Coverage{{Collector: "filesystem", Complete: true}, {Collector: "process", Complete: true}}
		s.Files = []domain.File{{ID: "file-socket", Path: "/var/run/docker.sock", Mode: 0o666, Inode: 3, Device: 1}}
		defer identified(s)
		s.Processes = []domain.Process{{ID: "process-root", PID: 1, Name: "fixture", Capabilities: map[string]uint64{"CapEff": 1 << 21}}}
	},
}

// identified adds the per-file and per-process evidence that resource-level
// rules require before they will pass.
func identified(s *domain.Snapshot) {
	add := func(subject, key, value string) {
		s.Observations = append(s.Observations, domain.Observation{ID: "obs-" + subject + "-" + key, Key: key, Value: value, Subject: subject, ResourceID: subject, State: domain.Observed, Source: "fixture", At: fixtureTime})
	}
	for i, f := range s.Files {
		s.Files[i].ACL = domain.NotObserved // no extended ACL
		add(f.ID, "file.metadata", fmt.Sprintf("mode=0%o uid=%d gid=%d inode=%d device=%d", f.Mode&0o7777, f.UID, f.GID, f.Inode, f.Device))
		add(f.ID, "file.capability", f.Capabilities)
	}
	for _, p := range s.Processes {
		add(p.ID, "capability.mask", fmt.Sprintf("%x", p.Capabilities["CapEff"]))
		add(p.ID, "isolation.seccomp", strconv.Itoa(p.Seccomp))
		add(p.ID, "isolation.no_new_privs", strconv.Itoa(p.NoNewPrivs))
		add(p.ID, "identity.euid", strconv.Itoa(int(p.Identity.UID[1])))
	}
}

// generic values tried for rules with their own evaluator.
var probes = []string{"true", "false", "0", "1", "999999", "yes", "no", "enabled", "disabled", "fixture-other", "2", "14", "4096", "", "container", "wsl2", "vm", "bare_metal", "arm64", "amd64", "x86_64", "store", "osxkeychain", "[integrity]", "[none]", "dnf", "yum", "zypper", "apt"}

// find returns observation values that make the real evaluator produce status.
func find(t *testing.T, osName, id string, status domain.ControlStatus) (domain.Snapshot, bool) {
	t.Helper()
	var values map[string]string
	var keys []string
	var predicates []assessment.Predicate
	environment := ""
	// Container and WSL rules hide their keys behind the environment.
	for _, env := range []string{"", "container", "wsl2"} {
		probe := map[string]string{"platform.environment": env}
		snap := fixture(osName, probe)
		if trace, ok := assessment.NewTracer(&snap, "").Trace(id); ok && trace.NotApplicable == "" {
			environment = env
			break
		}
	}
	values = map[string]string{}
	if environment != "" {
		values["platform.environment"] = environment
		keys = append(keys, "platform.environment")
	}
	for _, manager := range []string{"apt", "dnf", "yum", "zypper"} {
		snap := fixture(osName, map[string]string{"pkg.manager": manager})
		if trace, ok := assessment.NewTracer(&snap, "").Trace(id); ok && trace.NotApplicable == "" && len(trace.Predicates) > 0 {
			if _, gated := fixtureReads(trace, "pkg.manager"); gated {
				values["pkg.manager"] = manager
				keys = append(keys, "pkg.manager")
				break
			}
		}
	}
	// Discover the keys the evaluator asks for, including those behind gates.
	for round := 0; round < 6; round++ {
		snap := fixture(osName, values)
		trace, ok := assessment.NewTracer(&snap, "").Trace(id)
		if !ok {
			return domain.Snapshot{}, false
		}
		added := false
		predicates = trace.Predicates
		for _, read := range trace.Reads {
			if _, seen := values[read.Key]; seen {
				continue
			}
			value := "true"
			if read.Stage == assessment.StageApplicability {
				value = "1" // satisfies both presence and count gates
			}
			for _, p := range trace.Predicates {
				if p.Key == read.Key {
					value, _ = candidates(p)
				}
			}
			values[read.Key], added = value, true
			keys = append(keys, read.Key)
		}
		if !added {
			break
		}
	}
	var found domain.Snapshot
	variant := variants[0]
	matches := func(v map[string]string) bool {
		snap := fixture(osName, v)
		variant(&snap)
		results, _, _ := assessment.Evaluate(&snap, assessment.Options{Selected: map[string]bool{id: true}})
		if len(results) == 1 && results[0].Status == status {
			found = snap
			return true
		}
		return false
	}
	for _, p := range predicates {
		pass, fail := candidates(p)
		if status == domain.ControlPass {
			values[p.Key] = pass
		} else {
			values[p.Key] = fail
		}
	}
	for _, variant = range variants {
		if matches(values) {
			return found, true
		}
		for _, key := range keys {
			original := values[key]
			for _, probe := range probes {
				values[key] = probe
				if matches(values) {
					return found, true
				}
			}
			values[key] = original
		}
	}
	// Rules that combine several facts: a seeded search keeps this repeatable.
	random := rand.New(rand.NewPCG(1, 2))
	preferred := []string{"true", "false", "0", "1", "container", "wsl2", "2", "arm64", "x86_64", "store", "osxkeychain", "[integrity]", "no", "dnf", "yum", "zypper"}
	for range 3000 {
		variant = variants[random.IntN(len(variants))]
		all := map[string]string{}
		for _, key := range keys {
			pool := probes
			if random.IntN(3) > 0 {
				pool = preferred
			}
			all[key] = pool[random.IntN(len(pool))]
		}
		if matches(all) {
			return found, true
		}
	}
	return domain.Snapshot{}, false
}

func fixtureReads(trace assessment.Trace, key string) (assessment.Read, bool) {
	for _, r := range trace.Reads {
		if r.Key == key {
			return r, true
		}
	}
	return assessment.Read{}, false
}

// presenceOnly reports a rule that any present value satisfies. Absence is
// recorded as unknown, so the rule has no failing observation to explain.
func presenceOnly(osName, id string) bool {
	snap := fixture(osName, nil)
	trace, _ := assessment.NewTracer(&snap, "").Trace(id)
	for _, p := range trace.Predicates {
		if p.Op == "!=" && len(p.Want) == 1 && p.Want[0] == "" {
			return true
		}
	}
	return false
}

type coverageRow struct {
	ID       string           `json:"id"`
	Version  string           `json:"version"`
	Platform string           `json:"platform"`
	Strategy explain.Strategy `json:"strategy"`
	Fixtures []string         `json:"fixtures"`
	Gaps     []string         `json:"gaps,omitempty"`
}

// Every registered host control must explain a pass, a failure and missing
// evidence produced by its own evaluator. Set LASA_COVERAGE_MANIFEST to write
// the manifest outside the repository.
func TestEveryHostControlHasAnExplanation(t *testing.T) {
	var rows []coverageRow
	for _, osName := range []string{"linux", "windows", "darwin"} {
		specs := assessment.CatalogForOS(osName)
		gaps, total := map[string][]string{}, 0
		for _, spec := range specs {
			total++
			row := coverageRow{ID: spec.ID, Version: spec.Version, Platform: osName}
			for _, status := range []domain.ControlStatus{domain.ControlPass, domain.ControlFail, domain.ControlUnknown} {
				snap := fixture(osName, nil)
				if status == domain.ControlFail && presenceOnly(osName, spec.ID) {
					row.Fixtures = append(row.Fixtures, "fail unreachable: presence-only rule")
					continue
				}
				if status != domain.ControlUnknown {
					var ok bool
					if snap, ok = find(t, osName, spec.ID, status); !ok {
						row.Gaps = append(row.Gaps, "no "+string(status)+" fixture")
						continue
					}
				}
				results, assessed, _ := assessment.Evaluate(&snap, assessment.Options{Selected: map[string]bool{spec.ID: true}})
				snap.ControlResults, snap.Assessment = results, &assessed
				if len(results) != 1 {
					row.Gaps = append(row.Gaps, "no result")
					continue
				}
				detail, ok := explain.New(snap).Control(spec.ID)
				if !ok {
					row.Gaps = append(row.Gaps, "no detail")
					continue
				}
				got := results[0].Status
				row.Fixtures = append(row.Fixtures, strings.ToLower(string(got)))
				row.Strategy = detail.Strategy
				for _, gap := range detailGaps(detail, got) {
					row.Gaps = append(row.Gaps, string(got)+": "+gap)
				}
			}
			for _, g := range row.Gaps {
				gaps[g] = append(gaps[g], spec.ID)
			}
			rows = append(rows, row)
		}
		for gap, ids := range gaps {
			shown := ids
			if len(shown) > 12 {
				shown = shown[:12]
			}
			t.Errorf("%s: %s: %d of %d controls: %s", osName, gap, len(ids), total, strings.Join(shown, " "))
		}
	}
	if path := os.Getenv("LASA_COVERAGE_MANIFEST"); path != "" {
		data, err := json.MarshalIndent(rows, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func detailGaps(d explain.Detail, status domain.ControlStatus) []string {
	var gaps []string
	add := func(bad bool, what string) {
		if bad {
			gaps = append(gaps, what)
		}
	}
	add(d.Lead == "", "empty lead")
	add(len(d.Steps) == 0, "no decision steps")
	add(d.Strategy.Source == "" || d.Strategy.Source == "saved_evidence", "no source strategy")
	add(d.Strategy.Mechanism == "", "unmapped security mechanism")
	add(len(d.Graph.Nodes) == 0 && d.Graph.NoPath == "", "no graph and no reason")
	for _, e := range d.Graph.Edges {
		add(e.Verb == "" || e.Reason == "" || e.Basis == "" || e.State == "", "incomplete edge")
		add(e.State == explain.EdgeObserved && len(e.Evidence) == 0, "observed edge without evidence")
	}
	switch status {
	case domain.ControlFail:
		add(len(d.Fix.Change) == 0 || d.Fix.Change[0] == "", "no fix")
		add(len(d.Fix.Verify) == 0, "no verification")
		add(d.Risk.Consequence == "", "no consequence")
		add(len(d.Fix.Check)+len(d.Fix.Manual) == 0, "no read-only check")
	case domain.ControlUnknown, domain.ControlError:
		add(len(d.Risk.Unknowns) == 0, "no evidence gap")
		add(len(d.Fix.Change) == 0, "no safe next step")
	}
	return gaps
}
