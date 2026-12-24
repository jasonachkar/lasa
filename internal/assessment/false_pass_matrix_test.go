package assessment

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

// A false PASS is a security regression: these tests run every built-in control
// for every operating system against evidence that cannot support one.

// evidenceKeys collects every observation-key literal in the package, so new
// controls are covered without maintaining a list.
func evidenceKeys(t *testing.T) []string {
	t.Helper()
	shape := regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9_\-/]+)+$`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if value, err := strconv.Unquote(lit.Value); err == nil && shape.MatchString(value) {
					seen[value] = true
				}
			}
			return true
		})
	}
	if len(seen) < 100 {
		t.Fatalf("only %d evidence keys found; key discovery is broken", len(seen))
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	return keys
}

func assertNoPass(t *testing.T, hostOS string, observations []domain.Observation) {
	t.Helper()
	snap := &domain.Snapshot{Host: domain.Host{ID: "host", OS: hostOS}, Observations: observations}
	results, assessment, _ := Evaluate(snap, Options{Baseline: "auto"})
	if len(results) == 0 {
		t.Fatalf("%s: no controls were evaluated", hostOS)
	}
	passed := []string{}
	for _, result := range results {
		if result.Status == domain.ControlPass {
			passed = append(passed, result.ID)
		}
	}
	if len(passed) > 0 {
		t.Errorf("%s: %d control(s) reported PASS without usable evidence: %s",
			hostOS, len(passed), strings.Join(passed, " "))
	}
	if assessment.Verdict == domain.VerdictPass {
		t.Errorf("%s: baseline verdict is PASS without usable evidence", hostOS)
	}
}

func TestNoControlPassesWithoutUsableEvidence(t *testing.T) {
	keys := evidenceKeys(t)
	// Values a collector could plausibly leave behind, including secure-looking ones.
	values := []string{"", "0", "1", "true", "false", "enabled", "disabled", "yes", "no", "2"}
	for _, hostOS := range []string{"linux", "windows", "darwin"} {
		t.Run(hostOS, func(t *testing.T) {
			assertNoPass(t, hostOS, nil)
			for _, value := range values {
				var unknown, contradictory []domain.Observation
				for _, key := range keys {
					unknown = append(unknown, domain.Observation{ID: "u-" + key, Key: key, State: domain.Unknown, Value: value})
					contradictory = append(contradictory,
						domain.Observation{ID: "a-" + key, Key: key, State: domain.Observed, Value: value},
						domain.Observation{ID: "b-" + key, Key: key, State: domain.Observed, Value: value + "-conflict"})
				}
				assertNoPass(t, hostOS, unknown)
				assertNoPass(t, hostOS, contradictory)
			}
		})
	}
}

// Proves the matrix above can detect a PASS: the same harness with consistent,
// successfully collected evidence must produce at least one.
func TestFalsePassHarnessSeesRealPasses(t *testing.T) {
	var observations []domain.Observation
	for _, key := range evidenceKeys(t) {
		observations = append(observations, domain.Observation{ID: key, Key: key, State: domain.Observed, Value: "1"})
	}
	for _, hostOS := range []string{"linux", "windows", "darwin"} {
		results, _, _ := Evaluate(&domain.Snapshot{Host: domain.Host{ID: "host", OS: hostOS}, Observations: observations}, Options{Baseline: "auto"})
		passed := 0
		for _, result := range results {
			if result.Status == domain.ControlPass {
				passed++
			}
		}
		if passed == 0 {
			t.Errorf("%s: harness never observes PASS, so the negative matrix proves nothing", hostOS)
		}
	}
}
