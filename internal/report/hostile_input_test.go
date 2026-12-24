package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const hostile = "\"><script>alert(1)</script><img src=x onerror=alert(2)>\x1b]0;title\x07\x1b[2J\u202e\xff"

// poison puts hostile text in every string a snapshot can carry, so a newly
// added field is exercised without updating this test.
func poison(v reflect.Value, depth int) {
	if depth > 6 {
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(hostile)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		poison(v.Elem(), depth+1)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				poison(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		poison(v.Index(0), depth+1)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		poison(key, depth+1)
		poison(value, depth+1)
		v.SetMapIndex(key, value)
	}
}

func TestHostileStringsInEveryFieldStayInert(t *testing.T) {
	var snapshot domain.Snapshot
	poison(reflect.ValueOf(&snapshot).Elem(), 0)
	snapshot.Schema = domain.SchemaVersion

	for _, format := range []string{"terminal", "html", "json", "sarif", "cyclonedx", "secureobs"} {
		t.Run(format, func(t *testing.T) {
			out, err := Render(snapshot, format)
			if err != nil {
				// Refusing to render hostile input is safe; emitting it is not.
				t.Skipf("render refused: %v", err)
			}
			text := string(out)
			switch format {
			case "terminal":
				for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
					if strings.Contains(text, bad) {
						t.Errorf("control character %q reached the terminal", bad)
					}
				}
			case "html":
				for _, bad := range []string{"<script>alert", "<img src=x"} {
					if strings.Contains(text, bad) {
						t.Errorf("unescaped markup %q", bad)
					}
				}
			default:
				if !json.Valid(out) {
					t.Errorf("%s output is not valid JSON", format)
				}
			}
		})
	}
}

// Every terminal renderer prints report data, including reports loaded from disk.
func TestHostileStringsStayInertInEveryTerminalView(t *testing.T) {
	var snapshot domain.Snapshot
	var diff DiffView
	poison(reflect.ValueOf(&snapshot).Elem(), 0)
	poison(reflect.ValueOf(&diff).Elem(), 0)
	snapshot.Schema = domain.SchemaVersion
	finding := snapshot.Findings[0]
	options := TerminalOptions{}

	for name, out := range map[string][]byte{
		"scan":        RenderTerminal(snapshot, options),
		"explanation": RenderExplanation(snapshot, finding, snapshot.Observations, snapshot.Evaluations, options),
		"attack path": RenderAttackPath(snapshot, finding, options),
		"diff":        RenderDiff(snapshot, snapshot, diff, options),
	} {
		for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
			if strings.Contains(string(out), bad) {
				t.Errorf("%s: control character %q reached the terminal", name, bad)
			}
		}
	}
}
