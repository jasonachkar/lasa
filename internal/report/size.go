package report

import (
	"encoding/json"
	"reflect"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Size returns exactly len(Marshal(s)) without building the document. Each
// top-level slice element is encoded on its own, so peak memory is one
// element rather than the whole report. It assumes s is already sorted and
// normalized, as Marshal does before encoding.
func Size(s domain.Snapshot) (int, error) {
	domain.EmptyCollections(&s)
	v := reflect.ValueOf(s)
	t := v.Type()
	total := len("{\n") + len("}")
	fields := 0
	for i := 0; i < t.NumField(); i++ {
		name, omitEmpty, ok := jsonName(t.Field(i))
		if !ok {
			continue
		}
		fv := v.Field(i)
		if omitEmpty && isEmptyValue(fv) {
			continue
		}
		if fields > 0 {
			total += len(",\n")
		}
		fields++
		n, e := valueSize(fv)
		if e != nil {
			return 0, e
		}
		key, _ := json.Marshal(name)
		total += len("  ") + len(key) + len(": ") + n
	}
	if fields > 0 {
		total += len("\n")
	}
	return total, nil
}

// ElementSizes returns the encoded size each element contributes to a
// top-level slice field of the report, including its indentation and
// separator, keyed by index.
func ElementSizes(slice any) ([]int, error) {
	v := reflect.ValueOf(slice)
	out := make([]int, v.Len())
	for i := 0; i < v.Len(); i++ {
		raw, e := json.MarshalIndent(v.Index(i).Interface(), "    ", "  ")
		if e != nil {
			return nil, e
		}
		out[i] = len("    ") + len(raw) + len(",\n")
	}
	return out, nil
}

// valueSize is the encoded size of a top-level field value at indent depth 1.
func valueSize(v reflect.Value) (int, error) {
	if v.Kind() != reflect.Slice || v.Len() == 0 {
		raw, e := json.MarshalIndent(v.Interface(), "  ", "  ")
		return len(raw), e
	}
	elements, e := ElementSizes(v.Interface())
	if e != nil {
		return 0, e
	}
	n := len("[\n") + len("  ]") - len(",")
	for _, size := range elements {
		n += size
	}
	return n, nil
}

func jsonName(f reflect.StructField) (string, bool, bool) {
	if !f.IsExported() {
		return "", false, false
	}
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, false
	}
	name, opts, _ := strings.Cut(tag, ",")
	omitEmpty := strings.Contains(opts, "omitempty")
	if name != "" {
		return name, omitEmpty, true
	}
	return f.Name, omitEmpty, true
}

func isEmptyValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}
