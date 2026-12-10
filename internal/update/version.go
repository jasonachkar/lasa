// Package update implements package-manager-aware and cryptographically
// verified standalone updates for LASA.
package update

import (
	"fmt"
	"strconv"
	"strings"
)

// Version represents a parsed semantic version with optional prerelease,
// distribution package revision, and build metadata.
type Version struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Revision   string // e.g., "-1" from RPM/Arch or "-r0" from Alpine
	Build      string // e.g., "+meta"
	Raw        string
}

// ParseVersion parses a strict semantic version (optional leading "v") or a
// distribution-suffixed version string such as "0.2.2-1" or "0.2.2-r0".
func ParseVersion(raw string) (Version, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return Version{}, fmt.Errorf("invalid version %q", raw)
	}
	v := Version{Raw: s}
	s = strings.TrimPrefix(s, "v")

	// Strip optional epoch prefix (e.g., "0:0.2.2-1" from RPM/APT).
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		epoch := s[:idx]
		if epoch == "" || !allDigits(epoch) {
			return Version{}, fmt.Errorf("invalid version epoch in %q", raw)
		}
		s = s[idx+1:]
	}

	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		v.Build = s[idx+1:]
		s = s[:idx]
		if v.Build == "" || !validIdentifiers(v.Build) {
			return Version{}, fmt.Errorf("invalid build metadata in %q", raw)
		}
	}

	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		suffix := s[idx+1:]
		s = s[:idx]
		if suffix == "" || !validIdentifiers(suffix) {
			return Version{}, fmt.Errorf("invalid version suffix in %q", raw)
		}
		if isDistroRevision(suffix) {
			v.Revision = suffix
		} else {
			v.Prerelease = suffix
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("version %q must have MAJOR.MINOR.PATCH", raw)
	}
	var nums [3]int
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') || !allDigits(part) {
			return Version{}, fmt.Errorf("invalid numeric component %q in %q", part, raw)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return Version{}, fmt.Errorf("invalid numeric component %q in %q", part, raw)
		}
		nums[i] = n
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	return v, nil
}

// ParseStableVersion requires a stable MAJOR.MINOR.PATCH version without
// prerelease or build suffixes.
func ParseStableVersion(raw string) (Version, error) {
	v, err := ParseVersion(raw)
	if err != nil {
		return Version{}, err
	}
	if v.Prerelease != "" || v.Revision != "" || v.Build != "" {
		return Version{}, fmt.Errorf("expected stable MAJOR.MINOR.PATCH version, got %q", raw)
	}
	return v, nil
}

// Canonical returns MAJOR.MINOR.PATCH (plus prerelease if present).
func (v Version) Canonical() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		return base + "-" + v.Prerelease
	}
	return base
}

// IsDev reports whether this version identifies a local/development build.
func (v Version) IsDev() bool {
	if v.Prerelease == "" {
		return false
	}
	lower := strings.ToLower(v.Prerelease)
	return lower == "dev" || strings.HasPrefix(lower, "dev.") || strings.Contains(lower, "dirty")
}

// IsPrerelease reports whether this version carries a prerelease tag.
func (v Version) IsPrerelease() bool {
	return v.Prerelease != ""
}

// Compare returns -1 if v < other, 0 if equal (ignoring build metadata), and +1 if v > other.
func (v Version) Compare(other Version) int {
	if v.Major != other.Major {
		return cmpInt(v.Major, other.Major)
	}
	if v.Minor != other.Minor {
		return cmpInt(v.Minor, other.Minor)
	}
	if v.Patch != other.Patch {
		return cmpInt(v.Patch, other.Patch)
	}
	// SemVer 2.0.0: a normal version has higher precedence than a prerelease.
	if v.Prerelease == "" && other.Prerelease != "" {
		return 1
	}
	if v.Prerelease != "" && other.Prerelease == "" {
		return -1
	}
	if v.Prerelease != other.Prerelease {
		return compareIdentifiers(v.Prerelease, other.Prerelease)
	}
	// If both carry distribution packaging revisions (e.g. -1 vs -2, -r0 vs -r1), compare them.
	if v.Revision != "" && other.Revision != "" && v.Revision != other.Revision {
		return compareDistroRevision(v.Revision, other.Revision)
	}
	return 0
}

func isDistroRevision(s string) bool {
	// Numeric release suffix like "1", "2", "1.el9", "1.fc44", or Alpine "r0", "r1".
	if allDigits(s) {
		return true
	}
	if len(s) >= 2 && s[0] == 'r' && allDigits(s[1:]) {
		return true
	}
	if idx := strings.IndexByte(s, '.'); idx > 0 && allDigits(s[:idx]) {
		rest := s[idx+1:]
		for _, prefix := range []string{"el", "fc", "al", "amzn", "lp", "deb", "ubuntu"} {
			if strings.HasPrefix(rest, prefix) {
				return true
			}
		}
	}
	return false
}

func compareDistroRevision(a, b string) int {
	na := strings.TrimPrefix(a, "r")
	nb := strings.TrimPrefix(b, "r")
	if idx := strings.IndexByte(na, '.'); idx > 0 {
		na = na[:idx]
	}
	if idx := strings.IndexByte(nb, '.'); idx > 0 {
		nb = nb[:idx]
	}
	ia, errA := strconv.Atoi(na)
	ib, errB := strconv.Atoi(nb)
	if errA == nil && errB == nil && ia != ib {
		return cmpInt(ia, ib)
	}
	return strings.Compare(a, b)
}

func compareIdentifiers(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		numA := allDigits(pa[i])
		numB := allDigits(pb[i])
		switch {
		case numA && numB:
			ia, errA := strconv.Atoi(pa[i])
			ib, errB := strconv.Atoi(pb[i])
			if errA == nil && errB == nil {
				return cmpInt(ia, ib)
			}
			return strings.Compare(pa[i], pb[i])
		case numA && !numB:
			return -1
		case !numA && numB:
			return 1
		default:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return cmpInt(len(pa), len(pb))
}

func validIdentifiers(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
