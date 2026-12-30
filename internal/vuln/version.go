// Package vuln implements distribution-aware offline package vulnerability
// matching and native package version comparators for dpkg, RPM, APK, and Pacman.
package vuln

import (
	"strconv"
	"strings"
)

// Compare compares two package version strings using the native semantics of
// the specified Linux distribution or package ecosystem.
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func Compare(ecosystem, a, b string) int {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case strings.Contains(eco, "debian") || strings.Contains(eco, "ubuntu") || eco == "dpkg" || eco == "apt":
		return CompareDPKG(a, b)
	case strings.Contains(eco, "alpine") || eco == "apk":
		return CompareAPK(a, b)
	case strings.Contains(eco, "arch") || eco == "pacman" || eco == "alpm":
		return ComparePacman(a, b)
	case strings.Contains(eco, "rpm") || strings.Contains(eco, "red hat") || strings.Contains(eco, "rhel") ||
		strings.Contains(eco, "fedora") || strings.Contains(eco, "rocky") || strings.Contains(eco, "alma") ||
		strings.Contains(eco, "centos") || strings.Contains(eco, "suse") || strings.Contains(eco, "amazon"):
		return CompareRPM(a, b)
	case eco == "semver":
		return CompareSemVer(a, b)
	default:
		return CompareDPKG(a, b)
	}
}

// CompareSemVer implements SemVer 2.0.0 precedence comparison (ignoring build metadata).
func CompareSemVer(a, b string) int {
	pa, preA := splitSemVer(a)
	pb, preB := splitSemVer(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1 // release > pre-release
	}
	if preB == "" {
		return -1
	}
	sa := strings.Split(preA, ".")
	sb := strings.Split(preB, ".")
	for i := 0; i < len(sa) && i < len(sb); i++ {
		if sa[i] == sb[i] {
			continue
		}
		na, ea := strconv.Atoi(sa[i])
		nb, eb := strconv.Atoi(sb[i])
		if ea == nil && eb == nil {
			if na == nb {
				continue
			}
			if na < nb {
				return -1
			}
			return 1
		}
		if ea == nil {
			return -1 // numeric identifiers always have lower precedence than non-numeric
		}
		if eb == nil {
			return 1
		}
		if sa[i] < sb[i] {
			return -1
		}
		return 1
	}
	if len(sa) < len(sb) {
		return -1
	}
	if len(sa) > len(sb) {
		return 1
	}
	return 0
}

func splitSemVer(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	core, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	var nums [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		nums[i], _ = strconv.Atoi(parts[i])
	}
	return nums, pre
}

// CompareDPKG implements Debian Policy Manual §5.6.12 version comparison:
// [epoch:]upstream_version[-debian_revision].
func CompareDPKG(a, b string) int {
	ea, ua, ra := splitDPKG(a)
	eb, ub, rb := splitDPKG(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := compareDPKGPart(ua, ub); c != 0 {
		return c
	}
	return compareDPKGPart(ra, rb)
}

func splitDPKG(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if idx := strings.IndexByte(v, ':'); idx > 0 && isDigits(v[:idx]) {
		if e, err := strconv.Atoi(v[:idx]); err == nil {
			epoch = e
			v = v[idx+1:]
		}
	}
	if idx := strings.LastIndexByte(v, '-'); idx >= 0 {
		upstream = v[:idx]
		revision = v[idx+1:]
	} else {
		upstream = v
	}
	return epoch, upstream, revision
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func compareDPKGPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Compare non-digit prefixes
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			ca := 0
			if ia < len(a) && !isDigit(a[ia]) {
				ca = dpkgOrder(a[ia])
				ia++
			}
			cb := 0
			if ib < len(b) && !isDigit(b[ib]) {
				cb = dpkgOrder(b[ib])
				ib++
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
		}
		// Skip leading zeros in digit runs
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		// Compare digit runs numerically without integer overflow
		firstDiff := 0
		for ia < len(a) && isDigit(a[ia]) && ib < len(b) && isDigit(b[ib]) {
			if firstDiff == 0 && a[ia] != b[ib] {
				if a[ia] < b[ib] {
					firstDiff = -1
				} else {
					firstDiff = 1
				}
			}
			ia++
			ib++
		}
		if ia < len(a) && isDigit(a[ia]) {
			return 1 // a has more digits
		}
		if ib < len(b) && isDigit(b[ib]) {
			return -1 // b has more digits
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

func dpkgOrder(c byte) int {
	if c == '~' {
		return -1 // tilde sorts before everything, even end-of-string (0)
	}
	if isAlpha(c) {
		return int(c)
	}
	return int(c) + 256
}

// CompareRPM implements RPM EVR (rpmvercmp) comparison including epoch,
// tilde (~) pre-release, and caret (^) post-release operators.
func CompareRPM(a, b string) int {
	ea, va, ra := splitRPM(a)
	eb, vb, rb := splitRPM(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := rpmVerCmp(va, vb); c != 0 {
		return c
	}
	return rpmVerCmp(ra, rb)
}

func splitRPM(v string) (epoch int, ver, rel string) {
	v = strings.TrimSpace(v)
	if idx := strings.IndexByte(v, ':'); idx > 0 && isDigits(v[:idx]) {
		if e, err := strconv.Atoi(v[:idx]); err == nil {
			epoch = e
			v = v[idx+1:]
		}
	}
	if idx := strings.LastIndexByte(v, '-'); idx >= 0 {
		ver = v[:idx]
		rel = v[idx+1:]
	} else {
		ver = v
	}
	return epoch, ver, rel
}

func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		// Tilde sorts before anything, including end of string
		aTilde := ia < len(a) && a[ia] == '~'
		bTilde := ib < len(b) && b[ib] == '~'
		if aTilde || bTilde {
			if !aTilde {
				return 1
			}
			if !bTilde {
				return -1
			}
			ia++
			ib++
			continue
		}
		// Caret sorts after end of string, before anything else
		aCaret := ia < len(a) && a[ia] == '^'
		bCaret := ib < len(b) && b[ib] == '^'
		if aCaret || bCaret {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if !aCaret {
				return 1
			}
			if !bCaret {
				return -1
			}
			ia++
			ib++
			continue
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}
		isNumA := isDigit(a[ia])
		isNumB := isDigit(b[ib])
		sa, sb := ia, ib
		if isNumA {
			for ia < len(a) && isDigit(a[ia]) {
				ia++
			}
		} else {
			for ia < len(a) && isAlpha(a[ia]) {
				ia++
			}
		}
		if isNumB {
			for ib < len(b) && isDigit(b[ib]) {
				ib++
			}
		} else {
			for ib < len(b) && isAlpha(b[ib]) {
				ib++
			}
		}
		if isNumA != isNumB {
			// RPM: numeric segments are always newer than alpha segments
			if isNumA {
				return 1
			}
			return -1
		}
		segA, segB := a[sa:ia], b[sb:ib]
		if isNumA {
			if c := compareNumericStrings(segA, segB); c != 0 {
				return c
			}
		} else if segA != segB {
			if segA < segB {
				return -1
			}
			return 1
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

// CompareAPK implements Alpine APK version comparison:
// digits(.digits)*[letter][_suffix[num]]*[-rN].
func CompareAPK(a, b string) int {
	va, ra := splitAPKRev(a)
	vb, rb := splitAPKRev(b)
	pa, sa := splitAPKSuffixes(va)
	pb, sb := splitAPKSuffixes(vb)

	if c := compareAPKMain(pa, pb); c != 0 {
		return c
	}
	if c := compareAPKSuffixList(sa, sb); c != 0 {
		return c
	}
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return 0
}

func splitAPKRev(v string) (string, int) {
	v = strings.TrimSpace(v)
	if idx := strings.LastIndex(v, "-r"); idx >= 0 && isDigits(v[idx+2:]) {
		if rev, err := strconv.Atoi(v[idx+2:]); err == nil {
			return v[:idx], rev
		}
	}
	return v, 0
}

type apkSuffix struct {
	rank int
	num  string
}

func splitAPKSuffixes(v string) (string, []apkSuffix) {
	parts := strings.Split(v, "_")
	if len(parts) == 1 {
		return v, nil
	}
	var sufs []apkSuffix
	for _, p := range parts[1:] {
		i := 0
		for i < len(p) && isAlpha(p[i]) {
			i++
		}
		tag := strings.ToLower(p[:i])
		num := p[i:]
		rank := 0
		switch tag {
		case "alpha":
			rank = -4
		case "beta":
			rank = -3
		case "pre":
			rank = -2
		case "rc":
			rank = -1
		case "cvs":
			rank = 1
		case "svn":
			rank = 2
		case "git":
			rank = 3
		case "hg":
			rank = 4
		case "p":
			rank = 5
		default:
			rank = 6
		}
		sufs = append(sufs, apkSuffix{rank: rank, num: num})
	}
	return parts[0], sufs
}

func compareAPKMain(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		sa, sb := "0", "0"
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		na, la := splitNumTail(sa)
		nb, lb := splitNumTail(sb)
		if c := compareNumericStrings(na, nb); c != 0 {
			return c
		}
		if la != lb {
			if la < lb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func compareAPKSuffixList(a, b []apkSuffix) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ra, na := 0, ""
		if i < len(a) {
			ra, na = a[i].rank, a[i].num
		}
		rb, nb := 0, ""
		if i < len(b) {
			rb, nb = b[i].rank, b[i].num
		}
		if ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
		if na != nb {
			if c := compareNumericStrings(na, nb); c != 0 {
				return c
			}
		}
	}
	return 0
}

// ComparePacman implements Arch Linux ALPM vercmp: [epoch:]pkgver[-pkgrel].
func ComparePacman(a, b string) int {
	ea, va, ra := splitRPM(a)
	eb, vb, rb := splitRPM(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := pacmanPartCmp(va, vb); c != 0 {
		return c
	}
	if ra == "" || rb == "" {
		return 0
	}
	return pacmanPartCmp(ra, rb)
}

func pacmanPartCmp(a, b string) int {
	if a == b {
		return 0
	}
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		for ia < len(a) && !isAlnum(a[ia]) {
			ia++
		}
		for ib < len(b) && !isAlnum(b[ib]) {
			ib++
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}
		isNumA := isDigit(a[ia])
		isNumB := isDigit(b[ib])
		sa, sb := ia, ib
		if isNumA {
			for ia < len(a) && isDigit(a[ia]) {
				ia++
			}
		} else {
			for ia < len(a) && isAlpha(a[ia]) {
				ia++
			}
		}
		if isNumB {
			for ib < len(b) && isDigit(b[ib]) {
				ib++
			}
		} else {
			for ib < len(b) && isAlpha(b[ib]) {
				ib++
			}
		}
		if isNumA != isNumB {
			if isNumA {
				return 1
			}
			return -1
		}
		if isNumA {
			if c := compareNumericStrings(a[sa:ia], b[sb:ib]); c != 0 {
				return c
			}
		} else if a[sa:ia] != b[sb:ib] {
			if a[sa:ia] < b[sb:ib] {
				return -1
			}
			return 1
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		// In ALPM, trailing alpha (e.g. 1.0a vs 1.0) sorts OLDER; trailing separator+num sorts NEWER
		if isAlpha(b[ib]) {
			return 1
		}
		return -1
	}
	if isAlpha(a[ia]) {
		return -1
	}
	return 1
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func splitNumTail(s string) (string, string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }
