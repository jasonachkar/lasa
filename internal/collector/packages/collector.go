//go:build linux

// Package packages implements read-only native package inventory and repository
// trust assessment across APT/dpkg, RPM/DNF/Zypper, Pacman, and Alpine APK.
package packages

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/platform/rpmdb"
)

const (
	maxPackages = 20000
)

// CommandRunner is an optional test-only query override; production scans never
// invoke subprocesses and parse native package databases directly in Go.
type CommandRunner func(ctx context.Context, bin string, args ...string) ([]byte, error)

// StatFunc returns file metadata for relative paths beneath the host root.
type StatFunc func(rel string) (os.FileInfo, error)

type Collector struct {
	Root     linux.Reader
	PkgRoot  linux.Reader // Optional reader with larger byte cap (16 MiB) for dpkg/apk DBs.
	RootPath string
	Stat     StatFunc
	Run      CommandRunner
	HostID   string
	Now      func() time.Time
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "packages",
		Version:  "1",
		Features: []string{"dpkg", "apt", "rpm", "dnf", "zypper", "pacman", "apk", "repo-trust", "auto-updates"},
	}
}

func (c Collector) stat(rel string) (os.FileInfo, error) {
	if c.Stat != nil {
		return c.Stat(rel)
	}
	root := c.RootPath
	if root == "" {
		root = "/"
	}
	return os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("packages", "read-only native package inventory and repository trust assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	at := nowFn().UTC()
	pkgRoot := c.PkgRoot
	if pkgRoot == nil {
		pkgRoot = c.Root
	}
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "packages", state, at))
	}

	distro, release := readOSRelease(c.Root)

	manager := "unknown"
	var pkgs []domain.Package

	// 1. Try dpkg/APT (Debian, Ubuntu, Mint, Kali, Pop!_OS)
	b.Coverage.Attempted++
	if raw, err := pkgRoot.Read("var/lib/dpkg/status"); err == nil {
		b.Coverage.Successful++
		manager = "apt"
		pkgs = parseDPKGStatus(string(raw), distro, release)
	} else {
		b.Coverage.Successful++
	}

	// 2. Try Alpine APK (/lib/apk/db/installed)
	if manager == "unknown" {
		b.Coverage.Attempted++
		if raw, err := pkgRoot.Read("lib/apk/db/installed"); err == nil {
			b.Coverage.Successful++
			manager = "apk"
			pkgs = parseAPKInstalled(string(raw), distro, release)
		} else {
			b.Coverage.Successful++
		}
	}

	// 3. Try Arch Pacman (/var/lib/pacman/local/*/desc)
	if manager == "unknown" {
		b.Coverage.Attempted++
		if names, _, err := c.Root.Names("var/lib/pacman/local", maxPackages); err == nil && len(names) > 0 {
			b.Coverage.Successful++
			manager = "pacman"
			pkgs = collectPacmanPackages(c.Root, names, distro, release)
		} else {
			b.Coverage.Successful++
		}
	}

	// 4. Try RPM (Fedora, RHEL, Rocky, Alma, CentOS, Amazon Linux, openSUSE)
	// Uses pure-Go read-only rpmdb.sqlite and RPM NDB (Packages.db) parsers (zero subprocess execve!).
	if manager == "unknown" {
		b.Coverage.Attempted++
		rpmChecked := false
		if c.Run != nil {
			if out, err := c.Run(ctx, "/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"); err == nil && len(out) > 0 {
				rpmChecked = true
				b.Coverage.Successful++
				manager = detectRPMManager(c.Root, distro)
				pkgs = parseRPMQuery(string(out), manager, distro, release)
			}
		} else {
			dbData, dbFmt, dbPath, dbErr := rpmdb.ReadRPMDB(c.RootPath, pkgRoot)
			if dbPath != "" {
				if blobs, perr := rpmdb.ExtractHeaderBlobs(ctx, dbFmt, dbData); perr == nil {
					rpmChecked = true
					b.Coverage.Successful++
					manager = detectRPMManager(c.Root, distro)
					for _, blob := range blobs {
						if meta, ok := rpmdb.ParsePackageMeta(blob); ok {
							ver := meta.Version
							if meta.Release != "" {
								ver += "-" + meta.Release
							}
							if meta.Epoch != "" {
								ver = meta.Epoch + ":" + ver
							}
							src := meta.Name
							if meta.SourceRPM != "" {
								src = stripSourceRPMName(meta.SourceRPM)
							}
							pkgs = append(pkgs, domain.Package{
								Name:          meta.Name,
								Version:       ver,
								Arch:          meta.Arch,
								Manager:       manager,
								Source:        src,
								SourceVersion: ver,
								Distro:        distro,
								Release:       release,
								State:         "installed",
							})
						}
					}
				} else {
					b.Coverage.Inconclusive++
					rpmChecked = true
				}
			} else if dbErr != nil {
				b.Coverage.Inconclusive++
				rpmChecked = true
			}
		}
		if !rpmChecked {
			b.Coverage.Successful++
		}
	}

	if len(pkgs) > maxPackages {
		b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
			Code:        "RESOURCE_LIMIT",
			Component:   "packages",
			Operation:   "inventory",
			Target:      manager,
			Cause:       "package inventory reached configured collection cap",
			Impact:      "packages beyond the cap were not evaluated",
			Remediation: "review installed package count",
			Recoverable: true,
		})
		pkgs = pkgs[:maxPackages]
	}
	b.Packages = pkgs

	if manager != "unknown" {
		fact("pkg.manager", manager, "native-pkgdb", domain.Observed)
		fact("pkg.count", strconv.Itoa(len(pkgs)), "native-pkgdb", domain.Observed)
	} else {
		fact("pkg.manager", "unknown", "native-pkgdb", domain.NotObserved)
		fact("pkg.count", "0", "native-pkgdb", domain.NotObserved)
	}

	// 5. Repository trust, signature verification, transport, auto-updates & cache age
	c.collectRepoTrust(manager, at, fact, &b)
	c.collectSupplyChainAndLinkerExtensions(&b, at)

	return b
}

func (c Collector) collectRepoTrust(manager string, at time.Time, fact func(string, string, string, domain.State), b *domain.Batch) {
	switch manager {
	case "apt":
		c.auditAPTRepos(at, fact, b)
	case "dnf", "yum", "zypper", "rpm":
		c.auditRPMRepos(manager, at, fact, b)
	case "pacman":
		c.auditPacmanRepos(at, fact, b)
	case "apk":
		c.auditAPKRepos(at, fact, b)
	default:
		fact("pkg.repo_unsigned_count", "unknown", "pkg-repos", domain.NotObserved)
		fact("pkg.repo_insecure_http_count", "unknown", "pkg-repos", domain.NotObserved)
		fact("pkg.auto_updates_enabled", "unknown", "pkg-repos", domain.NotObserved)
		fact("pkg.cache_age_hours", "unknown", "pkg-repos", domain.NotObserved)
	}
}

func (c Collector) auditAPTRepos(at time.Time, fact func(string, string, string, domain.State), b *domain.Batch) {
	b.Coverage.Attempted++
	repoCount := 0
	unsignedCount := 0
	httpCount := 0
	var unsignedList []string

	readDenied := false
	checkFile := func(rel string) {
		raw, err := c.Root.Read(rel)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				readDenied = true
			}
			return
		}
		if strings.HasSuffix(rel, ".sources") {
			rc, uc, hc := parseDeb822Sources(string(raw))
			repoCount += rc
			unsignedCount += uc
			httpCount += hc
			if uc > 0 {
				unsignedList = append(unsignedList, "/"+rel)
			}
			return
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			if !strings.HasPrefix(line, "deb ") && !strings.HasPrefix(line, "deb\t") && !strings.HasPrefix(line, "deb-src ") && !strings.HasPrefix(line, "deb-src\t") {
				continue
			}
			repoCount++
			low := strings.ToLower(line)
			if strings.Contains(low, "trusted=yes") || strings.Contains(low, "allow-insecure=yes") {
				unsignedCount++
				unsignedList = append(unsignedList, "/"+rel)
			}
			if strings.Contains(low, "http://") {
				httpCount++
			}
		}
	}

	checkFile("etc/apt/sources.list")
	if names, _, err := c.Root.Names("etc/apt/sources.list.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".list") || strings.HasSuffix(n, ".sources") {
				checkFile("etc/apt/sources.list.d/" + n)
			}
		}
	}

	// Check apt.conf.d for AllowUnauthenticated or Check-Valid-Until=false and unattended-upgrades
	autoUpdates := false
	if names, _, err := c.Root.Names("etc/apt/apt.conf.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			raw, rerr := c.Root.Read("etc/apt/apt.conf.d/" + n)
			if rerr != nil {
				continue
			}
			allowUnauth, autoUpg := parseAPTConfFlags(string(raw))
			if allowUnauth {
				unsignedCount++
				unsignedList = append(unsignedList, "/etc/apt/apt.conf.d/"+n)
			}
			if autoUpg {
				autoUpdates = true
			}
		}
	}
	b.Coverage.Successful++

	fact("pkg.repo_count", strconv.Itoa(repoCount), "/etc/apt", domain.Observed)
	if unsignedCount == 0 && readDenied {
		o := domain.Fact(c.HostID, "pkg.repo_unsigned_count", "unknown", "/etc/apt", "packages", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	} else {
		fact("pkg.repo_unsigned_count", strconv.Itoa(unsignedCount), "/etc/apt", domain.Observed)
	}
	if len(unsignedList) > 0 {
		fact("pkg.repo_unsigned_sources", strings.Join(dedup(unsignedList), ","), "/etc/apt", domain.Observed)
	}
	fact("pkg.repo_insecure_http_count", strconv.Itoa(httpCount), "/etc/apt", domain.Observed)
	fact("pkg.repo_gpgcheck_global", bool01(unsignedCount == 0), "/etc/apt", domain.Observed)
	fact("pkg.auto_updates_enabled", bool01(autoUpdates), "/etc/apt/apt.conf.d", domain.Observed)

	// Cache freshness: check /var/cache/apt/pkgcache.bin or /var/lib/apt/lists
	if age, ok := c.newestAgeHours(at, []string{"var/lib/apt/lists", "var/cache/apt/pkgcache.bin", "var/lib/apt/periodic/update-success-stamp"}); ok {
		fact("pkg.cache_age_hours", strconv.Itoa(age), "/var/lib/apt/lists", domain.Observed)
	} else {
		fact("pkg.cache_age_hours", "unknown", "/var/lib/apt/lists", domain.NotObserved)
	}
}

func (c Collector) auditRPMRepos(manager string, at time.Time, fact func(string, string, string, domain.State), b *domain.Batch) {
	b.Coverage.Attempted++
	repoCount := 0
	unsignedCount := 0
	httpCount := 0
	globalGPG := true

	for _, conf := range []string{"etc/dnf/dnf.conf", "etc/yum.conf", "etc/zypp/zypp.conf"} {
		if raw, err := c.Root.Read(conf); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				k, v, ok := splitKV(line)
				if !ok {
					continue
				}
				if (k == "gpgcheck" || k == "localpkg_gpgcheck") && (v == "0" || v == "false" || v == "no") {
					globalGPG = false
				}
			}
		}
	}

	repoDirs := []string{"etc/yum.repos.d", "etc/zypp/repos.d"}
	for _, dir := range repoDirs {
		names, _, err := c.Root.Names(dir, 128)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".repo") {
				continue
			}
			raw, rerr := c.Root.Read(dir + "/" + n)
			if rerr != nil {
				continue
			}
			rc, uc, hc := parseINIRepos(string(raw), globalGPG)
			repoCount += rc
			unsignedCount += uc
			httpCount += hc
		}
	}
	b.Coverage.Successful++

	autoUpdates := false
	for _, p := range []string{"etc/dnf/automatic.conf", "etc/yum/yum-cron.conf", "etc/sysconfig/yast2-online-update-configuration"} {
		if raw, err := c.Root.Read(p); err == nil {
			if parseRPMAutoUpdates(string(raw)) {
				autoUpdates = true
			}
		}
	}

	fact("pkg.repo_count", strconv.Itoa(repoCount), "/etc/yum.repos.d", domain.Observed)
	fact("pkg.repo_unsigned_count", strconv.Itoa(unsignedCount), "/etc/yum.repos.d", domain.Observed)
	fact("pkg.repo_insecure_http_count", strconv.Itoa(httpCount), "/etc/yum.repos.d", domain.Observed)
	fact("pkg.repo_gpgcheck_global", bool01(globalGPG), "/etc/dnf/dnf.conf", domain.Observed)
	fact("pkg.auto_updates_enabled", bool01(autoUpdates), "/etc/dnf/automatic.conf", domain.Observed)

	cachePaths := []string{"var/cache/dnf", "var/cache/yum", "var/cache/zypp"}
	if manager == "zypper" {
		cachePaths = []string{"var/cache/zypp"}
	}
	if age, ok := c.newestAgeHours(at, cachePaths); ok {
		fact("pkg.cache_age_hours", strconv.Itoa(age), "/"+cachePaths[0], domain.Observed)
	} else {
		fact("pkg.cache_age_hours", "unknown", "/"+cachePaths[0], domain.NotObserved)
	}
}

func (c Collector) auditPacmanRepos(at time.Time, fact func(string, string, string, domain.State), b *domain.Batch) {
	b.Coverage.Attempted++
	repoCount := 0
	unsignedCount := 0
	httpCount := 0
	globalSigOK := true
	pacmanDenied := false
	if raw, err := c.Root.Read("etc/pacman.conf"); err == nil {
		b.Coverage.Successful++
		section := ""
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				if section != "options" {
					repoCount++
				}
				continue
			}
			k, v, ok := splitKV(line)
			if !ok {
				continue
			}
			if k == "siglevel" && isPacmanInsecureSigLevel(v) {
				if section == "options" {
					globalSigOK = false
				}
				unsignedCount++
			}
			if k == "server" && strings.HasPrefix(strings.ToLower(v), "http://") {
				httpCount++
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
		pacmanDenied = errors.Is(err, os.ErrPermission)
	}
	fact("pkg.repo_count", strconv.Itoa(repoCount), "/etc/pacman.conf", domain.Observed)
	if pacmanDenied {
		o := domain.Fact(c.HostID, "pkg.repo_unsigned_count", "", "/etc/pacman.conf", "packages", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		o.ReasonCode = domain.ReasonPermissionDenied
		b.Observations = append(b.Observations, o)
	} else {
		fact("pkg.repo_unsigned_count", strconv.Itoa(unsignedCount), "/etc/pacman.conf", domain.Observed)
	}
	fact("pkg.repo_insecure_http_count", strconv.Itoa(httpCount), "/etc/pacman.conf", domain.Observed)
	fact("pkg.repo_gpgcheck_global", bool01(globalSigOK), "/etc/pacman.conf", domain.Observed)
	fact("pkg.auto_updates_enabled", "0", "/etc/pacman.conf", domain.Observed)
	if age, ok := c.newestAgeHours(at, []string{"var/lib/pacman/sync"}); ok {
		fact("pkg.cache_age_hours", strconv.Itoa(age), "/var/lib/pacman/sync", domain.Observed)
	} else {
		fact("pkg.cache_age_hours", "unknown", "/var/lib/pacman/sync", domain.NotObserved)
	}
}

func isPacmanInsecureSigLevel(val string) bool {
	for _, tok := range strings.Fields(strings.ToLower(val)) {
		switch tok {
		case "never", "packagenever", "databasenever", "trustall", "packagetrustall", "databasetrustall":
			return true
		}
	}
	return false
}

func isAPKInsecureHTTPRepo(line string) bool {
	s, _, _ := strings.Cut(line, "#")
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	urlField := fields[len(fields)-1]
	return strings.HasPrefix(strings.ToLower(urlField), "http://")
}

func (c Collector) auditAPKRepos(at time.Time, fact func(string, string, string, domain.State), b *domain.Batch) {
	b.Coverage.Attempted++
	repoCount := 0
	httpCount := 0
	if raw, err := c.Root.Read("etc/apk/repositories"); err == nil {
		b.Coverage.Successful++
		for _, line := range strings.Split(string(raw), "\n") {
			s, _, _ := strings.Cut(line, "#")
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			repoCount++
			if isAPKInsecureHTTPRepo(s) {
				httpCount++
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
	}
	keyCount := 0
	keysDenied := false
	if names, _, err := c.Root.Names("etc/apk/keys", 128); err == nil {
		for _, n := range names {
			if strings.HasPrefix(n, ".") {
				continue
			}
			keyCount++
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		keysDenied = errors.Is(err, os.ErrPermission)
	}
	fact("pkg.repo_count", strconv.Itoa(repoCount), "/etc/apk/repositories", domain.Observed)
	if keysDenied {
		for _, k := range []string{"pkg.repo_unsigned_count", "pkg.repo_gpgcheck_global"} {
			o := domain.Fact(c.HostID, k, "", "/etc/apk/keys", "packages", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
			b.Observations = append(b.Observations, o)
		}
	} else {
		unsignedCount := 0
		if keyCount == 0 && repoCount > 0 {
			unsignedCount = repoCount
		}
		fact("pkg.repo_unsigned_count", strconv.Itoa(unsignedCount), "/etc/apk/keys", domain.Observed)
		fact("pkg.repo_gpgcheck_global", bool01(keyCount > 0), "/etc/apk/keys", domain.Observed)
	}
	fact("pkg.repo_insecure_http_count", strconv.Itoa(httpCount), "/etc/apk/repositories", domain.Observed)
	fact("pkg.auto_updates_enabled", "0", "/etc/apk/repositories", domain.Observed)
	if age, ok := c.newestAgeHours(at, []string{"var/cache/apk", "lib/apk/db/installed"}); ok {
		fact("pkg.cache_age_hours", strconv.Itoa(age), "/var/cache/apk", domain.Observed)
	} else {
		fact("pkg.cache_age_hours", "unknown", "/var/cache/apk", domain.NotObserved)
	}
}

func (c Collector) newestAgeHours(now time.Time, rels []string) (int, bool) {
	var newest time.Time
	for _, r := range rels {
		fi, err := c.stat(r)
		if err != nil {
			continue
		}
		if fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	if newest.IsZero() {
		return 0, false
	}
	age := int(now.Sub(newest).Hours())
	if age < 0 {
		age = 0
	}
	return age, true
}

// parseDPKGStatus parses Debian/Ubuntu /var/lib/dpkg/status stanzas.
func parseDPKGStatus(raw, distro, release string) []domain.Package {
	var out []domain.Package
	var cur domain.Package
	installed := false
	flush := func() {
		if installed && cur.Name != "" && cur.Version != "" {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			if cur.SourceVersion == "" {
				cur.SourceVersion = cur.Version
			}
			cur.Manager = "apt"
			cur.Distro = distro
			cur.Release = release
			cur.State = "installed"
			out = append(out, cur)
		}
		cur = domain.Package{}
		installed = false
	}

	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			if len(out) >= maxPackages {
				return out
			}
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			cur.Name = v
		case "Status":
			installed = v == "install ok installed"
		case "Version":
			cur.Version = v
		case "Architecture":
			cur.Arch = v
		case "Source":
			// Format: "srcpkg" or "srcpkg (1.2.3-1)"
			if idx := strings.IndexByte(v, '('); idx > 0 {
				cur.Source = strings.TrimSpace(v[:idx])
				cur.SourceVersion = strings.TrimSpace(strings.TrimSuffix(v[idx+1:], ")"))
			} else {
				cur.Source = v
			}
		case "Origin":
			cur.Origin = v
		}
	}
	flush()
	return out
}

// parseAPKInstalled parses Alpine /lib/apk/db/installed stanzas.
func parseAPKInstalled(raw, distro, release string) []domain.Package {
	var out []domain.Package
	var cur domain.Package
	flush := func() {
		if cur.Name != "" && cur.Version != "" {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			if cur.SourceVersion == "" {
				cur.SourceVersion = cur.Version
			}
			cur.Manager = "apk"
			cur.Distro = distro
			cur.Release = release
			cur.State = "installed"
			out = append(out, cur)
		}
		cur = domain.Package{}
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			if len(out) >= maxPackages {
				return out
			}
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			cur.Name = val
		case 'V':
			cur.Version = val
		case 'A':
			cur.Arch = val
		case 'o':
			cur.Source = val
		}
	}
	flush()
	return out
}

func collectPacmanPackages(root linux.Reader, entries []string, distro, release string) []domain.Package {
	sort.Strings(entries)
	var out []domain.Package
	for _, dir := range entries {
		if len(out) >= maxPackages {
			break
		}
		raw, err := root.Read("var/lib/pacman/local/" + dir + "/desc")
		if err != nil {
			continue
		}
		pkg := parsePacmanDesc(string(raw), distro, release)
		if pkg.Name != "" && pkg.Version != "" {
			out = append(out, pkg)
		}
	}
	return out
}

func parsePacmanDesc(raw, distro, release string) domain.Package {
	pkg := domain.Package{
		Manager: "pacman",
		Distro:  distro,
		Release: release,
		State:   "installed",
	}
	section := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			section = ""
			continue
		}
		if strings.HasPrefix(line, "%") && strings.HasSuffix(line, "%") {
			section = line
			continue
		}
		switch section {
		case "%NAME%":
			pkg.Name = line
		case "%VERSION%":
			pkg.Version = line
		case "%BASE%":
			pkg.Source = line
		case "%ARCH%":
			pkg.Arch = line
		}
	}
	if pkg.Source == "" {
		pkg.Source = pkg.Name
	}
	pkg.SourceVersion = pkg.Version
	return pkg
}

func parseRPMQuery(raw, manager, distro, release string) []domain.Package {
	var out []domain.Package
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		name := parts[0]
		if name == "gpg-pubkey" {
			continue
		}
		epoch := parts[1]
		ver := parts[2]
		rel := parts[3]
		arch := parts[4]
		evr := ver + "-" + rel
		if epoch != "" && epoch != "(none)" && epoch != "0" {
			evr = epoch + ":" + evr
		}
		src := name
		if len(parts) >= 6 && parts[5] != "" && parts[5] != "(none)" {
			src = stripSourceRPMName(parts[5])
		}
		out = append(out, domain.Package{
			Name:          name,
			Version:       evr,
			Arch:          arch,
			Source:        src,
			SourceVersion: evr,
			Distro:        distro,
			Release:       release,
			Manager:       manager,
			State:         "installed",
		})
		if len(out) >= maxPackages {
			break
		}
	}
	return out
}

func stripSourceRPMName(srpm string) string {
	// Format: name-version-release.src.rpm
	s := strings.TrimSuffix(srpm, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	i := strings.LastIndexByte(s, '-')
	if i <= 0 {
		return s
	}
	j := strings.LastIndexByte(s[:i], '-')
	if j <= 0 {
		return s[:i]
	}
	return s[:j]
}

func detectRPMManager(root linux.Reader, distro string) string {
	if strings.Contains(distro, "suse") || strings.Contains(distro, "sles") {
		return "zypper"
	}
	if _, err := root.Read("etc/dnf/dnf.conf"); err == nil {
		return "dnf"
	}
	if _, err := root.Read("etc/zypp/zypp.conf"); err == nil {
		return "zypper"
	}
	return "rpm"
}

func parseDeb822Sources(raw string) (repos, unsigned, insecureHTTP int) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	stanzas := strings.Split(norm, "\n\n")
	for _, st := range stanzas {
		enabled := true
		hasURI := false
		trusted := false
		hasHTTP := false
		inURIs := false
		for _, rawLine := range strings.Split(st, "\n") {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				inURIs = false
				continue
			}
			if inURIs && (rawLine[0] == ' ' || rawLine[0] == '\t') {
				if strings.Contains(strings.ToLower(trimmed), "http://") {
					hasHTTP = true
				}
				continue
			}
			inURIs = false
			k, v, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.ToLower(strings.TrimSpace(v))
			switch k {
			case "enabled":
				enabled = v != "no" && v != "false" && v != "0"
			case "uris":
				hasURI = true
				inURIs = true
				if strings.Contains(v, "http://") {
					hasHTTP = true
				}
			case "trusted", "allow-insecure", "allow-downgrade-to-insecure":
				if v == "yes" || v == "true" || v == "1" {
					trusted = true
				}
			}
		}
		if enabled && hasURI {
			repos++
			if trusted {
				unsigned++
			}
			if hasHTTP {
				insecureHTTP++
			}
		}
	}
	return repos, unsigned, insecureHTTP
}

func parseINIRepos(raw string, globalGPG bool) (repos, unsigned, insecureHTTP int) {
	inSection := false
	enabled := true
	gpgOn := globalGPG
	hasHTTP := false

	flush := func() {
		if inSection && enabled {
			repos++
			if !gpgOn {
				unsigned++
			}
			if hasHTTP {
				insecureHTTP++
			}
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			inSection = true
			enabled = true
			gpgOn = globalGPG
			hasHTTP = false
			continue
		}
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		switch k {
		case "enabled":
			enabled = v != "0" && v != "false" && v != "no"
		case "gpgcheck":
			gpgOn = v == "1" || v == "true" || v == "yes"
		case "baseurl", "mirrorlist", "metalink":
			for _, tok := range strings.Fields(v) {
				if strings.HasPrefix(tok, "http://") {
					hasHTTP = true
					break
				}
			}
		}
	}
	flush()
	return repos, unsigned, insecureHTTP
}

func readOSRelease(root linux.Reader) (string, string) {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		raw, err := root.Read(p)
		if err != nil {
			continue
		}
		var id, ver string
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "ID":
				id = strings.ToLower(v)
			case "VERSION_ID":
				ver = v
			}
		}
		return id, ver
	}
	return "", ""
}

func parseAPTConfFlags(raw string) (allowUnauth, autoUpgrade bool) {
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") {
			continue
		}
		if idx := strings.Index(s, " //"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if idx := strings.Index(s, " #"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		trimmed := strings.ToLower(strings.TrimRight(s, "; \t"))
		var key, val string
		if fields := strings.Fields(trimmed); len(fields) >= 2 {
			key = fields[0]
			val = strings.Trim(fields[len(fields)-1], `"' ;`)
		} else if k, v, ok := strings.Cut(trimmed, "="); ok {
			key = strings.TrimSpace(k)
			val = strings.Trim(strings.TrimSpace(v), `"' ;`)
		} else {
			continue
		}
		if strings.Contains(key, "allowunauthenticated") {
			switch val {
			case "true", "1", "yes":
				allowUnauth = true
			case "false", "0", "no":
				allowUnauth = false
			}
		}
		if strings.Contains(key, "unattended-upgrade") {
			switch val {
			case "1", "true", "yes":
				autoUpgrade = true
			case "0", "false", "no":
				autoUpgrade = false
			}
		}
	}
	return allowUnauth, autoUpgrade
}

func parseRPMAutoUpdates(raw string) bool {
	enabled := false
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := splitKV(line)
		if !ok || k != "apply_updates" {
			continue
		}
		switch v {
		case "yes", "true", "1":
			enabled = true
		case "no", "false", "0":
			enabled = false
		}
	}
	return enabled
}

func splitKV(line string) (string, string, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return "", "", false
	}
	if idx := strings.Index(s, " #"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, "\t#"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, " ;"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, "\t;"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v)), true
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func dedup(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
