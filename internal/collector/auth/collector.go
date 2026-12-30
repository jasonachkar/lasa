//go:build linux

// Package auth inspects Linux account, identity, PAM, and password-policy
// metadata. It never stores or exports password hashes, plaintext credentials,
// or authentication secrets.
package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

type Collector struct {
	Root   linux.Reader
	Stat   func(path string) (mode uint32, uid, gid uint32, err error) // injectable for tests
	HostID string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:                 "auth",
		Version:            "1",
		Features:           []string{"passwd-audit", "group-audit", "login.defs", "pam-policy", "pwquality", "faillock", "account-db-permissions"},
		OptionalPrivileges: []string{"read permission on /etc/shadow to detect empty-password accounts without exporting hashes"},
	}
}

func defaultStat(path string) (uint32, uint32, uint32, error) {
	h, err := linux.Open("/", strings.TrimPrefix(path, "/"), unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return 0, 0, 0, err
	}
	defer h.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(h.Fd()), &st); err != nil {
		return 0, 0, 0, err
	}
	return st.Mode, st.Uid, st.Gid, nil
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("auth", "read-only account, group, PAM, password-policy, and account-DB permission metadata; password hashes are never exported")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	statFn := c.Stat
	if statFn == nil {
		statFn = defaultStat
	}
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "auth", state, at))
	}

	// 1. Parse /etc/passwd (never contains hashes on shadowed systems; checks UID 0, duplicates, shells, empty field)
	b.Coverage.Attempted++
	acctRel := "etc/passwd"
	if raw, err := c.Root.Read(acctRel); err != nil {
		b.Diagnostics = append(b.Diagnostics, diagnostics.New("auth", "read", "/"+acctRel, err))
		b.Coverage.Inconclusive++
	} else {
		b.Coverage.Successful++
		res := parseAccountTable(string(raw))
		src := linux.Source(c.Root, acctRel)
		fact("auth.uid0_extra_accounts", strconv.Itoa(len(res.extraUID0)), src, domain.Observed)
		if len(res.extraUID0) > 0 {
			fact("auth.uid0_extra_list", strings.Join(res.extraUID0, ","), src, domain.Observed)
		}
		fact("auth.duplicate_uids", strconv.Itoa(len(res.dupUIDs)), src, domain.Observed)
		fact("auth.system_accounts_interactive_shell", strconv.Itoa(len(res.sysInteractive)), src, domain.Observed)
		if len(res.sysInteractive) > 0 {
			fact("auth.system_accounts_interactive_list", strings.Join(res.sysInteractive[:min(10, len(res.sysInteractive))], ","), src, domain.Observed)
		}
		fact("auth.passwd_empty_field_accounts", strconv.Itoa(len(res.emptyCredField)), src, domain.Observed)

		// Check interactive user home directory permissions (stat metadata only)
		unsafeHomes := []string{}
		homeStatDenied := 0
		for _, h := range res.userHomes {
			mode, uid, _, serr := statFn(h.dir)
			if serr != nil {
				if !errors.Is(serr, os.ErrNotExist) && !errors.Is(serr, unix.ENOENT) {
					homeStatDenied++
				}
				continue
			}
			perm := mode & 0o777
			if uid != h.uid || perm&0o027 != 0 {
				unsafeHomes = append(unsafeHomes, fmt.Sprintf("%s(mode=%04o,owner=%d)", h.dir, perm, uid))
			}
		}
		sort.Strings(unsafeHomes)
		if len(unsafeHomes) == 0 && homeStatDenied > 0 {
			o := domain.Fact(c.HostID, "auth.unsafe_home_dirs", "unknown", "/home", "auth", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, o)
		} else {
			fact("auth.unsafe_home_dirs", strconv.Itoa(len(unsafeHomes)), "/home", domain.Observed)
		}
		if len(unsafeHomes) > 0 {
			fact("auth.unsafe_home_dirs_detail", strings.Join(unsafeHomes[:min(10, len(unsafeHomes))], "; "), "/home", domain.Observed)
		}
	}

	// 2. Parse /etc/group (duplicate GIDs, privileged group memberships)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/group"); err != nil {
		b.Diagnostics = append(b.Diagnostics, diagnostics.New("auth", "read", "/etc/group", err))
		b.Coverage.Inconclusive++
	} else {
		b.Coverage.Successful++
		dupGIDs, privMembers := parseGroup(string(raw))
		src := linux.Source(c.Root, "etc/group")
		fact("auth.duplicate_gids", strconv.Itoa(len(dupGIDs)), src, domain.Observed)
		fact("auth.privileged_group_members", strings.Join(privMembers, "; "), src, domain.Observed)
		fact("auth.privileged_group_member_count", strconv.Itoa(len(privMembers)), src, domain.Observed)
	}

	// 3. Data-minimizing /etc/shadow empty-password check (ONLY counts empty password fields in memory; NEVER exports any hash!)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/shadow"); err != nil {
		// Unreadable as non-root -> explicit UNKNOWN, never PASS!
		b.Diagnostics = append(b.Diagnostics, diagnostics.New("auth", "read_shadow_metadata", "/etc/shadow", err))
		b.Coverage.Inconclusive++
		fact("auth.shadow_empty_passwords", "", linux.Source(c.Root, "etc/shadow"), domain.Unknown)
	} else {
		b.Coverage.Successful++
		emptyCount := countEmptyShadowPasswords(raw)
		// Immediately wipe the raw buffer copy in memory.
		for i := range raw {
			raw[i] = 0
		}
		fact("auth.shadow_empty_passwords", strconv.Itoa(emptyCount), linux.Source(c.Root, "etc/shadow"), domain.Observed)
	}

	// 4. Account database file permissions (/etc/passwd, /etc/group, /etc/shadow, /etc/gshadow)
	dbPermsUnsafe := []string{}
	dbChecked := 0
	dbDenied := 0
	for _, spec := range []struct {
		path    string
		maxPerm uint32
	}{
		{"/etc/passwd", 0o644},
		{"/etc/group", 0o644},
		{"/etc/shadow", 0o640},
		{"/etc/gshadow", 0o640},
	} {
		b.Coverage.Attempted++
		mode, uid, _, err := statFn(spec.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
				b.Coverage.Successful++
			} else {
				b.Coverage.Inconclusive++
				dbDenied++
			}
			continue
		}
		b.Coverage.Successful++
		dbChecked++
		perm := mode & 0o7777
		// Reject non-root owner or any permission bit wider than maxPerm (e.g. world-readable shadow or group-writable passwd).
		if uid != 0 || (perm&^spec.maxPerm) != 0 {
			dbPermsUnsafe = append(dbPermsUnsafe, fmt.Sprintf("%s(mode=%04o,uid=%d)", spec.path, perm, uid))
		}
	}
	if len(dbPermsUnsafe) > 0 {
		fact("auth.account_db_unsafe_perms", strconv.Itoa(len(dbPermsUnsafe)), "/etc/{passwd,group,shadow,gshadow}", domain.Observed)
		fact("auth.account_db_unsafe_perms_detail", strings.Join(dbPermsUnsafe, "; "), "/etc/{passwd,group,shadow,gshadow}", domain.Observed)
	} else if dbDenied > 0 {
		o := domain.Fact(c.HostID, "auth.account_db_unsafe_perms", "unknown", "/etc/{passwd,group,shadow,gshadow}", "auth", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	} else if dbChecked > 0 {
		fact("auth.account_db_unsafe_perms", "0", "/etc/{passwd,group,shadow,gshadow}", domain.Observed)
	} else {
		fact("auth.account_db_unsafe_perms", "", "/etc/{passwd,group,shadow,gshadow}", domain.Unknown)
	}

	// 5. Parse /etc/login.defs (PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_WARN_AGE, UMASK, ENCRYPT_METHOD)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/login.defs"); err != nil {
		b.Coverage.Successful++
		fact("auth.pass_max_days", "", "/etc/login.defs", domain.Unknown)
		fact("auth.pass_min_days", "", "/etc/login.defs", domain.Unknown)
		fact("auth.umask", "", "/etc/login.defs", domain.Unknown)
	} else {
		b.Coverage.Successful++
		defs := parseLoginDefs(string(raw))
		src := linux.Source(c.Root, "etc/login.defs")
		emitDef := func(key, defKey string) {
			if v, ok := defs[defKey]; ok {
				fact(key, v, src, domain.Observed)
			} else {
				fact(key, "", src, domain.NotObserved)
			}
		}
		emitDef("auth.pass_max_days", "PASS_MAX_DAYS")
		emitDef("auth.pass_min_days", "PASS_MIN_DAYS")
		emitDef("auth.pass_warn_age", "PASS_WARN_AGE")
		emitDef("auth.umask", "UMASK")
		emitDef("auth.encrypt_method", "ENCRYPT_METHOD")
	}

	// 6. PAM password quality & account lockout configuration
	c.collectPAM(fact, &b)
	c.collectPAMAndDirectoryExtensions(&b, statFn, at)

	return b
}

func (c Collector) collectPAM(fact func(string, string, string, domain.State), b *domain.Batch) {
	pamFiles := []string{"etc/pam.d/common-auth", "etc/pam.d/common-password", "etc/pam.d/system-auth", "etc/pam.d/password-auth", "etc/pam.d/su"}
	hasPwQuality := false
	hasFaillock := false
	hasNullok := false
	hasWheelSu := false
	anyPAM := false

	for _, rel := range pamFiles {
		raw, err := c.Root.Read(rel)
		if err != nil {
			continue
		}
		anyPAM = true
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			s := strings.TrimSpace(cleanLine)
			if s == "" {
				continue
			}
			_, _, mod, args, ok := parsePAMRule(s)
			if !ok {
				continue
			}
			modBase := strings.ToLower(path.Base(mod))
			switch modBase {
			case "pam_pwquality.so", "pam_cracklib.so", "pam_passwdqc.so":
				hasPwQuality = true
			case "pam_faillock.so", "pam_tally2.so":
				hasFaillock = true
			case "pam_unix.so":
				for _, a := range args {
					la := strings.ToLower(a)
					if la == "nullok" || la == "nullok_secure" {
						hasNullok = true
					}
				}
			case "pam_wheel.so":
				if strings.HasSuffix(rel, "/su") {
					hasWheelSu = true
				}
			}
		}
	}

	// Also check /etc/security/pwquality.conf & faillock.conf
	pwMinLen := 0
	if raw, err := c.Root.Read("etc/security/pwquality.conf"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			s := strings.TrimSpace(cleanLine)
			if s == "" {
				continue
			}
			if k, v, ok := strings.Cut(s, "="); ok && strings.EqualFold(strings.TrimSpace(k), "minlen") {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					pwMinLen = n
				}
			}
		}
	}
	faillockDeny := 0
	if raw, err := c.Root.Read("etc/security/faillock.conf"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			s := strings.TrimSpace(cleanLine)
			if s == "" {
				continue
			}
			if k, v, ok := strings.Cut(s, "="); ok && strings.EqualFold(strings.TrimSpace(k), "deny") {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					faillockDeny = n
				}
			}
		}
	}

	b.Coverage.Attempted++
	if anyPAM {
		b.Coverage.Successful++
		fact("auth.pam_pwquality", strconv.FormatBool(hasPwQuality), "/etc/pam.d", domain.Observed)
		fact("auth.pam_faillock", strconv.FormatBool(hasFaillock || faillockDeny > 0), "/etc/pam.d", domain.Observed)
		fact("auth.pam_nullok", strconv.FormatBool(hasNullok), "/etc/pam.d", domain.Observed)
		fact("auth.pam_su_wheel", strconv.FormatBool(hasWheelSu), "/etc/pam.d/su", domain.Observed)
		if pwMinLen > 0 {
			fact("auth.pwquality_minlen", strconv.Itoa(pwMinLen), "/etc/security/pwquality.conf", domain.Observed)
		}
	} else {
		b.Coverage.Successful++
		fact("auth.pam_pwquality", "", "/etc/pam.d", domain.NotApplicable)
		fact("auth.pam_faillock", "", "/etc/pam.d", domain.NotApplicable)
		fact("auth.pam_nullok", "", "/etc/pam.d", domain.NotApplicable)
	}
}

type homeEntry struct {
	user string
	uid  uint32
	dir  string
}

type accountResult struct {
	extraUID0      []string
	dupUIDs        []string
	sysInteractive []string
	emptyCredField []string
	userHomes      []homeEntry
}

var nonInteractiveShells = map[string]bool{
	"/sbin/nologin":     true,
	"/usr/sbin/nologin": true,
	"/bin/false":        true,
	"/usr/bin/false":    true,
	"/bin/sync":         true,
	"/sbin/shutdown":    true,
	"/sbin/halt":        true,
	"":                  true,
}

func parseAccountTable(text string) accountResult {
	var res accountResult
	seenUID := map[string]string{}
	dupSet := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Split(s, ":")
		if len(fields) < 7 {
			continue
		}
		user, field2, uidStr, home, shell := fields[0], fields[1], fields[2], fields[5], fields[6]
		uid, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil {
			continue
		}
		if uid == 0 && user != "root" {
			res.extraUID0 = append(res.extraUID0, user)
		}
		if prev, ok := seenUID[uidStr]; ok && prev != user {
			dupSet[uidStr] = true
		}
		seenUID[uidStr] = user
		if field2 == "" {
			res.emptyCredField = append(res.emptyCredField, user)
		}
		if uid > 0 && uid < 1000 && user != "sync" && user != "shutdown" && user != "halt" && !nonInteractiveShells[shell] {
			res.sysInteractive = append(res.sysInteractive, user+"("+shell+")")
		}
		if uid >= 1000 && uid != 65534 && strings.HasPrefix(home, "/home/") && !nonInteractiveShells[shell] {
			res.userHomes = append(res.userHomes, homeEntry{user: user, uid: uint32(uid), dir: home})
		}
	}
	for u := range dupSet {
		res.dupUIDs = append(res.dupUIDs, u)
	}
	sort.Strings(res.extraUID0)
	sort.Strings(res.dupUIDs)
	sort.Strings(res.sysInteractive)
	return res
}

func parseGroup(text string) (dupGIDs, privMembers []string) {
	seenGID := map[string]string{}
	dupSet := map[string]bool{}
	privGroups := map[string]bool{"sudo": true, "wheel": true, "admin": true, "docker": true, "lxd": true, "shadow": true, "disk": true}
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Split(s, ":")
		if len(fields) < 4 {
			continue
		}
		name, gid, members := fields[0], fields[2], strings.TrimSpace(fields[3])
		if prev, ok := seenGID[gid]; ok && prev != name {
			dupSet[gid] = true
		}
		seenGID[gid] = name
		if privGroups[name] && members != "" {
			privMembers = append(privMembers, name+":"+members)
		}
	}
	for g := range dupSet {
		dupGIDs = append(dupGIDs, g)
	}
	sort.Strings(dupGIDs)
	sort.Strings(privMembers)
	return dupGIDs, privMembers
}

// countEmptyShadowPasswords counts accounts whose second colon-delimited field
// is literally empty (passwordless login). No hash or username is ever retained.
func countEmptyShadowPasswords(raw []byte) int {
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Split(s, ":")
		if len(fields) >= 2 && fields[1] == "" {
			count++
		}
	}
	return count
}

func parseLoginDefs(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		cleanLine, _, _ := strings.Cut(line, "#")
		s := strings.TrimSpace(cleanLine)
		if s == "" {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) >= 2 {
			out[strings.ToUpper(fields[0])] = fields[1]
		}
	}
	return out
}
