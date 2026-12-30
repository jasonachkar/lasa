//go:build linux

package auth

import (
	"errors"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const maxPAMIncludeDepth = 4

type pamStackSummary struct {
	FilesParsed int
	HasNullOK   bool
	HasMFA      bool
	HasFaillock bool
	HasPamWheel bool
	NullOKFiles []string
	MFAModules  []string
}

// collectPAMAndDirectoryExtensions performs bounded recursive PAM include/substack
// parsing and inspects NSS/SSSD/Kerberos/skel security metadata without ever
// reading or exporting credentials, bind secrets, or keytab contents.
func (c Collector) collectPAMAndDirectoryExtensions(b *domain.Batch, statFn func(string) (uint32, uint32, uint32, error), at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "auth", st, at))
	}

	// 1. Bounded recursive PAM stack analysis across standard auth entrypoints
	entryPoints := []string{
		"etc/pam.d/common-auth",
		"etc/pam.d/system-auth",
		"etc/pam.d/password-auth",
		"etc/pam.d/sshd",
		"etc/pam.d/sudo",
		"etc/pam.d/su",
	}
	sum := pamStackSummary{}
	visited := map[string]bool{}
	mfaSeen := map[string]bool{}
	nullSeen := map[string]bool{}

	var walkPAM func(rel string, depth int)
	walkPAM = func(rel string, depth int) {
		clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
		if depth > maxPAMIncludeDepth || visited[clean] || !strings.HasPrefix(clean, "etc/pam.d/") {
			return
		}
		visited[clean] = true
		raw, err := c.Root.Read(clean)
		if err != nil {
			return
		}
		sum.FilesParsed++
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			s := strings.TrimSpace(cleanLine)
			if s == "" {
				continue
			}
			fields := strings.Fields(s)
			if len(fields) < 2 {
				continue
			}
			// Debian-style @include common-auth
			if strings.EqualFold(fields[0], "@include") {
				walkPAM("etc/pam.d/"+path.Base(fields[1]), depth+1)
				continue
			}
			mtype, ctrl, mod, args, ok := parsePAMRule(s)
			if !ok {
				continue
			}
			if ctrl == "include" || ctrl == "substack" {
				walkPAM("etc/pam.d/"+path.Base(mod), depth+1)
				continue
			}
			modBase := strings.ToLower(path.Base(mod))
			if mtype == "auth" {
				for _, a := range args {
					la := strings.ToLower(a)
					if la == "nullok" || la == "nullok_secure" {
						sum.HasNullOK = true
						if !nullSeen["/"+clean] {
							nullSeen["/"+clean] = true
							sum.NullOKFiles = append(sum.NullOKFiles, "/"+clean)
						}
					}
				}
				if modBase == "pam_faillock.so" || modBase == "pam_tally2.so" {
					sum.HasFaillock = true
				}
				switch modBase {
				case "pam_google_authenticator.so", "pam_u2f.so", "pam_duo.so", "pam_oath.so", "pam_fido2.so", "pam_yubico.so":
					sum.HasMFA = true
					if !mfaSeen[modBase] {
						mfaSeen[modBase] = true
						sum.MFAModules = append(sum.MFAModules, modBase)
					}
				}
				if strings.HasSuffix(clean, "/su") && modBase == "pam_wheel.so" {
					sum.HasPamWheel = true
				}
			}
		}
	}

	for _, ep := range entryPoints {
		walkPAM(ep, 0)
	}
	if sum.FilesParsed > 0 {
		sort.Strings(sum.NullOKFiles)
		sort.Strings(sum.MFAModules)
		fact("auth.pam_stack_files_parsed", strconv.Itoa(sum.FilesParsed), "/etc/pam.d", domain.Observed)
		fact("auth.pam_nullok_present", bool01(sum.HasNullOK), "/etc/pam.d", domain.Observed)
		if len(sum.NullOKFiles) > 0 {
			fact("auth.pam_nullok_files", strings.Join(sum.NullOKFiles, ","), "/etc/pam.d", domain.Observed)
		}
		fact("auth.pam_mfa_configured", bool01(sum.HasMFA), "/etc/pam.d", domain.Observed)
		if len(sum.MFAModules) > 0 {
			fact("auth.pam_mfa_modules", strings.Join(sum.MFAModules, ","), "/etc/pam.d", domain.Observed)
		}
		fact("auth.pam_su_wheel_restricted", bool01(sum.HasPamWheel), "/etc/pam.d/su", domain.Observed)
	}

	// 2. SSSD / LDAP TLS security posture (strictly non-secret directive inspection)
	if raw, err := c.Root.Read("etc/sssd/sssd.conf"); err == nil {
		fact("auth.sssd_configured", "1", linux.Source(c.Root, "etc/sssd/sssd.conf"), domain.Observed)
		insecureLDAP := false
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			cleanLine, _, _ = strings.Cut(cleanLine, ";")
			s := strings.TrimSpace(cleanLine)
			if s == "" {
				continue
			}
			k, v, ok := strings.Cut(s, "=")
			if !ok {
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			vl := strings.ToLower(strings.TrimSpace(v))
			switch kl {
			case "ldap_tls_reqcert":
				if vl == "never" || vl == "allow" || vl == "try" {
					insecureLDAP = true
				}
			case "ldap_id_use_start_tls":
				if vl == "false" {
					insecureLDAP = true
				}
			}
		}
		fact("auth.sssd_ldap_tls_weak", bool01(insecureLDAP), "/etc/sssd/sssd.conf", domain.Observed)
	}

	// 3. Kerberos keytab file permissions (stat metadata ONLY — never read keytab bytes!)
	if mode, uid, _, err := statFn("/etc/krb5.keytab"); err == nil {
		perm := mode & 0o777
		unsafe := uid != 0 || perm&0o077 != 0
		fact("auth.krb5_keytab_present", "1", "/etc/krb5.keytab", domain.Observed)
		fact("auth.krb5_keytab_unsafe_perms", bool01(unsafe), "/etc/krb5.keytab", domain.Observed)
	}

	// 4. /etc/skel ownership & write permissions (prevents planting malicious default shell startup files)
	if mode, uid, _, err := statFn("/etc/skel"); err == nil {
		perm := mode & 0o777
		unsafe := uid != 0 || perm&0o022 != 0
		fact("auth.skel_unsafe_perms", bool01(unsafe), "/etc/skel", domain.Observed)
	}

	c.emitDirectoryServicePresence(b, statFn, at)
}

func (c Collector) emitDirectoryServicePresence(b *domain.Batch, statFn func(string) (uint32, uint32, uint32, error), at time.Time) {
	c.emitPathPresence(b, at, "auth.sssd_present", []string{"etc/sssd/sssd.conf"}, nil, statFn)
	c.emitPathPresence(b, at, "auth.krb5_present", []string{"etc/krb5.conf"}, []string{"/etc/krb5.keytab"}, statFn)
	c.emitPathPresence(b, at, "auth.ldap_present", []string{"etc/ldap/ldap.conf", "etc/openldap/ldap.conf"}, nil, statFn)
}

func (c Collector) emitPathPresence(b *domain.Batch, at time.Time, key string, readPaths, statPaths []string, statFn func(string) (uint32, uint32, uint32, error)) {
	unknown := false
	perm := false
	if c.Root == nil {
		o := domain.Fact(c.HostID, key, "", "config", "auth", domain.Unknown, at)
		o.ReasonCode = domain.ReasonMissingEvidence
		b.Observations = append(b.Observations, o)
		return
	}
	for _, p := range readPaths {
		_, err := c.Root.Read(p)
		if err == nil {
			b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", "/"+p, "auth", domain.Observed, at))
			return
		}
		if errors.Is(err, os.ErrPermission) {
			unknown = true
			perm = true
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			unknown = true
		}
	}
	for _, p := range statPaths {
		_, _, _, err := statFn(p)
		if err == nil {
			b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "1", p, "auth", domain.Observed, at))
			return
		}
		if errors.Is(err, os.ErrPermission) {
			unknown = true
			perm = true
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			unknown = true
		}
	}
	if unknown {
		o := domain.Fact(c.HostID, key, "", "config", "auth", domain.Unknown, at)
		if perm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
		return
	}
	b.Observations = append(b.Observations, domain.Fact(c.HostID, key, "0", "config", "auth", domain.Observed, at))
}

func parsePAMRule(s string) (mtype, ctrl, mod string, args []string, ok bool) {
	fields := strings.Fields(s)
	if len(fields) < 3 {
		return "", "", "", nil, false
	}
	mtype = strings.ToLower(strings.TrimPrefix(fields[0], "-"))
	if strings.HasPrefix(fields[1], "[") {
		endIdx := -1
		for i := 1; i < len(fields); i++ {
			if strings.HasSuffix(fields[i], "]") {
				endIdx = i
				break
			}
		}
		if endIdx < 0 || endIdx+1 >= len(fields) {
			return "", "", "", nil, false
		}
		ctrl = strings.ToLower(strings.Join(fields[1:endIdx+1], " "))
		mod = fields[endIdx+1]
		args = fields[endIdx+2:]
		return mtype, ctrl, mod, args, true
	}
	return mtype, strings.ToLower(fields[1]), fields[2], fields[3:], true
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
