package assessment

import (
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func linuxV4Catalog() []ControlSpec {
	out := make([]ControlSpec, 0, len(controlspec.LinuxV4))
	for _, it := range controlspec.LinuxV4 {
		app := linuxV4Applicable(it)
		eval, expected := buildV4Eval(it, evalEq, evalNotEq, evalIntMin, evalIntMax, evalIntRange, evalBoolIs)
		spec := ControlSpec{
			ID:           it.ID,
			Version:      "1",
			Domain:       it.Domain,
			Severity:     it.Severity,
			Title:        it.Title,
			Expected:     expected,
			Explanation:  "Evaluates observed read-only Linux host evidence for " + it.Key + ".",
			Impact:       "Missing " + it.Domain + " hardening expands local or network attack surface.",
			Remediation:  it.Remediation,
			Verification: "Verify " + it.Key + " satisfies " + expected + ".",
			References:   []string{it.Ref},
			Limitations:  []string{"Evaluated from read-only local Linux procfs/sysfs/config telemetry within the invoking user's privileges."},
			MandatoryIn:  it.Baselines,
			Applicable:   app,
			Evaluate:     eval,
		}
		if it.Path == "etc/redis/redis.conf" {
			spec.Version = "2"
			spec.Limitations = []string{"Uses local file settings and supported explicit includes. The running instance may use a different path or runtime overrides."}
		}
		if it.SourceKind == controlspec.LinuxConfigPresence {
			spec.Evaluate = evalCredentialPresence(it.Key)
			spec.Explanation = "Checks for a nonempty Redis authentication setting. LASA discards the value during parsing."
			spec.Impact = "An absent setting can leave clients unauthenticated when no separate access policy applies."
			spec.Verification = "Review the active Redis ACL and default user locally. Reassess after an approved change without copying credentials into logs."
			spec.Limitations = append(spec.Limitations, "An external ACL file or explicit default user can supersede requirepass. LASA does not inspect credentials, authenticate or infer live enforcement.")
		}
		out = append(out, spec)
	}
	return out
}

func buildV4Eval(
	it controlspec.V4Item,
	eqFn func(string, string) func(*EvalContext) evalOutcome,
	neqFn func(string, string) func(*EvalContext) evalOutcome,
	minFn func(string, int) func(*EvalContext) evalOutcome,
	maxFn func(string, int) func(*EvalContext) evalOutcome,
	rangeFn func(string, int, int) func(*EvalContext) evalOutcome,
	boolFn func(string, bool) func(*EvalContext) evalOutcome,
) (func(*EvalContext) evalOutcome, string) {
	switch it.Eval {
	case controlspec.EvalBool:
		want := it.Want != "false" && it.Want != "0"
		return boolFn(it.Key, want), it.Key + " = " + it.Want
	case controlspec.EvalNotEq:
		return neqFn(it.Key, it.Want), it.Key + " != " + it.Want
	case controlspec.EvalMin:
		return minFn(it.Key, it.Num), it.Key + " >= " + it.Want
	case controlspec.EvalMax:
		return maxFn(it.Key, it.Num), it.Key + " <= " + it.Want
	case controlspec.EvalRange:
		minVal, maxVal, ok := parseV4Range(it.Want)
		if !ok {
			return func(*EvalContext) evalOutcome {
				return evalOutcome{Status: domain.ControlUnknown, Reason: "invalid range specification", ReasonCode: domain.ReasonParseError, Confidence: "low"}
			}, it.Key + " = " + it.Want
		}
		return rangeFn(it.Key, minVal, maxVal), it.Key + " = " + it.Want
	default:
		return eqFn(it.Key, it.Want), it.Key + " = " + it.Want
	}
}

func parseV4Range(want string) (int, int, bool) {
	minText, maxText, ok := strings.Cut(want, "..")
	if !ok {
		return 0, 0, false
	}
	minVal, errMin := strconv.Atoi(minText)
	maxVal, errMax := strconv.Atoi(maxText)
	if errMin != nil || errMax != nil || minVal > maxVal {
		return 0, 0, false
	}
	return minVal, maxVal, true
}

func linuxV4Applicable(it controlspec.V4Item) func(*EvalContext) (bool, string) {
	presence := linuxV4PresenceCheck(it)
	if it.NativeOnly {
		return func(c *EvalContext) (bool, string) {
			if ok, reason := appNativeHost(c); !ok {
				return false, reason
			}
			if presence == nil {
				return true, ""
			}
			return presence(c)
		}
	}
	if presence != nil {
		return presence
	}
	return appAlways
}

func linuxV4PresenceCheck(it controlspec.V4Item) func(*EvalContext) (bool, string) {
	switch it.Path {
	case "etc/ssh/sshd_config":
		return appSSHInstalled
	case "etc/sudoers":
		return appSudoInstalled
	case "etc/default/grub":
		return func(c *EvalContext) (bool, string) {
			return checkBoolPresence(c, "boot.grub_present", "GRUB configuration was not found on this host")
		}
	case "etc/nginx/nginx.conf":
		return appObsPresent("workload.nginx.present", "Nginx")
	case "etc/redis/redis.conf":
		return appObsPresent("workload.redis.present", "Redis")
	case "etc/samba/smb.conf":
		return appObsPresent("workload.samba.present", "Samba")
	case "etc/postfix/main.cf":
		return appObsPresent("workload.postfix.present", "Postfix")
	case "etc/mysql/my.cnf":
		return appObsPresent("workload.mysql.present", "MySQL")
	case "etc/gdm3/custom.conf":
		return appObsPresent("desktop.display_manager_present", "desktop display manager")
	case "etc/cloud/cloud.cfg":
		return appObsPresent("cloud.cloud_init_present", "cloud-init")
	case "etc/dnf/dnf.conf":
		return appPkgManagers("dnf", "rpm")
	case "etc/yum.conf":
		return appPkgManagers("dnf", "yum", "rpm")
	case "etc/zypp/zypp.conf":
		return appPkgManagers("zypper")
	case "etc/audit/auditd.conf", "var/log/audit":
		return appObsPresent("audit.installed", "auditd")
	case "etc/systemd/journald.conf":
		return appObsPresent("journald.present", "systemd-journald")
	case "etc/sssd/sssd.conf":
		return appObsPresent("auth.sssd_present", "SSSD")
	case "etc/krb5.conf":
		return appObsPresent("auth.krb5_present", "Kerberos")
	case "etc/ldap/ldap.conf":
		return appObsPresent("auth.ldap_present", "OpenLDAP client")
	case "etc/chrony/chrony.conf":
		return appObsPresent("time.chrony_present", "chrony")
	case "etc/docker/daemon.json":
		return appObsPresent("workload.docker.present", "Docker")
	case "etc/containerd/config.toml":
		return appObsPresent("workload.containerd.present", "containerd")
	case "etc/security/pwquality.conf":
		return appPAMPwquality
	case "etc/security/faillock.conf":
		return appPAMFaillock
	default:
		return nil
	}
}

func appPkgManagers(want ...string) func(*EvalContext) (bool, string) {
	return func(c *EvalContext) (bool, string) {
		o, ok := c.read("pkg.manager")
		if !ok {
			if cids, conflicted := c.Conflicts["pkg.manager"]; conflicted && len(cids) > 0 {
				c.appUnknown = &evalOutcome{
					Status:     domain.ControlUnknown,
					Actual:     "conflicting evidence",
					Reason:     "conflicting package manager evidence",
					ReasonCode: domain.ReasonConflictingEvidence,
					Confidence: "low",
					Evidence:   append([]string(nil), cids...),
				}
				return true, ""
			}
			c.appUnknown = &evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "not collected",
				Reason:     `required applicability observation "pkg.manager" was not collected`,
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
			}
			return true, ""
		}
		out, valid := validateObservation(c, "pkg.manager", o)
		if !valid {
			c.appUnknown = &out
			return true, ""
		}
		manager := strings.ToLower(strings.TrimSpace(o.Value))
		if manager == "" || manager == "unknown" {
			c.appUnknown = &evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     manager,
				Reason:     "package manager identity is unknown",
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
				Evidence:   obsEvidenceIDs(c, "pkg.manager", o),
			}
			return true, ""
		}
		for _, candidate := range want {
			if manager == candidate {
				return true, ""
			}
		}
		c.appEvidence = obsEvidenceIDs(c, "pkg.manager", o)
		return false, "package manager " + manager + " does not use this configuration"
	}
}

func evalNotEq(key, forbidden string) func(*EvalContext) evalOutcome {
	return compare(key, "!=", evalNotEqRule(key, forbidden), forbidden)
}

func evalNotEqRule(key, forbidden string) func(*EvalContext) evalOutcome {
	return evalObs(key, func(val string) (bool, string) {
		if containsForbidden(val, forbidden) {
			return false, "observed forbidden " + key + "=" + val
		}
		return true, "observed " + key + "=" + val + " (not " + forbidden + ")"
	})
}

// containsForbidden reports whether forbidden is the value or one of its
// entries: an algorithm list ("a,b", "+a", "^a"; "-a" only removes) or a
// kernel status line ("KVM: Vulnerable", "Vulnerable: ...").
func containsForbidden(value, forbidden string) bool {
	if value == forbidden {
		return true
	}
	if strings.HasPrefix(value, "-") {
		return false
	}
	for _, entry := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(",;: \t", r) }) {
		if strings.TrimLeft(entry, "+^") == forbidden {
			return true
		}
	}
	return false
}

func evalCredentialPresence(key string) func(*EvalContext) evalOutcome {
	return compare(key, "presence", evalCredentialPresenceRule(key), domain.PresenceConfigured)
}

func evalCredentialPresenceRule(key string) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(v string, ids []string) evalOutcome {
		out := evalOutcome{Evidence: ids, Confidence: "high", Actual: v}
		switch v {
		case domain.PresenceConfigured:
			out.Status = domain.ControlPass
			out.Reason = "The configuration declares a nonempty authentication setting."
		case domain.PresenceAbsent:
			out.Status = domain.ControlFail
			out.Reason = "No nonempty authentication setting was found in the inspected configuration."
		default:
			return evalOutcome{Status: domain.ControlUnknown, Reason: "Credential presence is not established.", ReasonCode: domain.ReasonParseError, Evidence: ids, Confidence: "low"}
		}
		return out
	})
}
