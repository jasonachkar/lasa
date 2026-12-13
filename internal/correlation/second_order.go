package correlation

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/scoring"
)

// evaluateSecondOrderIntelligence implements LASA's second-order cross-domain
// defensive reasoning classes (LASA-XDOM-003 through LASA-XDOM-015), connecting
// evidence across identity, firewall, kernel, ELF/process, storage, logging,
// workloads, and namespaces without fabricating certainty.
func evaluateSecondOrderIntelligence(s *domain.Snapshot, obs map[string]domain.Observation, existing map[string]bool) {
	obsInt := func(key string) (int, domain.Observation, bool) {
		o, ok := obs[key]
		if !ok || o.State != domain.Observed {
			return 0, domain.Observation{}, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(o.Value))
		if err != nil {
			return 0, domain.Observation{}, false
		}
		return n, o, true
	}
	obsTrue := func(key string) (domain.Observation, bool) {
		o, ok := obs[key]
		if !ok || o.State != domain.Observed {
			return domain.Observation{}, false
		}
		v := strings.ToLower(strings.TrimSpace(o.Value))
		return o, v == "1" || v == "true" || v == "yes"
	}

	addXDom := func(ruleID, stable, severity, confidence, title, desc, condStep, impact, remediation string, evIDs []string, prereqs []string) {
		id := domain.Hash("lasa.finding/v1", s.Host.ID, ruleID, "1", stable)
		if existing[id] {
			return
		}
		var cleanEv []string
		for _, e := range evIDs {
			if e != "" {
				cleanEv = append(cleanEv, e)
			}
		}
		score, factors := scoring.Score(severity, domain.Potential, false)
		s.Findings = append(s.Findings, domain.Finding{
			ID:            id,
			RuleID:        ruleID,
			RuleVersion:   "1",
			Title:         title,
			Description:   desc,
			Subject:       s.Host.ID,
			Subjects:      []string{s.Host.ID},
			StableSubject: stable,
			Severity:      severity,
			Confidence:    confidence,
			Exposure:      domain.Potential,
			Evidence:      cleanEv,
			Prerequisites: prereqs,
			Warnings:      []string{"Second-order cross-domain correlation synthesized from observed host evidence."},
			Remediation:   remediation,
			Priority:      score,
			ScoreVersion:  scoring.Version,
			Factors:       factors,
			Path: domain.AttackPath{
				ID:              domain.Hash(id, "path"),
				Entities:        []string{s.Host.ID},
				Evidence:        cleanEv,
				ConditionalStep: condStep,
				PotentialImpact: impact,
			},
		})
		existing[id] = true
	}

	// Class 3 (LASA-XDOM-003): Transitive Authority (root-equivalent groups or Polkit bypass)
	if n, o, ok := obsInt("priv.root_equiv_group_members"); ok && n > 0 {
		detail := obs["priv.root_equiv_group_members_detail"].Value
		addXDom("LASA-XDOM-003", "xdom:transitive-authority", "high", "high",
			"Non-root accounts hold transitive root-equivalent host authority",
			fmt.Sprintf("Observed %d non-root member(s) in root-equivalent groups (%s), granting host root escalation outside sudo auditing.", n, detail),
			"Compromise of a non-root user in docker/lxd/libvirt/disk/shadow escalates directly to host root",
			"Full host root compromise without sudo authentication or audit trail",
			"Remove non-root users from root-equivalent groups or migrate workloads to rootless isolation.",
			[]string{o.ID}, []string{"Local or remote session running as one of the listed group members."})
	}

	// Class 4 (LASA-XDOM-004): Dependency Trust (unsafe ld.so.conf or ELF RPATH/RUNPATH)
	ldN, ldO, okLD := obsInt("pkg.ldso_unsafe_paths_count")
	rpN, rpO, okRP := obsInt("elf.unsafe_rpath_count")
	if (okLD && ldN > 0) || (okRP && rpN > 0) {
		addXDom("LASA-XDOM-004", "xdom:dependency-trust", "high", "high",
			"Dynamic library resolution includes untrusted search paths",
			fmt.Sprintf("Observed unsafe ld.so.conf path(s)=%d and unsafe ELF RPATH/RUNPATH binaries=%d.", ldN, rpN),
			"Dynamic loader resolves shared libraries from relative, temporary, or writable directories",
			"Shared-library hijacking inside privileged or service processes",
			"Remove relative/writable entries from /etc/ld.so.conf.d and relink affected binaries without unsafe RPATH/RUNPATH.",
			[]string{ldO.ID, rpO.ID}, []string{"Write access to an unsafe library search path."})
	}

	// Class 5 (LASA-XDOM-005): Configuration Shadowing / Persistent-vs-Runtime Drift
	fwDriftN, fwDriftO, okFWD := obsInt("firewall.drift_count")
	wslDriftN, wslDriftO, okWSLD := obsInt("wsl.config_runtime_drift_count")
	if (okFWD && fwDriftN > 0) || (okWSLD && wslDriftN > 0) {
		addXDom("LASA-XDOM-005", "xdom:config-runtime-drift", "medium", "high",
			"Declared persistent security policy diverges from active kernel runtime state",
			fmt.Sprintf("Observed firewall drift item(s)=%d and WSL pending-restart drift item(s)=%d.", fwDriftN, wslDriftN),
			"Operators rely on saved configuration that is not enforced in the running kernel or will revert on reboot",
			"Unexpected exposure of services or loss of hardening across restarts",
			"Reconcile saved firewall/WSL configuration with live kernel state and reload/restart affected subsystems.",
			[]string{fwDriftO.ID, wslDriftO.ID}, []string{"Service restart or active traffic hitting unapplied policy."})
	}

	// Class 6 (LASA-XDOM-006): IPv4/IPv6 Protection Asymmetry
	if o, ok := obs["firewall.drift_detail"]; ok && o.State == domain.Observed && strings.Contains(o.Value, "IPV4_IPV6_POLICY_ASYMMETRY") {
		addXDom("LASA-XDOM-006", "xdom:dual-stack-asymmetry", "high", "high",
			"Dual-stack firewall protection asymmetry leaves IPv6 or IPv4 unfiltered",
			"Observed firewall drift detail: "+o.Value,
			"Inbound traffic over the unprotected address family bypasses the default-deny policy enforced on the other family",
			"Direct network reachability to services believed protected by the host firewall",
			"Enforce symmetric default-deny inbound policies across both IPv4 and IPv6 (e.g. nftables inet family).",
			[]string{o.ID}, []string{"Host has routable addresses and listeners on the unprotected IP family."})
	}

	// Class 7 (LASA-XDOM-007): Stale / Weak Authorization Chain (PAM nullok or NOPASSWD + SSH password auth)
	nullO, hasNull := obsTrue("auth.pam_nullok_present")
	nopwN, nopwO, okNoPW := obsInt("sudo.nopasswd_all")
	sshPW := obs["ssh.password_auth"]
	if (hasNull || (okNoPW && nopwN > 0)) && sshPW.State == domain.Observed && strings.EqualFold(sshPW.Value, "yes") {
		addXDom("LASA-XDOM-007", "xdom:weak-auth-escalation-chain", "high", "high",
			"Weak authentication (SSH password auth) chains with passwordless escalation or PAM nullok",
			fmt.Sprintf("SSH allows password authentication while PAM nullok=%t and NOPASSWD:ALL rules=%d.", hasNull, nopwN),
			"Brute-forced or credential-stuffed SSH login immediately escalates to root without a second authentication barrier",
			"Direct remote-to-root host compromise",
			"Disable SSH PasswordAuthentication, remove PAM nullok, and remove unrestricted NOPASSWD:ALL sudo rules.",
			[]string{sshPW.ID, nullO.ID, nopwO.ID}, []string{"SSH service reachable from attacker network."})
	}

	// Class 8 (LASA-XDOM-008): Patch Activation Gap (deleted running binaries / mapped libraries)
	delExeN, delExeO, okDE := obsInt("proc.deleted_executables_count")
	delLibN, delLibO, okDL := obsInt("proc.deleted_mapped_libs_count")
	if (okDE && delExeN > 0) || (okDL && delLibN > 0) {
		addXDom("LASA-XDOM-008", "xdom:patch-activation-gap", "medium", "high",
			"Running processes still execute deleted binaries or deleted shared libraries",
			fmt.Sprintf("Observed %d process(es) with deleted executables and %d process(es) mapping deleted shared libraries.", delExeN, delLibN),
			"Package updates replaced files on disk, but long-lived daemons continue running pre-patch code in memory",
			"Patched vulnerabilities remain exploitable until affected services are restarted",
			"Restart services holding deleted executables or libraries (or reboot for kernel/libc updates).",
			[]string{delExeO.ID, delLibO.ID}, []string{"Affected daemon exposes the stale library or binary code path."})
	}

	// Class 9 (LASA-XDOM-009): Privilege-Purpose Mismatch (unhardened root services + workload misconfig)
	rootSvcN, rootSvcO, okRS := obsInt("svc.root_unhardened_count")
	wklDB, wklDBO, _ := obsInt("workload.database_issues_count")
	wklCache, wklCacheO, _ := obsInt("workload.cache_issues_count")
	if (okRS && rootSvcN > 0) && (wklDB > 0 || wklCache > 0) {
		addXDom("LASA-XDOM-009", "xdom:privilege-purpose-mismatch", "high", "medium",
			"Insecure workload configurations coexist with unhardened root systemd services",
			fmt.Sprintf("Observed %d unhardened root service(s) alongside database issues=%d and cache issues=%d.", rootSvcN, wklDB, wklCache),
			"Compromise of a misconfigured application workload lands inside an unsandboxed privileged service context",
			"Rapid progression from application compromise to full host takeover",
			"Harden workload authentication/TLS and apply dedicated service users with systemd sandboxing.",
			[]string{rootSvcO.ID, wklDBO.ID, wklCacheO.ID}, []string{"Misconfigured workload runs under an unhardened unit."})
	}

	// Class 10 (LASA-XDOM-010): Runtime vs Declared Kernel Sysctl Drift
	if n, o, ok := obsInt("kernel.sysctl_persistent_conflicts"); ok && n > 0 {
		addXDom("LASA-XDOM-010", "xdom:kernel-sysctl-drift", "medium", "high",
			"Live kernel sysctl parameters diverge from persistent /etc/sysctl.d configuration",
			fmt.Sprintf("Observed %d conflict(s) between runtime /proc/sys and persistent sysctl files (%s).", n, obs["kernel.sysctl_persistent_conflicts_detail"].Value),
			"Hardening changes applied only at runtime will vanish after reboot, or persistent rules were never loaded",
			"Silent security regression after host reboot",
			"Reconcile /etc/sysctl.d/*.conf with desired runtime hardening values and reload with sysctl --system.",
			[]string{o.ID}, []string{"Host reboot or sysctl reload occurs."})
	}

	// Class 11 (LASA-XDOM-011): Shared-Resource Credential Exposure (unsafe cred perms + unencrypted swap/coredumps)
	credN, credO, _ := obsInt("cred.unsafe_secret_file_perms")
	tlsKeyN, tlsKeyO, _ := obsInt("cred.unsafe_tls_private_keys")
	swapN, swapO, _ := obsInt("storage.swap_unencrypted_count")
	coreN, coreO, _ := obsInt("cred.world_readable_coredumps")
	if (credN > 0 || tlsKeyN > 0) && (swapN > 0 || coreN > 0) {
		addXDom("LASA-XDOM-011", "xdom:credential-resource-exposure", "high", "high",
			"Permissive credential files coexist with unencrypted swap or world-readable crash dumps",
			fmt.Sprintf("Unsafe secret files=%d, unsafe TLS keys=%d, unencrypted swap=%d, world-readable cores=%d.", credN, tlsKeyN, swapN, coreN),
			"Secrets are exposed both via permissive filesystem permissions and persistent unencrypted memory artifacts",
			"Credential theft by local users or offline disk extraction",
			"Tighten credential/key permissions to 0600, encrypt swap, and restrict core dump directories.",
			[]string{credO.ID, tlsKeyO.ID, swapO.ID, coreO.ID}, []string{"Local unprivileged user or offline storage access."})
	}

	// Class 12 (LASA-XDOM-012): Security-Control Ownership Integrity
	unitW, unitWO, _ := obsInt("svc.writable_unit_files")
	execW, execWO, _ := obsInt("svc.writable_exec_count")
	hookW, hookWO, _ := obsInt("persist.writable_extended_hooks")
	if unitW > 0 || execW > 0 || hookW > 0 {
		addXDom("LASA-XDOM-012", "xdom:security-control-ownership", "critical", "high",
			"Writable service definitions, executables, or persistence hooks undermine host integrity",
			fmt.Sprintf("Writable unit files=%d, writable ExecStart binaries=%d, writable persistence hooks=%d.", unitW, execW, hookW),
			"Unprivileged local user modifies a service unit, binary, or startup hook executed by root",
			"Persistent root code execution across reboots",
			"Restore root:root ownership and remove group/world write bits on all service files and startup hooks.",
			[]string{unitWO.ID, execWO.ID, hookWO.ID}, []string{"Local user belongs to writable group or other."})
	}

	// Class 13 (LASA-XDOM-013): Monitoring Blind Spots (kernel audit disabled or losing events)
	audEn, audO, okAud := obsInt("audit.kernel_enabled")
	audLost, lostO, okLost := obsInt("audit.kernel_lost")
	if (okAud && audEn == 0) || (okLost && audLost > 0) {
		addXDom("LASA-XDOM-013", "xdom:monitoring-blind-spot", "medium", "high",
			"Kernel audit telemetry blind spot (disabled or dropping events)",
			fmt.Sprintf("Live NETLINK_AUDIT reports enabled=%d, lost_events=%d.", audEn, audLost),
			"Unauthorized privilege escalation or configuration tampering occurs without durable kernel audit records",
			"Delayed or missed detection during security incident response",
			"Enable auditd, load security audit rules, and tune backlog_limit (-b) to prevent dropped events.",
			[]string{audO.ID, lostO.ID}, []string{"Security-relevant host activity occurs while audit is inactive/dropping."})
	}

	// Class 14 (LASA-XDOM-014): Trust Degradation / Boot & Module Integrity Weakening
	unMod, unModO, _ := obsInt("kernel.unsigned_modules_count")
	mitOffO, mitOff := obsTrue("boot.cmdline_mitigations_off")
	setupO, setupMode := obsTrue("boot.uefi_setup_mode")
	if unMod > 0 || mitOff || setupMode {
		addXDom("LASA-XDOM-014", "xdom:boot-kernel-trust-degradation", "high", "high",
			"Boot or kernel trust chain degraded (unsigned modules, UEFI Setup Mode, or disabled CPU mitigations)",
			fmt.Sprintf("Unsigned modules=%d, mitigations_off=%t, uefi_setup_mode=%t.", unMod, mitOff, setupMode),
			"Ring-0 / firmware integrity boundaries are weakened, enabling kernel persistence or speculative side-channel exploitation",
			"Loss of kernel integrity assurance and hardware trust chain",
			"Remove mitigations=off from kernel cmdline, lock UEFI Secure Boot out of Setup Mode, and enforce module signing.",
			[]string{unModO.ID, mitOffO.ID, setupO.ID}, []string{"Local attacker or untrusted kernel module load."})
	}

	// Class 15 (LASA-XDOM-015): Cross-Namespace Visibility Gap & Plaintext/Expired TLS Exposure
	unNS, unNSO, _ := obsInt("firewall.listeners_unassessed_ns_count")
	expTLS, expTLSO, _ := obsInt("tls.expired_certs_count")
	plainN, plainO, _ := obsInt("tls.plaintext_sensitive_listeners")
	if unNS > 0 || (expTLS > 0 && plainN > 0) {
		addXDom("LASA-XDOM-015", "xdom:namespace-tls-exposure", "medium", "high",
			"Unassessed network namespaces or degraded TLS/plaintext service exposure",
			fmt.Sprintf("Unassessed-namespace listeners=%d, expired TLS certs=%d, non-loopback plaintext sensitive listeners=%d.", unNS, expTLS, plainN),
			"Services running in isolated namespaces or over plaintext/expired TLS channels lack verified transport and firewall protection",
			"Unmonitored network exposure across container/namespace boundaries or cleartext traffic interception",
			"Audit isolated network namespaces directly, renew expired certificates, and restrict plaintext services to loopback or TLS.",
			[]string{unNSO.ID, expTLSO.ID, plainO.ID}, []string{"Network path reaches affected container/namespace or plaintext port."})
	}
}
