package assessment

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// EvalContext provides indexed, read-only access to all normalized evidence
// gathered in a Snapshot for deterministic control evaluation.
type EvalContext struct {
	Snapshot          *domain.Snapshot
	Obs               map[string]domain.Observation
	Conflicts         map[string][]string
	Baseline          string
	EvalTime          time.Time
	MaxFreshnessHours int
	appEvidence       []string
	appUnknown        *evalOutcome
	trace             *Trace
}

// ControlSpec defines one original, evidence-backed Linux security control.
type ControlSpec struct {
	ID           string
	Version      string
	Title        string
	Domain       string
	Severity     string
	Expected     string
	Explanation  string
	Impact       string
	Remediation  string
	Verification string
	References   []string
	Limitations  []string
	// RequiredAssurance optionally specifies the minimum evidence assurance level
	// required for this control to reach PASS.
	RequiredAssurance domain.AssuranceLevel
	// SupportedOS optionally lists target operating systems (e.g. "linux",
	// "windows", "darwin"). When empty, the control applies to "linux" only.
	SupportedOS []string
	// MandatoryIn lists the baselines where this control is mandatory when applicable.
	// Supported names: "general", "workstation", "server", "hardened", "container", "wsl".
	MandatoryIn []string
	// Applicable returns (true, "") if the control applies to this host, or
	// (false, reason) if it is legitimately NOT_APPLICABLE.
	Applicable func(ctx *EvalContext) (bool, string)
	// Evaluate computes the explicit control status, actual value, reason, affected resources, and evidence.
	Evaluate func(ctx *EvalContext) evalOutcome
}

type evalOutcome struct {
	Status           domain.ControlStatus
	Actual           string
	Reason           string
	ReasonCode       domain.ReasonCode
	Confidence       string
	Affected         []string
	ResourceOutcomes []domain.ResourceOutcome
	ResourceCoverage *domain.ResourceCoverage
	Evidence         []string
}

func (c ControlSpec) IsMandatory(baseline string) bool {
	for _, b := range c.MandatoryIn {
		if b == baseline {
			return true
		}
	}
	return false
}

// AppliesToOS reports whether this control applies to hostOS. Empty SupportedOS
// defaults to Linux-only so existing Linux controls are never misapplied to
// Windows or macOS snapshots.
func (c ControlSpec) AppliesToOS(hostOS string) (bool, string) {
	norm := strings.ToLower(strings.TrimSpace(hostOS))
	if norm == "" {
		return true, ""
	}
	targets := c.SupportedOS
	if len(targets) == 0 {
		targets = []string{"linux"}
	}
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t), norm) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("control applies to %s; host OS is %s", strings.Join(targets, "/"), norm)
}

// Helper baseline groups for clean, auditable mandatory scoping.
var (
	allBaselines        = []string{"general", "workstation", "server", "hardened", "container", "wsl"}
	hostBaselines       = []string{"general", "workstation", "server", "hardened", "wsl"}
	nativeHostBaselines = []string{"general", "workstation", "server", "hardened"}
	serverHardened      = []string{"server", "hardened"}
	hardenedOnly        = []string{"hardened"}
	wslOnly             = []string{"wsl"}
	containerOnly       = []string{"container"}
)

func (e *EvalContext) env() string {
	if e.Snapshot != nil && e.Snapshot.Platform != nil && e.Snapshot.Platform.Environment != "" {
		return e.Snapshot.Platform.Environment
	}
	if o, ok := e.read("platform.environment"); ok && o.State == domain.Observed {
		return o.Value
	}
	return "native"
}

func (e *EvalContext) isContainer() bool {
	env := e.env()
	return env == "container" || env == "rootless-container"
}

func (e *EvalContext) isWSL() bool {
	env := e.env()
	return env == "wsl1" || env == "wsl2"
}

func (e *EvalContext) obsBool(key string) (val bool, observed bool, obs domain.Observation) {
	o, ok := e.read(key)
	if !ok {
		return false, false, domain.Observation{}
	}
	if o.State != domain.Observed {
		return false, false, o
	}
	v := strings.ToLower(strings.TrimSpace(o.Value))
	return v == "1" || v == "true" || v == "yes" || v == "on", true, o
}

func (e *EvalContext) obsVal(key string) string {
	if o, ok := e.read(key); ok && o.State == domain.Observed {
		return strings.TrimSpace(o.Value)
	}
	return ""
}

func (e *EvalContext) obsInt(key string) (val int, observed bool, obs domain.Observation) {
	o, ok := e.read(key)
	if !ok {
		return 0, false, domain.Observation{}
	}
	if o.State != domain.Observed {
		return 0, false, o
	}
	n, err := strconv.Atoi(strings.TrimSpace(o.Value))
	if err != nil {
		return 0, false, o
	}
	return n, true, o
}

// Applicability predicates
func appAlways(_ *EvalContext) (bool, string) { return true, "" }
func appNotContainer(c *EvalContext) (bool, string) {
	if c.isContainer() {
		return false, "control applies to host kernels/systems rather than unprivileged containers"
	}
	return true, ""
}
func appNativeHost(c *EvalContext) (bool, string) {
	if c.isContainer() {
		return false, "not applicable inside a container"
	}
	if c.isWSL() {
		return false, "not applicable inside WSL (managed by the Windows host)"
	}
	return true, ""
}
func appWSLOnly(c *EvalContext) (bool, string) {
	if !c.isWSL() {
		return false, "host is not running under Windows Subsystem for Linux (WSL)"
	}
	return true, ""
}
func appContainerOnly(c *EvalContext) (bool, string) {
	if !c.isContainer() {
		return false, "host is not running inside a container"
	}
	return true, ""
}
func appSSHInstalled(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "ssh.installed", "OpenSSH server is not installed on this host")
}
func appSudoInstalled(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "sudo.installed", "sudo is not installed on this host")
}
func appSystemdPresent(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "svc.systemd_present", "systemd is not present on this host")
}
func appJournaldPresent(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "journald.present", "systemd-journald is not present on this host")
}
func appPAMPwquality(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "auth.pam_pwquality", "PAM password quality enforcement is not enabled on this host")
}
func appPAMFaillock(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "auth.pam_faillock", "PAM account lockout is not enabled on this host")
}
func appCronPresent(c *EvalContext) (bool, string) {
	return checkBoolPresence(c, "cron.present", "cron is not installed on this host")
}
func appGrubPresent(c *EvalContext) (bool, string) {
	if ok, reason := appNativeHost(c); !ok {
		return false, reason
	}
	return checkBoolPresence(c, "boot.grub_present", "GRUB configuration was not found on this host")
}

// Generic evidence-backed evaluators that NEVER return PASS when evidence is missing!
func evalObsStrict(key string, check func(val string, evIDs []string) evalOutcome) func(*EvalContext) evalOutcome {
	return func(ctx *EvalContext) evalOutcome {
		o, ok := ctx.read(key)
		if !ok {
			if ctx != nil && ctx.Conflicts != nil {
				if cids, conflicted := ctx.Conflicts[key]; conflicted && len(cids) > 0 {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     "conflicting evidence",
						Reason:     fmt.Sprintf("conflicting observations for %s (%d distinct values)", key, len(cids)),
						ReasonCode: domain.ReasonConflictingEvidence,
						Confidence: "low",
						Evidence:   append([]string(nil), cids...),
					}
				}
			}
			return evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "not collected",
				Reason:     fmt.Sprintf("required observation %q was not collected", key),
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
			}
		}
		if bad, valid := validateObservation(ctx, key, o); !valid {
			return bad
		}
		evIDs := obsEvidenceIDs(ctx, key, o)
		return check(strings.TrimSpace(o.Value), evIDs)
	}
}

func evalObs(key string, check func(val string) (bool, string)) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		pass, reason := check(val)
		st := domain.ControlFail
		if pass {
			st = domain.ControlPass
		}
		return evalOutcome{
			Status:     st,
			Actual:     val,
			Reason:     reason,
			Confidence: "high",
			Evidence:   evIDs,
		}
	})
}

func evalEq(key, want string) func(*EvalContext) evalOutcome {
	return compare(key, "=", evalEqRule(key, want), want)
}

func evalEqRule(key, want string) func(*EvalContext) evalOutcome {
	_, wantIsInt := parseStrictInt(want)
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		if wantIsInt {
			if _, ok := parseStrictInt(val); !ok {
				return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected %s", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
			}
		}
		if strings.EqualFold(val, want) {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%s", key, val), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%s, expected %s", key, val, want), Confidence: "high", Evidence: evIDs}
	})
}

func evalOneOf(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return compare(key, "one_of", evalOneOfRule(key, allowed...), allowed...)
}

func evalOneOfRule(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return evalObs(key, func(val string) (bool, string) {
		for _, a := range allowed {
			if strings.EqualFold(val, a) {
				return true, fmt.Sprintf("observed %s=%s", key, val)
			}
		}
		return false, fmt.Sprintf("observed %s=%s, expected one of [%s]", key, val, strings.Join(allowed, ", "))
	})
}

func evalIntMin(key string, minVal int) func(*EvalContext) evalOutcome {
	return compare(key, ">=", evalIntMinRule(key, minVal), itoa(minVal))
}

func evalIntMinRule(key string, minVal int) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (>= %d)", key, n, minVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected >= %d", key, n, minVal), Confidence: "high", Evidence: evIDs}
	})
}

func evalIntMax(key string, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "<=", evalIntMaxRule(key, maxVal), itoa(maxVal))
}

func evalIntMaxRule(key string, maxVal int) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		inRange := n <= maxVal && (maxVal < 0 || n >= 0)
		if inRange {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (<= %d)", key, n, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected <= %d", key, n, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func evalIntRange(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "between", evalIntRangeRule(key, minVal, maxVal), itoa(minVal), itoa(maxVal))
}

func evalIntRangeRule(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal && n <= maxVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (within %d..%d)", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected between %d and %d", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func evalZero(key string) func(*EvalContext) evalOutcome {
	return compare(key, "=", evalZeroRule(key), "0")
}

func evalZeroRule(key string) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictNonNegInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed invalid count %s=%q (expected non-negative integer)", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n == 0 {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=0", key), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected 0", key, n), Confidence: "high", Evidence: evIDs}
	})
}

func evalBoolIs(key string, want bool) func(*EvalContext) evalOutcome {
	return compare(key, "=", evalBoolIsRule(key, want), strconv.FormatBool(want))
}

func evalBoolIsRule(key string, want bool) func(*EvalContext) evalOutcome {
	return evalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		got, ok := parseStrictBool(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-boolean %s=%q, expected %t", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if got == want {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%s", key, val), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%s, expected %t", key, val, want), Confidence: "high", Evidence: evIDs}
	})
}

// Catalog returns LASA's full, deterministically ordered library of original
// evidence-backed Linux security controls across all 16 domains.
func baseCatalog() []ControlSpec {
	return []ControlSpec{
		// =====================================================================
		// 1. KERNEL HARDENING (20 controls)
		// =====================================================================
		{
			ID: "LASA-KRN-001", Version: "1", Domain: "kernel", Severity: "high",
			Title:        "Full address space layout randomization (ASLR) enabled",
			Expected:     "kernel.randomize_va_space = 2",
			Explanation:  "ASLR randomizes memory locations of stack, heap, libraries, and PIE binaries to raise the bar against memory corruption exploits.",
			Impact:       "Weak or disabled ASLR simplifies return-oriented programming and heap exploitation.",
			Remediation:  "Set 'kernel.randomize_va_space = 2' in /etc/sysctl.d/99-lasa-hardening.conf and run 'sudo sysctl --system'.",
			Verification: "sysctl kernel.randomize_va_space",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("kernel.randomize_va_space", "2"),
		},
		{
			ID: "LASA-KRN-002", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel pointer addresses restricted from unprivileged users",
			Expected:     "kernel.kptr_restrict >= 1 (2 for hardened)",
			Explanation:  "Restricting exposed kernel symbol addresses prevents unprivileged local users from defeating KASLR via /proc/kallsyms.",
			Impact:       "Leaked kernel pointers accelerate local privilege escalation exploits.",
			Remediation:  "Set 'kernel.kptr_restrict = 2' in /etc/sysctl.d/99-lasa-hardening.conf and reload sysctl.",
			Verification: "sysctl kernel.kptr_restrict",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				minVal := 1
				if ctx.Baseline == "hardened" {
					minVal = 2
				}
				return evalIntMin("kernel.kptr_restrict", minVal)(ctx)
			},
		},
		{
			ID: "LASA-KRN-003", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel ring buffer (dmesg) restricted from unprivileged users",
			Expected:     "kernel.dmesg_restrict = 1",
			Explanation:  "The kernel ring buffer frequently logs memory addresses, hardware identifiers, and crash traces useful during local exploit development.",
			Impact:       "Unprivileged users can read kernel diagnostic messages to locate kernel structures.",
			Remediation:  "Set 'kernel.dmesg_restrict = 1' in /etc/sysctl.d/99-lasa-hardening.conf and reload sysctl.",
			Verification: "sysctl kernel.dmesg_restrict",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("kernel.dmesg_restrict", "1"),
		},
		{
			ID: "LASA-KRN-004", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Yama ptrace scope restricts process memory inspection",
			Expected:     "kernel.yama.ptrace_scope >= 1",
			Explanation:  "Restricting ptrace prevents an unprivileged compromised process from attaching to sibling user processes such as ssh-agent or sudo.",
			Impact:       "Unrestricted ptrace allows credential theft and code injection across user processes.",
			Remediation:  "Set 'kernel.yama.ptrace_scope = 1' (or 2 on servers) in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl kernel.yama.ptrace_scope",
			References:   []string{"https://docs.kernel.org/admin-guide/LSM/Yama.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalIntMin("kernel.yama.ptrace_scope", 1),
		},
		{
			ID: "LASA-KRN-005", Version: "1", Domain: "kernel", Severity: "high",
			Title:        "Unprivileged eBPF syscall disabled",
			Expected:     "kernel.unprivileged_bpf_disabled >= 1",
			Explanation:  "Unprivileged access to bpf(2) exposes the kernel eBPF verifier and JIT compiler to local attackers and has historically caused numerous kernel privilege escalations.",
			Impact:       "Local users may exploit verifier or JIT bugs to achieve kernel code execution.",
			Remediation:  "Set 'kernel.unprivileged_bpf_disabled = 1' in /etc/sysctl.d/99-lasa-hardening.conf and reload sysctl.",
			Verification: "sysctl kernel.unprivileged_bpf_disabled",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalIntMin("kernel.unprivileged_bpf_disabled", 1),
		},
		{
			ID: "LASA-KRN-006", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "eBPF JIT compiler hardening enabled",
			Expected:     "net.core.bpf_jit_harden = 2",
			Explanation:  "BPF JIT hardening blinds constants in JIT-compiled kernel code to defend against JIT spraying.",
			Impact:       "Unblinded JIT code can provide predictable kernel gadgets during exploitation.",
			Remediation:  "Set 'net.core.bpf_jit_harden = 2' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.core.bpf_jit_harden",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/net.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalEq("net.core.bpf_jit_harden", "2"),
		},
		{
			ID: "LASA-KRN-007", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Symlink following restricted in world-writable sticky directories",
			Expected:     "fs.protected_symlinks = 1",
			Explanation:  "Prevents TOCTOU symlink-following attacks in shared directories like /tmp.",
			Impact:       "Privileged processes writing to /tmp can be tricked into overwriting arbitrary files.",
			Remediation:  "Set 'fs.protected_symlinks = 1' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl fs.protected_symlinks",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/fs.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("fs.protected_symlinks", "1"),
		},
		{
			ID: "LASA-KRN-008", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Hardlink creation restricted to owned readable/writable files",
			Expected:     "fs.protected_hardlinks = 1",
			Explanation:  "Prevents unprivileged users from creating hardlinks to sensitive root-owned files or SUID binaries.",
			Impact:       "Attackers can pin vulnerable SUID binaries or exploit file-handling race conditions.",
			Remediation:  "Set 'fs.protected_hardlinks = 1' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl fs.protected_hardlinks",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/fs.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("fs.protected_hardlinks", "1"),
		},
		{
			ID: "LASA-KRN-009", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Protected FIFO creation enabled in sticky directories",
			Expected:     "fs.protected_fifos >= 1 (2 for hardened)",
			Explanation:  "Prevents unintended writes to attacker-owned FIFOs in world-writable sticky directories.",
			Impact:       "Privileged scripts redirecting output into /tmp can be hijacked via named pipes.",
			Remediation:  "Set 'fs.protected_fifos = 2' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl fs.protected_fifos",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/fs.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalIntMin("fs.protected_fifos", 1),
		},
		{
			ID: "LASA-KRN-010", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Protected regular file creation enabled in sticky directories",
			Expected:     "fs.protected_regular >= 1 (2 for hardened)",
			Explanation:  "Prevents O_CREAT opens from writing into pre-created attacker-owned files in sticky directories.",
			Impact:       "Privileged programs creating temp files in /tmp can leak data or alter files owned by other users.",
			Remediation:  "Set 'fs.protected_regular = 2' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl fs.protected_regular",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/fs.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalIntMin("fs.protected_regular", 1),
		},
		{
			ID: "LASA-KRN-011", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Core dumps disabled for SUID/privileged processes",
			Expected:     "fs.suid_dumpable = 0",
			Explanation:  "Prevents crashing privileged processes from writing sensitive memory (credentials, keys) to core files.",
			Impact:       "Core dumps of SUID binaries can disclose secrets to unprivileged users.",
			Remediation:  "Set 'fs.suid_dumpable = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl fs.suid_dumpable",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/fs.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("fs.suid_dumpable", "0"),
		},
		{
			ID: "LASA-KRN-012", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Minimum virtual address for mmap enforces null-dereference protection",
			Expected:     "vm.mmap_min_addr >= 65536",
			Explanation:  "Blocks unprivileged processes from mapping page zero to exploit kernel NULL pointer dereferences.",
			Impact:       "Kernel NULL pointer dereference bugs become reliably exploitable for privilege escalation.",
			Remediation:  "Set 'vm.mmap_min_addr = 65536' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl vm.mmap_min_addr",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/vm.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalIntMin("vm.mmap_min_addr", 65536),
		},
		{
			ID: "LASA-KRN-013", Version: "1", Domain: "kernel", Severity: "low",
			Title:        "Kernel performance events restricted from unprivileged users",
			Expected:     "kernel.perf_event_paranoid >= 2",
			Explanation:  "Restricting perf_event_open reduces kernel attack surface and side-channel measurement capability.",
			Impact:       "Unprivileged users can sample kernel performance counters or probe kernel bugs.",
			Remediation:  "Set 'kernel.perf_event_paranoid = 3' (or 2) in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl kernel.perf_event_paranoid",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalIntMin("kernel.perf_event_paranoid", 2),
		},
		{
			ID: "LASA-KRN-014", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "kexec kernel replacement disabled",
			Expected:     "kernel.kexec_load_disabled = 1",
			Explanation:  "Disabling kexec prevents a compromised root user from replacing the running kernel without rebooting through Secure Boot.",
			Impact:       "Attackers can load an unsigned kernel in memory to bypass boot integrity controls.",
			Remediation:  "Set 'kernel.kexec_load_disabled = 1' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl kernel.kexec_load_disabled",
			References:   []string{"https://docs.kernel.org/admin-guide/sysctl/kernel.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalEq("kernel.kexec_load_disabled", "1"),
		},
		{
			ID: "LASA-KRN-015", Version: "1", Domain: "kernel", Severity: "low",
			Title:        "Magic SysRq key disabled or strictly restricted",
			Expected:     "kernel.sysrq = 0",
			Explanation:  "Disabling Magic SysRq prevents local console users from bypassing normal shutdown or dumping kernel state.",
			Impact:       "Console access may be used to trigger ungraceful resets or inspect kernel state.",
			Remediation:  "Set 'kernel.sysrq = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl kernel.sysrq",
			References:   []string{"https://docs.kernel.org/admin-guide/sysrq.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalEq("kernel.sysrq", "0"),
		},
		{
			ID: "LASA-KRN-016", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel lockdown LSM enabled (integrity or confidentiality)",
			Expected:     "kernel.security.lockdown in [integrity] or [confidentiality]",
			Explanation:  "Kernel lockdown restricts even root from modifying running kernel memory or loading unsigned code.",
			Impact:       "Compromised root processes can tamper with kernel memory directly.",
			Remediation:  "Enable Secure Boot or pass 'lockdown=integrity' on the kernel command line.",
			Verification: "cat /sys/kernel/security/lockdown",
			References:   []string{"https://docs.kernel.org/security/lsm.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalObs("kernel.security.lockdown", func(val string) (bool, string) {
				if strings.Contains(val, "[integrity]") || strings.Contains(val, "[confidentiality]") {
					return true, "kernel lockdown active: " + val
				}
				return false, "kernel lockdown is not enabled: " + val
			}),
		},
		{
			ID: "LASA-KRN-017", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel module signature enforcement enabled",
			Expected:     "kernel.module.sig_enforce = Y or 1",
			Explanation:  "Enforcing module signatures prevents loading untrusted out-of-tree kernel rootkits.",
			Impact:       "Unsigned kernel modules can be inserted by privileged processes.",
			Remediation:  "Boot with Secure Boot or set 'module.sig_enforce=1' in kernel boot arguments.",
			Verification: "cat /sys/module/module/parameters/sig_enforce",
			References:   []string{"https://docs.kernel.org/admin-guide/module-signing.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalOneOf("kernel.module.sig_enforce", "Y", "1", "yes"),
		},
		{
			ID: "LASA-KRN-018", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Unprivileged user namespaces restricted on hardened hosts",
			Expected:     "kernel.unprivileged_userns_clone = 0 or user.max_user_namespaces = 0",
			Explanation:  "Unprivileged user namespaces grant simulated capabilities inside namespaces, expanding reachable kernel attack surface. Note: rootless containers and some browsers require user namespaces.",
			Impact:       "Local attackers can reach privileged kernel subsystems (netfilter, overlayfs) through unprivileged user namespaces.",
			Remediation:  "Only on servers that do not run rootless containers or Chromium sandboxes, restrict unprivileged user namespaces via sysctl or AppArmor userns profiles.",
			Verification: "sysctl user.max_user_namespaces",
			References:   []string{"https://docs.kernel.org/admin-guide/namespaces/resource-control.html"},
			Limitations:  []string{"Disabling user namespaces breaks rootless containers and some desktop sandboxes; only mandatory in the hardened profile."},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				if o, ok := ctx.read("kernel.unprivileged_userns_clone"); ok && o.State == domain.Observed {
					return evalEq("kernel.unprivileged_userns_clone", "0")(ctx)
				}
				return evalEq("user.max_user_namespaces", "0")(ctx)
			},
		},
		{
			ID: "LASA-KRN-019", Version: "1", Domain: "kernel", Severity: "high",
			Title:        "CPU hardware vulnerability mitigations active",
			Expected:     "kernel.cpu_vulns_unmitigated = 0",
			Explanation:  "Inspects /sys/devices/system/cpu/vulnerabilities/* for speculative execution or hardware vulnerabilities explicitly marked 'Vulnerable'.",
			Impact:       "Unmitigated CPU side-channel flaws can leak cross-process or kernel memory.",
			Remediation:  "Update CPU microcode and Linux kernel packages, and ensure 'mitigations=off' is not set in boot parameters.",
			Verification: "grep -H '^Vulnerable' /sys/devices/system/cpu/vulnerabilities/*",
			References:   []string{"https://docs.kernel.org/admin-guide/hw-vuln/index.html"},
			MandatoryIn:  nativeHostBaselines, Applicable: appNativeHost,
			Evaluate: evalZero("kernel.cpu_vulns_unmitigated"),
		},
		{
			ID: "LASA-KRN-020", Version: "1", Domain: "kernel", Severity: "low",
			Title:        "Persistent sysctl configuration matches running kernel values",
			Expected:     "kernel.sysctl_persistent_conflicts = 0",
			Explanation:  "Detects drift between /etc/sysctl.conf + /etc/sysctl.d/*.conf and active runtime sysctl values.",
			Impact:       "Security hardening applied only at runtime will be lost on reboot, or persistent rules may not be applied.",
			Remediation:  "Review conflicting sysctl keys and synchronize /etc/sysctl.d/*.conf with 'sudo sysctl --system'.",
			Verification: "sudo sysctl --system",
			References:   []string{"https://man7.org/linux/man-pages/man5/sysctl.d.5.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalZero("kernel.sysctl_persistent_conflicts"),
		},

		// =====================================================================
		// 2. NETWORK & FIREWALL SECURITY (18 controls)
		// =====================================================================
		{
			ID: "LASA-NET-001", Version: "2", Domain: "network", Severity: "high",
			Title:        "Host firewall is actively filtering in the running kernel",
			Expected:     "firewall.active = true (live kernel nftables or legacy iptables ruleset)",
			Explanation:  "Verifies via read-only native kernel interfaces (Netlink nftables and legacy iptables getsockopt) that an active firewall ruleset is loaded in the current network namespace. Saved config files (such as UFW ENABLED=yes or /etc/nftables.conf) alone do not prove active runtime filtering.",
			Impact:       "Without active kernel packet filtering, newly bound services or accidental wildcard listeners are immediately reachable over attached networks.",
			Remediation:  "Enable and load a native Linux firewall (e.g. 'sudo ufw default deny incoming && sudo ufw enable', firewalld, or nftables) and verify rules are loaded in the kernel.",
			Verification: "sudo nft list ruleset || sudo iptables -S",
			References:   []string{"https://docs.kernel.org/netlink/specs/nftables.html", "https://wiki.nftables.org/"},
			Limitations:  []string{"Inspecting live kernel nftables/iptables rulesets requires CAP_NET_ADMIN (root); unprivileged scans report UNKNOWN rather than inferring active filtering from config files. Scoped to the scanner's network namespace."},
			MandatoryIn:  nativeHostBaselines, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				active, ok, o := ctx.obsBool("firewall.active")
				if !ok {
					reason := "live kernel firewall ruleset could not be inspected"
					if o.ErrorCode == "PERMISSION_DENIED" {
						reason = "CAP_NET_ADMIN / root privilege is required to inspect live kernel firewall rulesets; saved configuration files alone cannot prove runtime filtering"
					} else if o.Value != "" {
						reason = "live firewall inspection incomplete: " + o.Value
					}
					return evalOutcome{Status: domain.ControlUnknown, Actual: o.Value, Reason: reason, Confidence: "low"}
				}
				if active {
					backend := ctx.obsVal("firewall.backend")
					ns := ctx.obsVal("firewall.netns")
					actual := "true"
					if backend != "" {
						actual = fmt.Sprintf("active (backend=%s, netns=%s)", backend, ns)
					}
					return evalOutcome{Status: domain.ControlPass, Actual: actual, Reason: "live kernel firewall ruleset is actively filtering in the observed network namespace", Confidence: "high"}
				}
				cfg := ctx.obsVal("firewall.persistent_configured")
				if cfg == "true" {
					return evalOutcome{Status: domain.ControlFail, Actual: "inactive (persistent config present)", Reason: "persistent firewall configuration exists on disk, but no active filtering ruleset is loaded in the running kernel", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: "false", Reason: "no active firewall ruleset is loaded in the running kernel", Confidence: "high"}
			},
		},
		{
			ID: "LASA-NET-002", Version: "2", Domain: "network", Severity: "high",
			Title:        "Host firewall enforces effective default-deny inbound policy (IPv4 and IPv6)",
			Expected:     "firewall.default_input_deny = true (both IPv4 and IPv6 without unconditional broad accept overrides)",
			Explanation:  "Evaluates live kernel base-chain hooks, priorities, rule ordering, nested jump/goto targets, and default policies across IPv4 and IPv6. Rejects default-drop chains undermined by unconditional broad accept rules or unprotected IPv6 ingress.",
			Impact:       "A default-ACCEPT inbound policy, an unconditional broad accept rule, or missing IPv6 filtering exposes listening services.",
			Remediation:  "Enforce default-deny inbound policy for both IPv4 and IPv6 (e.g. 'table inet filter { chain input { type filter hook input priority 0; policy drop; ... } }') and remove broad unconditional accept rules.",
			Verification: "sudo nft list ruleset && sudo ip6tables -S",
			References:   []string{"https://docs.kernel.org/netlink/specs/nftables.html", "https://wiki.nftables.org/"},
			Limitations:  []string{"Requires CAP_NET_ADMIN for live kernel inspection; chains containing unsupported or dynamic set expressions are conservatively evaluated as UNKNOWN rather than assumed secure."},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				deny, ok, o := ctx.obsBool("firewall.default_input_deny")
				if !ok {
					reason := "effective inbound firewall policy could not be established"
					if o.ErrorCode == "PERMISSION_DENIED" {
						reason = "CAP_NET_ADMIN / root privilege is required to evaluate live inbound firewall policy"
					} else if o.Value != "" {
						reason = "effective inbound policy is unknown (" + o.Value + ")"
					}
					return evalOutcome{Status: domain.ControlUnknown, Actual: o.Value, Reason: reason, Confidence: "low"}
				}
				if deny {
					return evalOutcome{Status: domain.ControlPass, Actual: "default-deny (IPv4+IPv6)", Reason: "live kernel ruleset enforces effective default-deny inbound policy for both IPv4 and IPv6", Confidence: "high"}
				}
				v4 := ctx.obsVal("firewall.ipv4.input_posture")
				v6 := ctx.obsVal("firewall.ipv6.input_posture")
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("ipv4=%s ipv6=%s", v4, v6), Reason: "live kernel inbound policy does not enforce effective default-deny across both IPv4 and IPv6", Confidence: "high"}
			},
		},
		{
			ID: "LASA-NET-003", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 packet forwarding disabled (non-router host)",
			Expected:     "net.ipv4.ip_forward = 0",
			Explanation:  "Packet forwarding should be disabled on hosts not acting as routers or container network bridges.",
			Impact:       "Enabled forwarding allows the host to route traffic between network segments.",
			Remediation:  "Set 'net.ipv4.ip_forward = 0' unless the host intentionally routes packets or hosts Docker/Kubernetes bridges.",
			Verification: "sysctl net.ipv4.ip_forward",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalEq("net.ipv4.ip_forward", "0"),
		},
		{
			ID: "LASA-NET-004", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv6 packet forwarding disabled (non-router host)",
			Expected:     "net.ipv6.conf.all.forwarding = 0",
			Explanation:  "Disables IPv6 routing between interfaces on non-router hosts.",
			Impact:       "Unintended IPv6 forwarding can bypass network segmentation.",
			Remediation:  "Set 'net.ipv6.conf.all.forwarding = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv6.conf.all.forwarding",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalEq("net.ipv6.conf.all.forwarding", "0"),
		},
		{
			ID: "LASA-NET-005", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 source-routed packets rejected (all interfaces)",
			Expected:     "net.ipv4.conf.all.accept_source_route = 0",
			Explanation:  "Rejects source-routed packets that allow senders to specify network paths.",
			Impact:       "Source routing can facilitate IP spoofing and routing-policy bypass.",
			Remediation:  "Set 'net.ipv4.conf.all.accept_source_route = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.all.accept_source_route",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.all.accept_source_route", "0"),
		},
		{
			ID: "LASA-NET-006", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 source-routed packets rejected (default interfaces)",
			Expected:     "net.ipv4.conf.default.accept_source_route = 0",
			Explanation:  "Ensures newly created interfaces reject IPv4 source routing.",
			Impact:       "New or dynamic network interfaces may accept spoofed source-routed packets.",
			Remediation:  "Set 'net.ipv4.conf.default.accept_source_route = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.default.accept_source_route",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.default.accept_source_route", "0"),
		},
		{
			ID: "LASA-NET-007", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv6 source-routed packets rejected",
			Expected:     "net.ipv6.conf.all.accept_source_route = 0",
			Explanation:  "Rejects IPv6 source routing headers.",
			Impact:       "IPv6 source routing can be abused to bypass perimeter filters.",
			Remediation:  "Set 'net.ipv6.conf.all.accept_source_route = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv6.conf.all.accept_source_route",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv6.conf.all.accept_source_route", "0"),
		},
		{
			ID: "LASA-NET-008", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 ICMP redirects not accepted (all interfaces)",
			Expected:     "net.ipv4.conf.all.accept_redirects = 0",
			Explanation:  "Prevents attackers on the local network from altering the host routing table via forged ICMP redirect messages.",
			Impact:       "Malicious ICMP redirects can enable on-path traffic interception.",
			Remediation:  "Set 'net.ipv4.conf.all.accept_redirects = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.all.accept_redirects",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.all.accept_redirects", "0"),
		},
		{
			ID: "LASA-NET-009", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 ICMP redirects not accepted (default interfaces)",
			Expected:     "net.ipv4.conf.default.accept_redirects = 0",
			Explanation:  "Ensures newly attached interfaces ignore ICMP redirects.",
			Impact:       "Dynamic interfaces can have routes poisoned by forged ICMP redirects.",
			Remediation:  "Set 'net.ipv4.conf.default.accept_redirects = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.default.accept_redirects",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.default.accept_redirects", "0"),
		},
		{
			ID: "LASA-NET-010", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv6 ICMP redirects not accepted",
			Expected:     "net.ipv6.conf.all.accept_redirects = 0",
			Explanation:  "Prevents forged ICMPv6 redirect messages from modifying IPv6 routes.",
			Impact:       "Allows on-path interception of IPv6 traffic.",
			Remediation:  "Set 'net.ipv6.conf.all.accept_redirects = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv6.conf.all.accept_redirects",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv6.conf.all.accept_redirects", "0"),
		},
		{
			ID: "LASA-NET-011", Version: "1", Domain: "network", Severity: "medium",
			Title:        "IPv4 secure ICMP redirects disabled",
			Expected:     "net.ipv4.conf.all.secure_redirects = 0",
			Explanation:  "Disables accepting ICMP redirects even from listed default gateways.",
			Impact:       "Compromised or spoofed gateway addresses can still inject routes when secure_redirects=1.",
			Remediation:  "Set 'net.ipv4.conf.all.secure_redirects = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.all.secure_redirects",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.all.secure_redirects", "0"),
		},
		{
			ID: "LASA-NET-012", Version: "1", Domain: "network", Severity: "low",
			Title:        "ICMP redirect transmission disabled (non-router host)",
			Expected:     "net.ipv4.conf.all.send_redirects = 0",
			Explanation:  "Non-router hosts should not transmit ICMP redirect messages.",
			Impact:       "Discloses internal routing topology and is unnecessary on end hosts.",
			Remediation:  "Set 'net.ipv4.conf.all.send_redirects = 0' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.all.send_redirects",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.conf.all.send_redirects", "0"),
		},
		{
			ID: "LASA-NET-013", Version: "1", Domain: "network", Severity: "medium",
			Title:        "Reverse path filtering enabled for IPv4 anti-spoofing",
			Expected:     "net.ipv4.conf.all.rp_filter in [1, 2]",
			Explanation:  "Validates that source addresses of incoming packets are routable via the receiving interface.",
			Impact:       "Without rp_filter, the host accepts packets with spoofed source IP addresses.",
			Remediation:  "Set 'net.ipv4.conf.all.rp_filter = 1' (or 2 for asymmetric multi-homed hosts) in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.conf.all.rp_filter",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalOneOf("net.ipv4.conf.all.rp_filter", "1", "2"),
		},
		{
			ID: "LASA-NET-014", Version: "1", Domain: "network", Severity: "medium",
			Title:        "TCP SYN cookies enabled",
			Expected:     "net.ipv4.tcp_syncookies = 1",
			Explanation:  "SYN cookies help protect TCP listeners from SYN-flood queue exhaustion.",
			Impact:       "TCP services are more susceptible to SYN flood denial-of-service attacks.",
			Remediation:  "Set 'net.ipv4.tcp_syncookies = 1' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.tcp_syncookies",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.tcp_syncookies", "1"),
		},
		{
			ID: "LASA-NET-015", Version: "1", Domain: "network", Severity: "low",
			Title:        "Broadcast ICMP echo requests ignored",
			Expected:     "net.ipv4.icmp_echo_ignore_broadcasts = 1",
			Explanation:  "Ignores broadcast ICMP echo requests to avoid Smurf amplification participation.",
			Impact:       "Host can be abused in ICMP broadcast amplification attacks.",
			Remediation:  "Set 'net.ipv4.icmp_echo_ignore_broadcasts = 1' in /etc/sysctl.d/99-lasa-hardening.conf.",
			Verification: "sysctl net.ipv4.icmp_echo_ignore_broadcasts",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
		},
		{
			ID: "LASA-NET-016", Version: "1", Domain: "network", Severity: "low",
			Title:        "Bogus ICMP error responses ignored and martian packets logged",
			Expected:     "net.ipv4.icmp_ignore_bogus_error_responses = 1",
			Explanation:  "Prevents log flooding from malformed ICMP error frames.",
			Impact:       "Malformed ICMP errors can fill system logs.",
			Remediation:  "Set 'net.ipv4.icmp_ignore_bogus_error_responses = 1' and 'net.ipv4.conf.all.log_martians = 1'.",
			Verification: "sysctl net.ipv4.icmp_ignore_bogus_error_responses net.ipv4.conf.all.log_martians",
			References:   []string{"https://docs.kernel.org/networking/ip-sysctl.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalEq("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
		},
		{
			ID: "LASA-NET-017", Version: "1", Domain: "network", Severity: "medium",
			Title:        "Live kernel firewall state matches persistent configuration (no policy drift)",
			Expected:     "firewall.drift_count = 0",
			Explanation:  "Compares the live kernel firewall ruleset against persistent firewall configuration (/etc/nftables.conf, UFW, firewalld, saved iptables rules) and checks IPv4/IPv6 policy consistency.",
			Impact:       "Unapplied persistent rules leave the running host unprotected, while ephemeral runtime-only rules are lost on reboot.",
			Remediation:  "Synchronize live kernel rules with persistent firewall configuration and ensure both IPv4 and IPv6 inbound policies align.",
			Verification: "sudo nft list ruleset && sudo ufw status verbose",
			References:   []string{"https://docs.kernel.org/netlink/specs/nftables.html"},
			Limitations:  []string{"Requires CAP_NET_ADMIN for live kernel comparison."},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				n, ok, o := ctx.obsInt("firewall.drift_count")
				if !ok {
					return evalOutcome{Status: domain.ControlUnknown, Actual: o.Value, Reason: "live kernel firewall inspection is required to evaluate runtime vs persistent drift", Confidence: "low"}
				}
				if n == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "0 drift items", Reason: "no semantic drift detected between live kernel firewall policy and persistent configuration", Confidence: "high"}
				}
				detail := ctx.obsVal("firewall.drift_detail")
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d drift item(s)", n), Reason: "semantic drift between live kernel firewall state and persistent configuration: " + detail, Confidence: "high"}
			},
		},
		{
			ID: "LASA-NET-018", Version: "1", Domain: "network", Severity: "high",
			Title:        "No non-loopback network listeners are broadly allowed by local firewall rules",
			Expected:     "firewall.listeners_allowed_count = 0",
			Explanation:  "Correlates observed non-loopback TCP/UDP listening sockets against live kernel firewall input rules. Distinguishes locally bound sockets, blocked listeners, conditionally reachable listeners (source/interface-scoped), and broadly allowed listeners.",
			Impact:       "Listening services allowed without source or interface restrictions are exposed across attached networks unless blocked upstream.",
			Remediation:  "Bind internal services to loopback (127.0.0.1 / ::1) or restrict firewall ingress rules by trusted source subnet and interface.",
			Verification: "ss -tulnp && sudo nft list ruleset",
			References:   []string{"https://docs.kernel.org/netlink/specs/nftables.html"},
			Limitations:  []string{"Local firewall correlation does not confirm external Internet reachability (which also depends on upstream routing and cloud security groups)."},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				n, ok, o := ctx.obsInt("firewall.listeners_allowed_count")
				if !ok {
					return evalOutcome{Status: domain.ControlUnknown, Actual: o.Value, Reason: "live firewall and socket correlation could not be completed", Confidence: "low"}
				}
				if n == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "0 broadly allowed listeners", Reason: "no non-loopback listening sockets are broadly permitted by local firewall rules", Confidence: "high"}
				}
				detail := ctx.obsVal("firewall.listeners_allowed_detail")
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d broadly allowed listener(s)", n), Reason: "non-loopback listening service(s) permitted by observed local firewall policy: " + detail, Confidence: "high"}
			},
		},

		// =====================================================================
		// 3. AUTHENTICATION & USER ACCOUNTS (12 controls)
		// =====================================================================
		{
			ID: "LASA-AUTH-001", Version: "1", Domain: "auth", Severity: "critical",
			Title:        "No non-root accounts share UID 0",
			Expected:     "auth.uid0_extra_accounts = 0",
			Explanation:  "Any account in /etc/passwd with UID 0 possesses full superuser privileges.",
			Impact:       "Unexpected UID 0 accounts provide hidden or unmonitored root access.",
			Remediation:  "Audit /etc/passwd for UID 0 accounts other than 'root' and remove or reassign them.",
			Verification: "awk -F: '($3 == 0) { print $1 }' /etc/passwd",
			References:   []string{"https://man7.org/linux/man-pages/man5/passwd.5.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.uid0_extra_accounts"),
		},
		{
			ID: "LASA-AUTH-002", Version: "1", Domain: "auth", Severity: "critical",
			Title:        "No accounts have empty passwords in /etc/shadow",
			Expected:     "auth.shadow_empty_passwords = 0",
			Explanation:  "Checks in-memory whether any active /etc/shadow entry has an empty password hash field without storing or exporting hashes.",
			Impact:       "Accounts with empty passwords allow passwordless login.",
			Remediation:  "Lock unused accounts with 'sudo passwd -l <user>' or assign strong passwords.",
			Verification: "sudo awk -F: '($2 == \"\") { print $1 }' /etc/shadow",
			References:   []string{"https://man7.org/linux/man-pages/man5/shadow.5.html"},
			Limitations:  []string{"Requires root/shadow read permissions; returns UNKNOWN when run unprivileged."},
			MandatoryIn:  hostBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.shadow_empty_passwords"),
		},
		{
			ID: "LASA-AUTH-003", Version: "1", Domain: "auth", Severity: "high",
			Title:        "No accounts have empty password fields in /etc/passwd",
			Expected:     "auth.passwd_empty_field_accounts = 0",
			Explanation:  "All accounts in /etc/passwd must use shadowed passwords ('x') rather than empty password fields.",
			Impact:       "An empty second field in /etc/passwd can permit unauthenticated login.",
			Remediation:  "Run 'sudo pwconv' to enforce shadowed password entries.",
			Verification: "awk -F: '($2 == \"\") { print $1 }' /etc/passwd",
			References:   []string{"https://man7.org/linux/man-pages/man5/passwd.5.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.passwd_empty_field_accounts"),
		},
		{
			ID: "LASA-AUTH-004", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "No duplicate UIDs in /etc/passwd",
			Expected:     "auth.duplicate_uids = 0",
			Explanation:  "Duplicate UIDs cause shared file ownership and ambiguous audit trails.",
			Impact:       "Multiple usernames share identical kernel identity and access rights.",
			Remediation:  "Assign unique UIDs to each user in /etc/passwd.",
			Verification: "cut -d: -f3 /etc/passwd | sort | uniq -d",
			References:   []string{"https://man7.org/linux/man-pages/man5/passwd.5.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.duplicate_uids"),
		},
		{
			ID: "LASA-AUTH-005", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "No duplicate GIDs in /etc/group",
			Expected:     "auth.duplicate_gids = 0",
			Explanation:  "Duplicate GIDs grant unintended group file permissions across distinct group names.",
			Impact:       "Confuses access control and group-based authorization.",
			Remediation:  "Assign unique GIDs in /etc/group.",
			Verification: "cut -d: -f3 /etc/group | sort | uniq -d",
			References:   []string{"https://man7.org/linux/man-pages/man5/group.5.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.duplicate_gids"),
		},
		{
			ID: "LASA-AUTH-006", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "System accounts do not have interactive login shells",
			Expected:     "auth.system_accounts_interactive_shell = 0",
			Explanation:  "Non-root system accounts (UID < 1000) should use /usr/sbin/nologin or /bin/false.",
			Impact:       "Compromised service accounts with interactive shells make lateral movement easier.",
			Remediation:  "Set non-interactive shell for service accounts: 'sudo usermod -s /usr/sbin/nologin <account>'.",
			Verification: "awk -F: '($3 > 0 && $3 < 1000 && $7 !~ /(nologin|false|sync|shutdown|halt)$/) { print $1\":\"$7 }' /etc/passwd",
			References:   []string{"https://man7.org/linux/man-pages/man5/passwd.5.html"},
			MandatoryIn:  hostBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.system_accounts_interactive_shell"),
		},
		{
			ID: "LASA-AUTH-007", Version: "1", Domain: "auth", Severity: "high",
			Title:        "Account database files (/etc/passwd, group, shadow, gshadow) have safe permissions",
			Expected:     "auth.account_db_unsafe_perms = 0",
			Explanation:  "Ensures /etc/passwd and /etc/group are root-owned and not group/world-writable, and /etc/shadow and /etc/gshadow are not world-readable or writable.",
			Impact:       "Weak permissions on account databases allow credential disclosure or privilege escalation.",
			Remediation:  "Verify ownership (root:root or root:shadow) and modes (0644 for passwd/group, 0640/0000 for shadow/gshadow).",
			Verification: "stat -c '%a %U:%G %n' /etc/passwd /etc/group /etc/shadow /etc/gshadow",
			References:   []string{"https://man7.org/linux/man-pages/man5/shadow.5.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("auth.account_db_unsafe_perms"),
		},
		{
			ID: "LASA-AUTH-008", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "Interactive user home directories have safe ownership and permissions",
			Expected:     "auth.unsafe_home_dirs = 0",
			Explanation:  "Checks that interactive user home directories are owned by the user and are not group/world-writable or world-readable (mode <= 0750).",
			Impact:       "Permissive home directories expose SSH keys, shell configs, and credentials to other local users.",
			Remediation:  "Restrict home directory permissions: 'chmod 0750 /home/<user>' and verify ownership.",
			Verification: "stat -c '%a %U:%G %n' /home/*",
			References:   []string{"https://wiki.debian.org/Permissions"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalZero("auth.unsafe_home_dirs"),
		},
		{
			ID: "LASA-AUTH-009", Version: "1", Domain: "auth", Severity: "high",
			Title:        "PAM configuration does not permit null passwords (nullok)",
			Expected:     "auth.pam_nullok = false",
			Explanation:  "Checks /etc/pam.d/* for 'nullok' flags that permit empty passwords during authentication.",
			Impact:       "Accounts with unset passwords can authenticate without credentials.",
			Remediation:  "Remove 'nullok' from PAM authentication modules under /etc/pam.d/.",
			Verification: "grep -rn 'nullok' /etc/pam.d/",
			References:   []string{"https://man7.org/linux/man-pages/man8/pam_unix.8.html"},
			MandatoryIn:  hostBaselines, Applicable: appNotContainer,
			Evaluate: evalBoolIs("auth.pam_nullok", false),
		},
		{
			ID: "LASA-AUTH-010", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "PAM password quality enforcement configured (pwquality/cracklib)",
			Expected:     "auth.pam_pwquality = true",
			Explanation:  "Verifies password complexity enforcement is configured in PAM.",
			Impact:       "Weak local passwords are vulnerable to offline or online brute-force attacks.",
			Remediation:  "Install and enable pam_pwquality (e.g. libpam-pwquality) with minlen >= 14.",
			Verification: "grep -rn 'pam_pwquality' /etc/pam.d/",
			References:   []string{"https://man7.org/linux/man-pages/man8/pam_pwquality.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalBoolIs("auth.pam_pwquality", true),
		},
		{
			ID: "LASA-AUTH-011", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "PAM authentication lockout configured (pam_faillock)",
			Expected:     "auth.pam_faillock = true",
			Explanation:  "Verifies account lockout protection against repeated failed authentication attempts.",
			Impact:       "Unlimited password attempts facilitate local and remote password guessing.",
			Remediation:  "Configure pam_faillock in /etc/pam.d/ and /etc/security/faillock.conf.",
			Verification: "grep -rn 'pam_faillock' /etc/pam.d/",
			References:   []string{"https://man7.org/linux/man-pages/man8/pam_faillock.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalBoolIs("auth.pam_faillock", true),
		},
		{
			ID: "LASA-AUTH-012", Version: "1", Domain: "auth", Severity: "low",
			Title:        "Default user creation umask is 027 or stricter",
			Expected:     "auth.umask in [027, 0027, 077, 0077]",
			Explanation:  "Checks UMASK in /etc/login.defs to avoid world-readable newly created files.",
			Impact:       "Permissive umask (022) makes newly created user files readable by all local accounts.",
			Remediation:  "Set 'UMASK 027' in /etc/login.defs.",
			Verification: "grep -E '^UMASK' /etc/login.defs",
			References:   []string{"https://man7.org/linux/man-pages/man5/login.defs.5.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalOneOf("auth.umask", "027", "0027", "077", "0077"),
		},

		// =====================================================================
		// 4. SSH SERVER SECURITY (16 controls)
		// =====================================================================
		{
			ID: "LASA-SSH-001", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "SSH direct root login disabled",
			Expected:     "ssh.permit_root_login = no",
			Explanation:  "Evaluates effective sshd_config (including Include files) for PermitRootLogin.",
			Impact:       "Allowing direct root SSH login enables brute-force targeting of root and eliminates per-operator accountability.",
			Remediation:  "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd.",
			Verification: "sudo sshd -T | grep -i '^permitrootlogin'",
			References:   []string{"https://man.openbsd.org/sshd_config#PermitRootLogin"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.permit_root_login", "no"),
		},
		{
			ID: "LASA-SSH-002", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "SSH password authentication disabled",
			Expected:     "ssh.password_authentication = no",
			Explanation:  "Enforces cryptographic key-based authentication over password login.",
			Impact:       "Password-authenticated SSH is exposed to credential stuffing and brute-force attacks.",
			Remediation:  "Configure SSH keys and set 'PasswordAuthentication no' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^passwordauthentication'",
			References:   []string{"https://man.openbsd.org/sshd_config#PasswordAuthentication"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.password_authentication", "no"),
		},
		{
			ID: "LASA-SSH-003", Version: "1", Domain: "ssh", Severity: "critical",
			Title:        "SSH empty password authentication disabled",
			Expected:     "ssh.permit_empty_passwords = no",
			Explanation:  "Ensures sshd rejects accounts with empty passwords.",
			Impact:       "Empty password login allows unauthenticated remote access.",
			Remediation:  "Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.",
			Verification: "sudo sshd -T | grep -i '^permitemptypasswords'",
			References:   []string{"https://man.openbsd.org/sshd_config#PermitEmptyPasswords"},
			MandatoryIn:  allBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.permit_empty_passwords", "no"),
		},
		{
			ID: "LASA-SSH-004", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH public key authentication enabled",
			Expected:     "ssh.pubkey_authentication = yes",
			Explanation:  "Ensures SSH public key authentication is available.",
			Impact:       "Disabling public key auth forces weaker authentication mechanisms.",
			Remediation:  "Set 'PubkeyAuthentication yes' in /etc/ssh/sshd_config.",
			Verification: "sudo sshd -T | grep -i '^pubkeyauthentication'",
			References:   []string{"https://man.openbsd.org/sshd_config#PubkeyAuthentication"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.pubkey_authentication", "yes"),
		},
		{
			ID: "LASA-SSH-005", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH MaxAuthTries limited to 4 or fewer",
			Expected:     "ssh.max_auth_tries <= 4",
			Explanation:  "Limits authentication attempts per SSH connection.",
			Impact:       "Higher retry limits speed up remote credential guessing per connection.",
			Remediation:  "Set 'MaxAuthTries 4' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^maxauthtries'",
			References:   []string{"https://man.openbsd.org/sshd_config#MaxAuthTries"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalIntMax("ssh.max_auth_tries", 4),
		},
		{
			ID: "LASA-SSH-006", Version: "1", Domain: "ssh", Severity: "low",
			Title:        "SSH LoginGraceTime limited to 60 seconds or less",
			Expected:     "ssh.login_grace_time in 1..60",
			Explanation:  "Disconnects unauthenticated SSH sessions promptly to reduce connection-slot exhaustion.",
			Impact:       "Long grace times allow slow unauthenticated connections to exhaust sshd slots.",
			Remediation:  "Set 'LoginGraceTime 60' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^logingracetime'",
			References:   []string{"https://man.openbsd.org/sshd_config#LoginGraceTime"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: evalIntRange("ssh.login_grace_time", 1, 60),
		},
		{
			ID: "LASA-SSH-007", Version: "1", Domain: "ssh", Severity: "low",
			Title:        "SSH idle session timeout configured",
			Expected:     "ssh.client_alive_interval in 1..900",
			Explanation:  "Configures ClientAliveInterval so abandoned SSH sessions terminate automatically.",
			Impact:       "Unattended open SSH sessions increase session hijacking risk.",
			Remediation:  "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 2' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -iE '^clientalive'",
			References:   []string{"https://man.openbsd.org/sshd_config#ClientAliveInterval"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: evalIntRange("ssh.client_alive_interval", 1, 900),
		},
		{
			ID: "LASA-SSH-008", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH X11 forwarding disabled",
			Expected:     "ssh.x11_forwarding = no",
			Explanation:  "Disables X11 display forwarding over SSH sessions.",
			Impact:       "X11 forwarding exposes client display servers to compromised remote hosts.",
			Remediation:  "Set 'X11Forwarding no' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^x11forwarding'",
			References:   []string{"https://man.openbsd.org/sshd_config#X11Forwarding"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.x11_forwarding", "no"),
		},
		{
			ID: "LASA-SSH-009", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH agent forwarding disabled",
			Expected:     "ssh.allow_agent_forwarding = no",
			Explanation:  "Prevents forwarding local SSH agent sockets onto remote hosts.",
			Impact:       "Root on a compromised host can hijack forwarded SSH agent sockets to pivot.",
			Remediation:  "Set 'AllowAgentForwarding no' in /etc/ssh/sshd_config.d/99-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^allowagentforwarding'",
			References:   []string{"https://man.openbsd.org/sshd_config#AllowAgentForwarding"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.allow_agent_forwarding", "no"),
		},
		{
			ID: "LASA-SSH-010", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH TCP port forwarding disabled",
			Expected:     "ssh.allow_tcp_forwarding = no",
			Explanation:  "Disables SSH port tunneling where not required.",
			Impact:       "Permits SSH to be used for bypassing firewall segmentation.",
			Remediation:  "Set 'AllowTcpForwarding no' unless tunneling is explicitly required.",
			Verification: "sudo sshd -T | grep -i '^allowtcpforwarding'",
			References:   []string{"https://man.openbsd.org/sshd_config#AllowTcpForwarding"},
			MandatoryIn:  hardenedOnly, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.allow_tcp_forwarding", "no"),
		},
		{
			ID: "LASA-SSH-011", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH user environment overrides disabled",
			Expected:     "ssh.permit_user_environment = no",
			Explanation:  "Blocks users from setting LD_PRELOAD or PATH via ~/.ssh/environment.",
			Impact:       "Allows bypassing forced commands or restricted login shells.",
			Remediation:  "Set 'PermitUserEnvironment no' in /etc/ssh/sshd_config.",
			Verification: "sudo sshd -T | grep -i '^permituserenvironment'",
			References:   []string{"https://man.openbsd.org/sshd_config#PermitUserEnvironment"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.permit_user_environment", "no"),
		},
		{
			ID: "LASA-SSH-012", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH host-based authentication disabled",
			Expected:     "ssh.hostbased_authentication = no",
			Explanation:  "Disables legacy .rhosts / host-based trust authentication.",
			Impact:       "Trusting client hostnames weakens authentication boundaries.",
			Remediation:  "Set 'HostbasedAuthentication no' and 'IgnoreRhosts yes' in /etc/ssh/sshd_config.",
			Verification: "sudo sshd -T | grep -i '^hostbasedauthentication'",
			References:   []string{"https://man.openbsd.org/sshd_config#HostbasedAuthentication"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.hostbased_authentication", "no"),
		},
		{
			ID: "LASA-SSH-013", Version: "2", Domain: "ssh", Severity: "high",
			Title:        "SSH strict file permission checks enabled (StrictModes)",
			Expected:     "ssh.strict_modes = yes",
			Explanation:  "Ensures sshd rejects world/group-writable ~/.ssh directories and authorized_keys files.",
			Impact:       "Allows other local users to inject SSH keys into a victim's account.",
			Remediation:  "Set 'StrictModes yes' in /etc/ssh/sshd_config.",
			Verification: "sudo sshd -T | grep -i '^strictmodes'",
			References:   []string{"https://man.openbsd.org/sshd_config#StrictModes"},
			MandatoryIn:  allBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.strict_modes", "yes"),
		},
		{
			ID: "LASA-SSH-014", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "SSH access restricted to explicit users or groups",
			Expected:     "ssh.access_restricted = true",
			Explanation:  "Checks for AllowUsers, AllowGroups, DenyUsers, or DenyGroups in effective sshd configuration.",
			Impact:       "Any local account with a valid shell may attempt SSH login.",
			Remediation:  "Restrict SSH login with 'AllowGroups ssh-users' or 'AllowUsers <ops>'.",
			Verification: "sudo sshd -T | grep -iE '^(allow|deny)(users|groups)'",
			References:   []string{"https://man.openbsd.org/sshd_config#AllowGroups"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: evalBoolIs("ssh.access_restricted", true),
		},
		{
			ID: "LASA-SSH-015", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "No deprecated or weak SSH cryptographic algorithms configured",
			Expected:     "ssh.weak_crypto_count = 0",
			Explanation:  "Detects weak ciphers (CBC, arcfour, 3des), SHA-1/MD5 MACs, or weak KEX (diffie-hellman-group1-sha1) explicitly configured in sshd_config.",
			Impact:       "Weak SSH algorithms expose sessions to downgrade or cryptographic attacks.",
			Remediation:  "Remove legacy ciphers, MACs, and KEX algorithms; use modern AEAD ciphers (chacha20-poly1305, aes256-gcm).",
			Verification: "sudo sshd -T | grep -iE '^(ciphers|macs|kexalgorithms)'",
			References:   []string{"https://man.openbsd.org/sshd_config#Ciphers"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalZero("ssh.weak_crypto_count"),
		},
		{
			ID: "LASA-SSH-016", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "SSH configuration and private host keys have strict permissions",
			Expected:     "ssh.unsafe_file_perms = 0",
			Explanation:  "Audits ownership and permissions on /etc/ssh/sshd_config and /etc/ssh/ssh_host_*_key (metadata only; private keys are never read).",
			Impact:       "Readable private host keys enable SSH server impersonation; writable sshd_config enables privilege escalation.",
			Remediation:  "Set 'chmod 0600 /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key' and 'chown root:root'.",
			Verification: "stat -c '%a %U:%G %n' /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key",
			References:   []string{"https://man.openbsd.org/sshd.8"},
			MandatoryIn:  hostBaselines, Applicable: appSSHInstalled,
			Evaluate: evalZero("ssh.unsafe_file_perms"),
		},

		// =====================================================================
		// 5. SUDO & PRIVILEGE CONFIGURATION (8 controls)
		// =====================================================================
		{
			ID: "LASA-SUDO-001", Version: "1", Domain: "sudo", Severity: "critical",
			Title:        "Sudoers files have safe ownership and permissions",
			Expected:     "sudo.unsafe_file_perms = 0",
			Explanation:  "Checks /etc/sudoers and /etc/sudoers.d/* for root ownership and non-world/group-writable permissions.",
			Impact:       "Writable sudoers files grant trivial local root escalation.",
			Remediation:  "Ensure /etc/sudoers and /etc/sudoers.d/* are owned by root:root with mode 0440.",
			Verification: "stat -c '%a %U:%G %n' /etc/sudoers /etc/sudoers.d/*",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  allBaselines, Applicable: appSudoInstalled,
			Evaluate: evalZero("sudo.unsafe_file_perms"),
		},
		{
			ID: "LASA-SUDO-002", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "No unrestricted NOPASSWD: ALL rules in sudoers",
			Expected:     "sudo.nopasswd_all = 0",
			Explanation:  "Detects passwordless full-root sudo grants across /etc/sudoers and included files.",
			Impact:       "Any code execution as a user with NOPASSWD: ALL immediately escalates to root without re-authentication.",
			Remediation:  "Require password authentication for full sudo grants or scope NOPASSWD strictly to specific non-interactive commands.",
			Verification: "sudo grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			Limitations:  []string{"Requires read access to /etc/sudoers; reports UNKNOWN when run unprivileged."},
			MandatoryIn:  serverHardened, Applicable: appSudoInstalled,
			Evaluate: evalZero("sudo.nopasswd_all"),
		},
		{
			ID: "LASA-SUDO-003", Version: "1", Domain: "sudo", Severity: "critical",
			Title:        "Sudo global authentication is not disabled (!authenticate)",
			Expected:     "sudo.no_authenticate = false",
			Explanation:  "Checks that Defaults !authenticate is not enabled globally.",
			Impact:       "Disables authentication for all sudo rules.",
			Remediation:  "Remove '!authenticate' from /etc/sudoers and /etc/sudoers.d/* using visudo.",
			Verification: "sudo grep -rn '!authenticate' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  hostBaselines, Applicable: appSudoInstalled,
			Evaluate: evalBoolIs("sudo.no_authenticate", false),
		},
		{
			ID: "LASA-SUDO-004", Version: "1", Domain: "sudo", Severity: "medium",
			Title:        "Sudo executes commands in a pseudo-terminal (use_pty)",
			Expected:     "sudo.use_pty = true",
			Explanation:  "Running sudo in a dedicated PTY mitigates TIOCSTI terminal keystroke injection attacks.",
			Impact:       "A background child process could inject keystrokes back into the calling interactive terminal.",
			Remediation:  "Add 'Defaults use_pty' via 'sudo visudo'.",
			Verification: "sudo sudo -V | grep -i pty",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  serverHardened, Applicable: appSudoInstalled,
			Evaluate: evalBoolIs("sudo.use_pty", true),
		},
		{
			ID: "LASA-SUDO-005", Version: "1", Domain: "sudo", Severity: "medium",
			Title:        "Sudo configures a dedicated audit log file",
			Expected:     "sudo.logfile = true",
			Explanation:  "Ensures Defaults logfile is configured for durable privilege-escalation audit logs.",
			Impact:       "Sudo activity may only exist in ephemeral logs.",
			Remediation:  "Add 'Defaults logfile=\"/var/log/sudo.log\"' via 'sudo visudo'.",
			Verification: "sudo grep -rn 'logfile' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  serverHardened, Applicable: appSudoInstalled,
			Evaluate: evalBoolIs("sudo.logfile", true),
		},
		{
			ID: "LASA-SUDO-006", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "Sudo resets caller environment (env_reset)",
			Expected:     "sudo.env_reset = true",
			Explanation:  "Ensures sudo strips untrusted caller environment variables before running privileged commands.",
			Impact:       "Untrusted caller environment variables can alter dynamic linker or scripting runtime behavior.",
			Remediation:  "Ensure 'Defaults env_reset' is set in /etc/sudoers.",
			Verification: "sudo grep -rn 'env_reset' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  hostBaselines, Applicable: appSudoInstalled,
			Evaluate: evalBoolIs("sudo.env_reset", true),
		},
		{
			ID: "LASA-SUDO-007", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "Sudo does not preserve dangerous environment variables",
			Expected:     "sudo.unsafe_env_keep = 0",
			Explanation:  "Detects LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH, PERL5LIB, or BASH_ENV in Defaults env_keep.",
			Impact:       "Preserving loader or interpreter search variables allows arbitrary code execution as root.",
			Remediation:  "Remove loader and interpreter variables from env_keep via visudo.",
			Verification: "sudo grep -rn 'env_keep' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  hostBaselines, Applicable: appSudoInstalled,
			Evaluate: evalZero("sudo.unsafe_env_keep"),
		},
		{
			ID: "LASA-SUDO-008", Version: "1", Domain: "sudo", Severity: "medium",
			Title:        "Sudo enforces a trusted secure_path",
			Expected:     "sudo.secure_path = true",
			Explanation:  "Prevents sudo from resolving commands using caller-controlled PATH entries.",
			Impact:       "Attacker-controlled directories in PATH could hijack privileged binary lookups.",
			Remediation:  "Set 'Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"' via visudo.",
			Verification: "sudo grep -rn 'secure_path' /etc/sudoers /etc/sudoers.d/",
			References:   []string{"https://www.sudo.ws/docs/man/sudoers.man/"},
			MandatoryIn:  hostBaselines, Applicable: appSudoInstalled,
			Evaluate: evalBoolIs("sudo.secure_path", true),
		},

		// =====================================================================
		// 6. FILESYSTEM SECURITY (6 controls)
		// =====================================================================
		{
			ID: "LASA-FS-001", Version: "1", Domain: "filesystem", Severity: "high",
			Title:        "World-writable temporary directories have sticky bit set",
			Expected:     "fs.tmp_missing_sticky = 0",
			Explanation:  "Verifies /tmp, /var/tmp, and /dev/shm enforce the sticky bit (01777) when world-writable.",
			Impact:       "Without the sticky bit, unprivileged users can delete or replace other users' files in temporary directories.",
			Remediation:  "Set the sticky bit: 'sudo chmod 1777 /tmp /var/tmp /dev/shm'.",
			Verification: "stat -c '%a %n' /tmp /var/tmp /dev/shm",
			References:   []string{"https://man7.org/linux/man-pages/man1/chmod.1.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("fs.tmp_missing_sticky"),
		},
		{
			ID: "LASA-FS-002", Version: "1", Domain: "filesystem", Severity: "high",
			Title:        "No world-writable sensitive system or configuration files",
			Expected:     "fs.writable_sensitive_count = 0",
			Explanation:  "Checks scanned security-sensitive system directories for world-writable files.",
			Impact:       "World-writable config, service, or executable files permit trivial privilege escalation or tampering.",
			Remediation:  "Remove world-write permission ('chmod o-w <path>') on affected files and verify ownership.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://wiki.debian.org/Permissions"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("fs.writable_sensitive_count"),
		},
		{
			ID: "LASA-FS-003", Version: "1", Domain: "filesystem", Severity: "medium",
			Title:        "No unexpected SUID binaries outside standard allowlisted utilities",
			Expected:     "fs.unexpected_suid_count = 0",
			Explanation:  "Identifies SUID executables in scanned roots that are not part of standard Linux utilities.",
			Impact:       "Unexpected SUID binaries expand local privilege escalation attack surface.",
			Remediation:  "Audit listed SUID executables and remove unnecessary SUID bits with 'sudo chmod u-s <path>'.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://man7.org/linux/man-pages/man2/execve.2.html"},
			MandatoryIn:  serverHardened, Applicable: appAlways,
			Evaluate: evalZero("fs.unexpected_suid_count"),
		},
		{
			ID: "LASA-FS-004", Version: "1", Domain: "filesystem", Severity: "high",
			Title:        "No writable executable paths on privileged or system search directories",
			Expected:     "0 writable search-path directories or SUID binaries",
			Explanation:  "Evaluates collected file metadata for world/group-writable system PATH directories (/usr/bin, /usr/sbin, /usr/local/bin) or writable SUID files.",
			Impact:       "Allows unprivileged users to plant trojanized binaries executed by administrators or services.",
			Remediation:  "Ensure system binary directories are owned by root:root and mode 0755.",
			Verification: "stat -c '%a %U:%G %n' /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin",
			References:   []string{"https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				ctx.inventory("files")
				if len(ctx.Snapshot.Files) == 0 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "0 files scanned", Reason: "filesystem collector recorded no files", Confidence: "low"}
				}
				var bad []string
				searchDirsSeen := 0
				for _, f := range ctx.Snapshot.Files {
					isSearch := f.Path == "/usr/bin" || f.Path == "/usr/sbin" || f.Path == "/usr/local/bin" || f.Path == "/usr/local/sbin"
					if isSearch {
						searchDirsSeen++
					}
					isSUID := f.Mode&0o4000 != 0
					if (isSearch || isSUID) && (f.Mode&0o022 != 0 || (f.UID != 0 && isSearch)) {
						bad = append(bad, f.Path)
					}
				}
				if len(bad) > 0 {
					return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d unsafe path(s)", len(bad)), Reason: "writable search path or SUID binary detected", Confidence: "high", Affected: bad}
				}
				if searchDirsSeen == 0 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "0 search-path directories inspected", Reason: "no standard system search-path directories (/usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin) were collected", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "0 unsafe paths", Reason: "all inspected search paths and SUID binaries have safe write permissions", Confidence: "high"}
			},
		},
		{
			ID: "LASA-FS-005", Version: "1", Domain: "filesystem", Severity: "high",
			Title:        "No dangerous ambient/file capabilities on non-root-safe binaries",
			Expected:     "0 unexpected CAP_SYS_ADMIN / CAP_SETUID / CAP_DAC_OVERRIDE file capabilities",
			Explanation:  "Checks collected file capabilities for powerful Linux capabilities that grant effective root privileges.",
			Impact:       "File capabilities such as cap_setuid or cap_sys_admin on general binaries enable local root escalation.",
			Remediation:  "Audit capabilities with getcap and strip unnecessary capabilities with 'sudo setcap -r <file>'.",
			Verification: "getcap -r /usr/bin /usr/sbin /usr/local/bin 2>/dev/null",
			References:   []string{"https://man7.org/linux/man-pages/man7/capabilities.7.html"},
			MandatoryIn:  hostBaselines, Applicable: appAlways,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				ctx.inventory("files")
				if len(ctx.Snapshot.Files) == 0 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "0 files scanned", Reason: "filesystem collector recorded no files", Confidence: "low"}
				}
				var risky []string
				for _, f := range ctx.Snapshot.Files {
					if f.Capabilities == "" {
						continue
					}
					low := strings.ToLower(f.Capabilities)
					if strings.Contains(low, "sys_admin") || strings.Contains(low, "setuid") || strings.Contains(low, "dac_override") || strings.Contains(low, "sys_ptrace") {
						risky = append(risky, f.Path+":"+f.Capabilities)
					}
				}
				if len(risky) == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "0 high-risk file capabilities", Reason: "no dangerous file capabilities observed in scanned roots", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d risky file capability(ies)", len(risky)), Reason: "high-privilege file capabilities detected", Confidence: "high", Affected: risky}
			},
		},
		{
			ID: "LASA-FS-006", Version: "1", Domain: "filesystem", Severity: "medium",
			Title:        "Runtime sockets are not world-writable unless intentionally public",
			Expected:     "0 world-writable privileged control sockets (docker.sock, containerd.sock)",
			Explanation:  "Detects overly permissive container runtime or control sockets.",
			Impact:       "World-writable runtime control sockets allow any local user to spawn privileged containers and escalate to host root.",
			Remediation:  "Restrict control socket ownership to root:<trusted-group> with mode 0660.",
			Verification: "stat -c '%a %U:%G %n' /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null",
			References:   []string{"https://docs.docker.com/engine/security/"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				ctx.inventory("files")
				if len(ctx.Snapshot.Files) == 0 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "0 files scanned", Reason: "filesystem collector recorded no files", Confidence: "low"}
				}
				var bad []string
				for _, f := range ctx.Snapshot.Files {
					if f.Kind == "socket" && f.Mode&0o002 != 0 && (strings.Contains(f.Path, "docker") || strings.Contains(f.Path, "containerd") || strings.Contains(f.Path, "crio") || strings.Contains(f.Path, "podman")) {
						bad = append(bad, f.Path)
					}
				}
				if len(bad) == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "0 world-writable runtime sockets", Reason: "no world-writable container runtime sockets observed", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d world-writable socket(s)", len(bad)), Reason: "world-writable container runtime control socket detected", Confidence: "high", Affected: bad}
			},
		},

		// =====================================================================
		// 7. MOUNT & STORAGE SECURITY (7 controls)
		// =====================================================================
		{
			ID: "LASA-MNT-001", Version: "1", Domain: "storage", Severity: "medium",
			Title:        "/tmp is mounted on a separate filesystem with nodev and nosuid",
			Expected:     "mount.tmp.separate=1, nodev=1, nosuid=1",
			Explanation:  "Isolating /tmp prevents disk exhaustion of / and blocks SUID/device files placed in temporary storage.",
			Impact:       "Attackers can stage SUID binaries or fill the root filesystem via /tmp.",
			Remediation:  "Configure a dedicated tmpfs or partition for /tmp with options nodev,nosuid,noexec in /etc/fstab.",
			Verification: "findmnt -no TARGET,OPTIONS /tmp",
			References:   []string{"https://man7.org/linux/man-pages/man8/mount.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				sep, okSep, _ := ctx.obsBool("mount.tmp.separate")
				nd, okNd, _ := ctx.obsBool("mount.tmp.nodev")
				ns, okNs, _ := ctx.obsBool("mount.tmp.nosuid")
				if !okSep || !okNd || !okNs {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/proc/mounts data unavailable", Confidence: "low"}
				}
				if sep && nd && ns {
					return evalOutcome{Status: domain.ControlPass, Actual: "separate,nodev,nosuid", Reason: "/tmp is mounted separately with nodev,nosuid", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("separate=%t nodev=%t nosuid=%t", sep, nd, ns), Reason: "/tmp lacks separate mount or nodev/nosuid options", Confidence: "high"}
			},
		},
		{
			ID: "LASA-MNT-002", Version: "1", Domain: "storage", Severity: "low",
			Title:        "/tmp is mounted with noexec",
			Expected:     "mount.tmp.noexec = 1",
			Explanation:  "Blocks direct execution of binaries staged in /tmp.",
			Impact:       "Payloads written to /tmp can be executed directly.",
			Remediation:  "Add 'noexec' to the /tmp mount entry in /etc/fstab and remount.",
			Verification: "findmnt -no OPTIONS /tmp",
			References:   []string{"https://man7.org/linux/man-pages/man8/mount.8.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("mount.tmp.noexec", true),
		},
		{
			ID: "LASA-MNT-003", Version: "1", Domain: "storage", Severity: "medium",
			Title:        "/dev/shm is mounted with nodev, nosuid, and noexec",
			Expected:     "mount.dev_shm.nodev=1, nosuid=1, noexec=1",
			Explanation:  "Prevents shared memory segments from being abused to execute payloads or create device/SUID files.",
			Impact:       "Attackers often stage in-memory executables under /dev/shm.",
			Remediation:  "Mount /dev/shm with 'defaults,nodev,nosuid,noexec' in /etc/fstab.",
			Verification: "findmnt -no OPTIONS /dev/shm",
			References:   []string{"https://man7.org/linux/man-pages/man8/mount.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				nd, ok1, _ := ctx.obsBool("mount.dev_shm.nodev")
				ns, ok2, _ := ctx.obsBool("mount.dev_shm.nosuid")
				ne, ok3, _ := ctx.obsBool("mount.dev_shm.noexec")
				if !ok1 || !ok2 || !ok3 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/dev/shm mount options unavailable", Confidence: "low"}
				}
				if nd && ns && ne {
					return evalOutcome{Status: domain.ControlPass, Actual: "nodev,nosuid,noexec", Reason: "/dev/shm enforces nodev,nosuid,noexec", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("nodev=%t nosuid=%t noexec=%t", nd, ns, ne), Reason: "/dev/shm is missing one or more hardening mount options", Confidence: "high"}
			},
		},
		{
			ID: "LASA-MNT-004", Version: "1", Domain: "storage", Severity: "low",
			Title:        "/var/tmp is mounted separately with nodev, nosuid, noexec",
			Expected:     "mount.var_tmp.separate=1, nodev=1, nosuid=1",
			Explanation:  "Isolates persistent temporary storage from the root filesystem.",
			Impact:       "Unbounded writes or staged executables in /var/tmp affect root storage.",
			Remediation:  "Mount /var/tmp separately with nodev,nosuid,noexec.",
			Verification: "findmnt -no TARGET,OPTIONS /var/tmp",
			References:   []string{"https://man7.org/linux/man-pages/man8/mount.8.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				sep, ok1, _ := ctx.obsBool("mount.var_tmp.separate")
				nd, ok2, _ := ctx.obsBool("mount.var_tmp.nodev")
				ns, ok3, _ := ctx.obsBool("mount.var_tmp.nosuid")
				if !ok1 || !ok2 || !ok3 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/var/tmp mount info unavailable", Confidence: "low"}
				}
				if sep && nd && ns {
					return evalOutcome{Status: domain.ControlPass, Actual: "separate,nodev,nosuid", Reason: "/var/tmp is isolated with nodev,nosuid", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("separate=%t nodev=%t nosuid=%t", sep, nd, ns), Reason: "/var/tmp lacks separate mount or nodev/nosuid options", Confidence: "high"}
			},
		},
		{
			ID: "LASA-MNT-005", Version: "1", Domain: "storage", Severity: "low",
			Title:        "/home is mounted with nodev",
			Expected:     "mount.home.nodev = 1",
			Explanation:  "Prevents interpreting device special files stored under user home directories.",
			Impact:       "Device nodes on user filesystems weaken filesystem isolation.",
			Remediation:  "Mount /home on a dedicated partition with 'nodev,nosuid'.",
			Verification: "findmnt -no TARGET,OPTIONS /home",
			References:   []string{"https://man7.org/linux/man-pages/man8/mount.8.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("mount.home.nodev", true),
		},
		{
			ID: "LASA-MNT-006", Version: "1", Domain: "storage", Severity: "medium",
			Title:        "Disk encryption (LUKS / dm-crypt) evidence detected on workstations",
			Expected:     "storage.disk_encryption_detected = 1",
			Explanation:  "Checks /etc/crypttab and /dev/mapper for dm-crypt/LUKS block encryption.",
			Impact:       "Unencrypted disks expose data if a workstation or laptop is lost or stolen.",
			Remediation:  "Enable LUKS full-disk encryption during installation or migrate sensitive volumes to dm-crypt.",
			Verification: "lsblk -f | grep -i crypto",
			References:   []string{"https://gitlab.com/cryptsetup/cryptsetup"},
			Limitations:  []string{"Cloud/VM hypervisor-level disk encryption is not visible inside the guest OS."},
			MandatoryIn:  []string{"workstation", "hardened"}, Applicable: appNativeHost,
			Evaluate: evalBoolIs("storage.disk_encryption_detected", true),
		},
		{
			ID: "LASA-MNT-007", Version: "1", Domain: "storage", Severity: "low",
			Title:        "No unexpected unencrypted network filesystems mounted",
			Expected:     "mount.network_fs_count = 0",
			Explanation:  "Checks /proc/mounts for active NFS or SMB/CIFS mounts requiring review.",
			Impact:       "Network mounts widen trust boundaries across hosts.",
			Remediation:  "Unmount unused NFS/CIFS shares or verify Kerberos/TLS encryption and root_squash.",
			Verification: "mount -t nfs,nfs4,cifs,smb3",
			References:   []string{"https://man7.org/linux/man-pages/man5/nfs.5.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalZero("mount.network_fs_count"),
		},

		// =====================================================================
		// 8. PACKAGES & VULNERABILITY INTELLIGENCE (6 controls)
		// =====================================================================
		{
			ID: "LASA-PKG-001", Version: "1", Domain: "packages", Severity: "critical",
			Title:        "No unsigned or signature-bypassed package repositories configured",
			Expected:     "pkg.repo_unsigned_count = 0",
			Explanation:  "Checks APT (trusted=yes / AllowUnauthenticated), DNF/YUM/Zypper (gpgcheck=0), Pacman (SigLevel=Never/TrustAll), and APK keys.",
			Impact:       "Disabled package signature verification allows supply-chain compromise via repository tampering or network MITM.",
			Remediation:  "Remove trusted=yes / gpgcheck=0 / AllowUnauthenticated and configure verified GPG/APK signing keys.",
			Verification: "grep -rnE 'trusted=yes|AllowUnauthenticated|gpgcheck=0|SigLevel.*Never' /etc/apt /etc/yum.repos.d /etc/dnf /etc/pacman.conf 2>/dev/null",
			References:   []string{"https://wiki.debian.org/SecureApt"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("pkg.repo_unsigned_count"),
		},
		{
			ID: "LASA-PKG-002", Version: "1", Domain: "packages", Severity: "medium",
			Title:        "Package manager global signature verification enabled",
			Expected:     "pkg.repo_gpgcheck_global = 1",
			Explanation:  "Verifies global GPG/package signature enforcement is not turned off.",
			Impact:       "Disabling global signature checks compromises package integrity across all repositories.",
			Remediation:  "Ensure global gpgcheck=1 (RPM) or signed-by keys (APT/APK/Pacman) are active.",
			Verification: "lasa scan --profile deep",
			References:   []string{"https://wiki.debian.org/SecureApt"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalBoolIs("pkg.repo_gpgcheck_global", true),
		},
		{
			ID: "LASA-PKG-003", Version: "1", Domain: "packages", Severity: "low",
			Title:        "Package repositories use encrypted HTTPS transport",
			Expected:     "pkg.repo_insecure_http_count = 0",
			Explanation:  "Checks for plaintext http:// package repository URLs. Even with GPG signatures, HTTPS protects metadata privacy and prevents freeze/downgrade attacks.",
			Impact:       "Plaintext HTTP exposes installed package metadata and increases downgrade attack surface.",
			Remediation:  "Switch package mirror URLs from http:// to https:// where supported by your distribution.",
			Verification: "grep -rn 'http://' /etc/apt/sources.list* /etc/yum.repos.d/ /etc/apk/repositories 2>/dev/null",
			References:   []string{"https://wiki.debian.org/SecureApt"},
			MandatoryIn:  hardenedOnly, Applicable: appAlways,
			Evaluate: evalZero("pkg.repo_insecure_http_count"),
		},
		{
			ID: "LASA-PKG-004", Version: "1", Domain: "packages", Severity: "critical",
			Title:        "No known critical or high installed-package vulnerabilities (offline advisory DB)",
			Expected:     "Fresh offline advisory DB covering this distribution with 0 critical/high CVEs",
			Explanation:  "Matches native installed packages against the locally cached distribution-aware vulnerability database. Never reports PASS when the DB is missing, stale, or lacks coverage for this distribution.",
			Impact:       "Known unpatched package vulnerabilities provide direct local or remote exploitation paths.",
			Remediation:  "Run 'lasa db update' to refresh offline advisories, then patch vulnerable packages with your native package manager.",
			Verification: "lasa db status && lasa scan --profile deep",
			References:   []string{"https://osv.dev/"},
			Limitations:  []string{"Requires a fresh local advisory DB populated via 'lasa db update'; ordinary scans remain strictly offline."},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				ctx.inventory("vulnerability_database")
				st := ctx.Snapshot.VulnDB
				if st == nil || !st.Available {
					reason := "offline vulnerability database is not available; run 'lasa db update'"
					if st != nil && st.Reason != "" {
						reason = st.Reason
					}
					return evalOutcome{Status: domain.ControlUnknown, Actual: "vulndb unavailable", Reason: reason, Confidence: "low"}
				}
				if st.FutureTimestamp {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "vulndb future timestamp", Reason: st.Reason, Confidence: "low"}
				}
				if st.Stale {
					return evalOutcome{Status: domain.ControlUnknown, Actual: fmt.Sprintf("vulndb stale (%dh old)", st.AgeHours), Reason: st.Reason, Confidence: "low"}
				}
				if !st.DistroCovered {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "distro uncovered", Reason: st.Reason, Confidence: "low"}
				}
				var pkgEv []string
				if o, ok := ctx.read("pkg.count"); ok && o.State == domain.Observed && o.ID != "" {
					pkgEv = []string{o.ID}
				}
				var affected []string
				ctx.inventory("vulnerabilities")
				for _, v := range ctx.Snapshot.Vulnerabilities {
					if v.Severity == "critical" || v.Severity == "high" {
						affected = append(affected, fmt.Sprintf("%s (%s %s)", v.ID, v.Package, v.InstalledVersion))
					}
				}
				if len(affected) > 0 {
					return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d critical/high CVE(s)", len(affected)), Reason: "installed packages have known critical or high distribution advisories", Confidence: "high", Affected: affected, Evidence: pkgEv}
				}
				if st.Partial {
					reason := st.Reason
					if reason == "" {
						reason = fmt.Sprintf("offline vulnerability database is partial (invalid=%d unsupported_ranges=%d feed_errors=%d)", st.InvalidRecords, st.UnsupportedRanges, len(st.FeedErrors))
					}
					return evalOutcome{Status: domain.ControlUnknown, Actual: "vulndb partial coverage", Reason: reason, Confidence: "low", Evidence: pkgEv}
				}
				ctx.inventory("packages")
				if len(ctx.Snapshot.Packages) == 0 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "0 packages collected", Reason: "no installed packages were collected; cannot confirm absence of vulnerabilities", Confidence: "low", Evidence: pkgEv}
				}
				for _, cov := range ctx.Snapshot.Coverage {
					if cov.Collector == "packages" && !cov.Complete {
						return evalOutcome{Status: domain.ControlUnknown, Actual: fmt.Sprintf("%d packages (incomplete)", len(ctx.Snapshot.Packages)), Reason: "package inventory collection was incomplete; cannot confirm absence of vulnerabilities", Confidence: "low", Evidence: pkgEv}
					}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "0 critical/high CVEs", Reason: fmt.Sprintf("matched %d packages against %d advisories (%dh old)", len(ctx.Snapshot.Packages), st.AdvisoryCount, st.AgeHours), Confidence: "high", Evidence: pkgEv}
			},
		},
		{
			ID: "LASA-PKG-005", Version: "1", Domain: "packages", Severity: "low",
			Title:        "Automatic security updates configured",
			Expected:     "pkg.auto_updates_enabled = 1",
			Explanation:  "Checks for unattended-upgrades (APT) or dnf-automatic / yum-cron (RPM).",
			Impact:       "Without automated patching or scheduled patch management, security fixes accumulate unapplied.",
			Remediation:  "Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL/Fedora), or document managed patch cadence.",
			Verification: "dpkg -s unattended-upgrades || systemctl status dnf-automatic.timer",
			References:   []string{"https://wiki.debian.org/UnattendedUpgrades"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalBoolIs("pkg.auto_updates_enabled", true),
		},
		{
			ID: "LASA-PKG-006", Version: "1", Domain: "packages", Severity: "low",
			Title:        "Local package repository metadata is reasonably fresh (<= 14 days)",
			Expected:     "pkg.cache_age_hours <= 336",
			Explanation:  "Checks modification timestamp of local package manager index caches.",
			Impact:       "Stale package indexes indicate the host may not have checked for security updates recently.",
			Remediation:  "Refresh package metadata and apply security updates with your native package manager.",
			Verification: "stat /var/lib/apt/lists /var/cache/dnf 2>/dev/null",
			References:   []string{"https://manpages.debian.org/apt-get.8"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalIntMax("pkg.cache_age_hours", 336),
		},

		// =====================================================================
		// 9. SYSTEMD & SERVICES SECURITY (4 controls)
		// =====================================================================
		{
			ID: "LASA-SVC-001", Version: "1", Domain: "services", Severity: "critical",
			Title:        "No systemd services execute group- or world-writable binaries",
			Expected:     "svc.writable_exec_count = 0",
			Explanation:  "Inspects effective ExecStart paths across systemd units and drop-ins for unsafe write permissions.",
			Impact:       "A writable service binary allows local users to execute arbitrary code as the service user (often root).",
			Remediation:  "Restrict permissions on service executables to root:root 0755.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html"},
			MandatoryIn:  allBaselines, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.writable_exec_count"),
		},
		{
			ID: "LASA-SVC-002", Version: "1", Domain: "services", Severity: "high",
			Title:        "No systemd unit files are group- or world-writable",
			Expected:     "svc.writable_unit_files = 0",
			Explanation:  "Audits permissions on discovered systemd unit files.",
			Impact:       "Writable unit files allow modifying ExecStart to achieve root execution.",
			Remediation:  "Set unit file permissions to 0644 owned by root:root.",
			Verification: "find /etc/systemd/system -type f -perm /022",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.unit.html"},
			MandatoryIn:  allBaselines, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.writable_unit_files"),
		},
		{
			ID: "LASA-SVC-003", Version: "1", Domain: "services", Severity: "high",
			Title:        "Systemd EnvironmentFile files are not world-readable or writable",
			Expected:     "svc.permissive_env_files = 0",
			Explanation:  "Checks permissions (metadata only; never reads contents) on files referenced by systemd EnvironmentFile=.",
			Impact:       "World-readable EnvironmentFile files leak service tokens and credentials to local users.",
			Remediation:  "Restrict EnvironmentFile permissions to 0600 or 0640 owned by root.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html"},
			MandatoryIn:  hostBaselines, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.permissive_env_files"),
		},
		{
			ID: "LASA-SVC-004", Version: "1", Domain: "services", Severity: "medium",
			Title:        "Enabled root systemd services apply sandboxing directives",
			Expected:     "svc.root_unhardened_count = 0",
			Explanation:  "Identifies enabled or custom /etc/systemd/system services running as root without basic sandboxing (NoNewPrivileges, ProtectSystem, ProtectHome, PrivateTmp, CapabilityBoundingSet).",
			Impact:       "Compromised unsandboxed root daemons obtain unrestricted host access.",
			Remediation:  "Add systemd drop-in hardening (NoNewPrivileges=yes, ProtectSystem=strict, PrivateTmp=yes) and validate with 'systemd-analyze security'.",
			Verification: "systemd-analyze security",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html#Sandboxing"},
			MandatoryIn:  hardenedOnly, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.root_unhardened_count"),
		},

		// =====================================================================
		// 10. PERSISTENCE & SCHEDULED TASKS (5 controls)
		// =====================================================================
		{
			ID: "LASA-PER-001", Version: "1", Domain: "persistence", Severity: "high",
			Title:        "Cron configuration directories and /etc/crontab have strict permissions",
			Expected:     "cron.unsafe_perms_count = 0",
			Explanation:  "Checks /etc/crontab and /etc/cron.{hourly,daily,weekly,monthly,d} are owned by root and not accessible to group/others.",
			Impact:       "Writable cron definitions enable scheduled root code execution.",
			Remediation:  "Set 'chown root:root' and 'chmod og-rwx' on /etc/crontab and /etc/cron.* directories.",
			Verification: "stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.daily",
			References:   []string{"https://man7.org/linux/man-pages/man5/crontab.5.html"},
			MandatoryIn:  hostBaselines, Applicable: appCronPresent,
			Evaluate: evalZero("cron.unsafe_perms_count"),
		},
		{
			ID: "LASA-PER-002", Version: "1", Domain: "persistence", Severity: "low",
			Title:        "Cron access restricted via /etc/cron.allow",
			Expected:     "cron.allow_present = 1",
			Explanation:  "Verifies explicit allowlisting of users permitted to schedule cron jobs.",
			Impact:       "Unrestricted cron access allows any local user to establish persistent scheduled tasks.",
			Remediation:  "Create /etc/cron.allow (0640 root:root) listing authorized users and remove /etc/cron.deny.",
			Verification: "stat /etc/cron.allow",
			References:   []string{"https://man7.org/linux/man-pages/man1/crontab.1.html"},
			MandatoryIn:  serverHardened, Applicable: appCronPresent,
			Evaluate: evalBoolIs("cron.allow_present", true),
		},
		{
			ID: "LASA-PER-003", Version: "1", Domain: "persistence", Severity: "low",
			Title:        "Legacy /etc/cron.deny removed in favor of allowlisting",
			Expected:     "cron.deny_absent = 1",
			Explanation:  "Checks that denylist-based /etc/cron.deny is not present.",
			Impact:       "Denylists default to allowing all new accounts to schedule cron jobs.",
			Remediation:  "Remove /etc/cron.deny and manage access with /etc/cron.allow.",
			Verification: "test ! -e /etc/cron.deny",
			References:   []string{"https://man7.org/linux/man-pages/man1/crontab.1.html"},
			MandatoryIn:  hardenedOnly, Applicable: appCronPresent,
			Evaluate: evalBoolIs("cron.deny_absent", true),
		},
		{
			ID: "LASA-PER-004", Version: "1", Domain: "persistence", Severity: "critical",
			Title:        "No unexpected shared libraries configured in /etc/ld.so.preload",
			Expected:     "persist.ld_so_preload_present = 0",
			Explanation:  "Checks for entries in /etc/ld.so.preload, which injects shared objects into every dynamically linked process.",
			Impact:       "Malicious /etc/ld.so.preload entries are a classic Linux userland rootkit and credential-hooking technique.",
			Remediation:  "Verify every entry in /etc/ld.so.preload against authorized security agents and remove unauthorized entries immediately.",
			Verification: "cat /etc/ld.so.preload 2>/dev/null || echo 'not present'",
			References:   []string{"https://man7.org/linux/man-pages/man8/ld.so.8.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalBoolIs("persist.ld_so_preload_present", false),
		},
		{
			ID: "LASA-PER-005", Version: "1", Domain: "persistence", Severity: "high",
			Title:        "Startup, udev, and linker hooks have safe ownership and permissions",
			Expected:     "persist.writable_hooks_count = 0",
			Explanation:  "Audits /etc/profile.d, /etc/udev/rules.d, /etc/ld.so.conf.d, and /etc/rc.local for non-root ownership or group/world write bits.",
			Impact:       "Writable startup or udev scripts allow unprivileged users to hijack logins or root boot sequences.",
			Remediation:  "Restore root:root ownership and 0644/0755 permissions on flagged files.",
			Verification: "find /etc/profile.d /etc/udev/rules.d /etc/ld.so.conf.d -perm /022 2>/dev/null",
			References:   []string{"https://man7.org/linux/man-pages/man7/udev.7.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("persist.writable_hooks_count"),
		},

		// =====================================================================
		// 11. MANDATORY ACCESS CONTROL (4 controls)
		// =====================================================================
		{
			ID: "LASA-MAC-001", Version: "1", Domain: "mac", Severity: "high",
			Title:        "Mandatory Access Control (AppArmor or SELinux) is active and enforcing",
			Expected:     "mac.enforcing = 1",
			Explanation:  "Verifies that either AppArmor has enforcing profiles loaded or SELinux is in enforcing mode.",
			Impact:       "Without enforcing MAC policies, compromised daemons are limited only by discretionary Unix permissions.",
			Remediation:  "Enable AppArmor enforcing profiles (Debian/Ubuntu/SUSE) or set SELINUX=enforcing (RHEL/Fedora).",
			Verification: "sudo aa-status || getenforce",
			References:   []string{"https://docs.kernel.org/admin-guide/LSM/index.html"},
			Limitations:  []string{"WSL2 default kernels often do not enable AppArmor/SELinux LSMs; reading AppArmor profiles requires root."},
			MandatoryIn:  nativeHostBaselines, Applicable: appNativeHost,
			Evaluate: evalBoolIs("mac.enforcing", true),
		},
		{
			ID: "LASA-MAC-002", Version: "1", Domain: "mac", Severity: "medium",
			Title:        "No AppArmor profiles left in complain-only mode",
			Expected:     "mac.apparmor_profiles_complain = 0",
			Explanation:  "Checks that loaded AppArmor profiles enforce policy rather than logging only.",
			Impact:       "Complain-mode profiles do not block policy violations.",
			Remediation:  "Review complain-mode profiles and enforce them with 'sudo aa-enforce <profile>'.",
			Verification: "sudo aa-status",
			References:   []string{"https://gitlab.com/apparmor/apparmor/-/wikis/home"},
			MandatoryIn:  hardenedOnly,
			Applicable: func(c *EvalContext) (bool, string) {
				if ok, r := appNativeHost(c); !ok {
					return false, r
				}
				en, ok, _ := c.obsBool("mac.apparmor_enabled")
				if ok && !en {
					return false, "AppArmor is not enabled on this host"
				}
				return true, ""
			},
			Evaluate: evalZero("mac.apparmor_profiles_complain"),
		},
		{
			ID: "LASA-MAC-003", Version: "1", Domain: "mac", Severity: "high",
			Title:        "SELinux persistent config matches enforcing policy",
			Expected:     "mac.selinux_config = enforcing",
			Explanation:  "Checks /etc/selinux/config when SELinux is present to ensure enforcing mode persists across reboots.",
			Impact:       "Permissive or disabled /etc/selinux/config drops MAC enforcement after reboot.",
			Remediation:  "Set 'SELINUX=enforcing' in /etc/selinux/config.",
			Verification: "grep '^SELINUX=' /etc/selinux/config",
			References:   []string{"https://selinuxproject.org/"},
			MandatoryIn:  nativeHostBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.read("mac.selinux_config"); !ok {
					return false, "SELinux configuration file (/etc/selinux/config) is not present"
				}
				return appNativeHost(c)
			},
			Evaluate: evalEq("mac.selinux_config", "enforcing"),
		},
		{
			ID: "LASA-MAC-004", Version: "1", Domain: "mac", Severity: "medium",
			Title:        "Network-listening services are confined by MAC policies",
			Expected:     "mac.unconfined_listeners = 0",
			Explanation:  "Inspects /proc/<pid>/attr/current for non-loopback network listeners.",
			Impact:       "Unconfined network daemons have full discretionary privileges if remotely exploited.",
			Remediation:  "Apply AppArmor profiles or SELinux confined domains to exposed network daemons.",
			Verification: "sudo aa-unconfined --paranoid || ps -eZ | grep unconfined_service_t",
			References:   []string{"https://docs.kernel.org/admin-guide/LSM/index.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalZero("mac.unconfined_listeners"),
		},

		// =====================================================================
		// 12. LOGGING, AUDITING & TIME SYNC (7 controls)
		// =====================================================================
		{
			ID: "LASA-LOG-001", Version: "1", Domain: "logging", Severity: "high",
			Title:        "Linux Audit daemon (auditd) is installed and running",
			Expected:     "audit.running = 1",
			Explanation:  "Verifies the kernel audit daemon is actively recording security events.",
			Impact:       "Without auditd, privilege escalations, account changes, and module loads lack tamper-resistant kernel audit trails.",
			Remediation:  "Install and enable auditd (e.g. 'sudo apt install auditd && sudo systemctl enable --now auditd').",
			Verification: "sudo systemctl status auditd && sudo auditctl -s",
			References:   []string{"https://man7.org/linux/man-pages/man8/auditd.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalBoolIs("audit.running", true),
		},
		{
			ID: "LASA-LOG-002", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "Audit rules monitor identity, sudo scope, and kernel modules",
			Expected:     "audit.covers_identity=1, audit.covers_sudo=1, audit.covers_modules=1",
			Explanation:  "Verifies /etc/audit/rules.d/*.rules covers critical security events.",
			Impact:       "Running auditd without rules records minimal actionable security telemetry.",
			Remediation:  "Deploy baseline audit rules monitoring /etc/passwd, /etc/shadow, /etc/sudoers, and init_module/finit_module.",
			Verification: "sudo auditctl -l",
			References:   []string{"https://man7.org/linux/man-pages/man7/audit.rules.7.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				id, ok1, o1 := ctx.obsBool("audit.covers_identity")
				su, ok2, o2 := ctx.obsBool("audit.covers_sudo")
				mo, ok3, o3 := ctx.obsBool("audit.covers_modules")
				if !ok1 || !ok2 || !ok3 {
					if o1.ErrorCode == "PERMISSION_DENIED" || o2.ErrorCode == "PERMISSION_DENIED" || o3.ErrorCode == "PERMISSION_DENIED" ||
						o1.State == domain.Unknown || o2.State == domain.Unknown || o3.State == domain.Unknown {
						return evalOutcome{Status: domain.ControlUnknown, Actual: "permission denied", Reason: "insufficient privileges to read /etc/audit/rules.d", Confidence: "low"}
					}
					if installed, okInst, _ := ctx.obsBool("audit.installed"); okInst && !installed {
						return evalOutcome{Status: domain.ControlFail, Actual: "auditd not installed", Reason: "auditd and audit rules are not installed", Confidence: "high"}
					}
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "audit rule coverage could not be verified", Confidence: "low"}
				}
				if id && su && mo {
					return evalOutcome{Status: domain.ControlPass, Actual: "identity+sudo+modules covered", Reason: "audit rules cover identity, sudo, and kernel modules", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("identity=%t sudo=%t modules=%t", id, su, mo), Reason: "audit rule set is missing one or more core coverage areas", Confidence: "high"}
			},
		},
		{
			ID: "LASA-LOG-003", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "Audit configuration is locked immutable (-e 2)",
			Expected:     "audit.immutable = 1",
			Explanation:  "Checks that audit rules terminate with '-e 2' so rules cannot be altered without a reboot.",
			Impact:       "An attacker with root can disable audit logging before performing post-exploitation.",
			Remediation:  "Append '-e 2' to /etc/audit/rules.d/99-finalize.rules and reload audit rules.",
			Verification: "sudo auditctl -s | grep enabled",
			References:   []string{"https://man7.org/linux/man-pages/man7/audit.rules.7.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("audit.immutable", true),
		},
		{
			ID: "LASA-LOG-004", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "System logging daemon (journald or syslog) is active",
			Expected:     "log.any_logging_active = 1",
			Explanation:  "Verifies systemd-journald, rsyslogd, or syslog-ng is running.",
			Impact:       "Host security and daemon events are lost without an active logger.",
			Remediation:  "Ensure systemd-journald or rsyslog is enabled and running.",
			Verification: "systemctl status systemd-journald rsyslog 2>/dev/null",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd-journald.service.html"},
			MandatoryIn:  nativeHostBaselines, Applicable: appNativeHost,
			Evaluate: evalBoolIs("log.any_logging_active", true),
		},
		{
			ID: "LASA-LOG-005", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "systemd-journald stores logs persistently to disk",
			Expected:     "log.journald_persistent = 1",
			Explanation:  "Checks journald Storage=persistent or /var/log/journal directory.",
			Impact:       "Volatile logs stored only in /run/log/journal are lost on reboot or crash.",
			Remediation:  "Set 'Storage=persistent' in /etc/systemd/journald.conf and restart systemd-journald.",
			Verification: "ls -ld /var/log/journal",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/journald.conf.html"},
			MandatoryIn:  serverHardened, Applicable: appJournaldPresent,
			Evaluate: evalBoolIs("log.journald_persistent", true),
		},
		{
			ID: "LASA-LOG-006", Version: "1", Domain: "logging", Severity: "high",
			Title:        "/var/log directory is not world-writable",
			Expected:     "log.var_log_world_writable = 0",
			Explanation:  "Checks that unprivileged users cannot tamper with or delete files in /var/log.",
			Impact:       "World-writable /var/log permits log deletion and tampering.",
			Remediation:  "Set 'sudo chmod 0755 /var/log' (or 0750) owned by root.",
			Verification: "stat -c '%a %U:%G %n' /var/log",
			References:   []string{"https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalBoolIs("log.var_log_world_writable", false),
		},
		{
			ID: "LASA-LOG-007", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "Time synchronization daemon is active (chrony, timesyncd, or ntpd)",
			Expected:     "time.sync_running = 1",
			Explanation:  "Accurate synchronized clocks are required for TLS certificate validation, Kerberos, and forensic log correlation.",
			Impact:       "Clock drift breaks incident timeline correlation and certificate validation.",
			Remediation:  "Enable chronyd or systemd-timesyncd: 'sudo systemctl enable --now chrony'.",
			Verification: "timedatectl status",
			References:   []string{"https://chrony-project.org/documentation.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalBoolIs("time.sync_running", true),
		},

		// =====================================================================
		// 13. BOOT SECURITY (4 controls)
		// =====================================================================
		{
			ID: "LASA-BOOT-001", Version: "1", Domain: "boot", Severity: "medium",
			Title:        "UEFI Secure Boot is enabled",
			Expected:     "boot.secure_boot = 1",
			Explanation:  "Inspects EFI SecureBoot variable to verify signed bootloader and kernel chain of trust.",
			Impact:       "Without Secure Boot, bootkits or unsigned kernels can persist beneath the OS.",
			Remediation:  "Enable UEFI Secure Boot in firmware settings with distribution-signed shim/bootloader.",
			Verification: "mokutil --sb-state",
			References:   []string{"https://docs.kernel.org/admin-guide/efi-stub.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("boot.secure_boot", true),
		},
		{
			ID: "LASA-BOOT-002", Version: "1", Domain: "boot", Severity: "high",
			Title:        "GRUB bootloader configuration has strict root-only permissions",
			Expected:     "boot.grub_perms_ok = 1",
			Explanation:  "Verifies /boot/grub/grub.cfg or /boot/grub2/grub.cfg is root-owned with mode 0600/0400.",
			Impact:       "Readable or writable GRUB config exposes bootloader settings or allows boot parameter tampering.",
			Remediation:  "Set 'sudo chown root:root /boot/grub/grub.cfg && sudo chmod 0600 /boot/grub/grub.cfg'.",
			Verification: "stat -c '%a %U:%G %n' /boot/grub/grub.cfg /boot/grub2/grub.cfg 2>/dev/null",
			References:   []string{"https://www.gnu.org/software/grub/manual/grub/"},
			MandatoryIn:  nativeHostBaselines, Applicable: appGrubPresent,
			Evaluate: evalBoolIs("boot.grub_perms_ok", true),
		},
		{
			ID: "LASA-BOOT-003", Version: "1", Domain: "boot", Severity: "medium",
			Title:        "GRUB bootloader authentication password configured",
			Expected:     "boot.grub_password_set = 1",
			Explanation:  "Checks for presence of GRUB superuser/pbkdf2 configuration (never reads or exports password hash).",
			Impact:       "Local console users can edit kernel parameters (e.g. init=/bin/sh) at boot.",
			Remediation:  "Configure a GRUB PBKDF2 superuser password with grub-mkpasswd-pbkdf2.",
			Verification: "sudo grep -E 'password_pbkdf2|set superusers' /boot/grub/grub.cfg /boot/grub2/grub.cfg 2>/dev/null",
			References:   []string{"https://www.gnu.org/software/grub/manual/grub/"},
			MandatoryIn:  hardenedOnly, Applicable: appGrubPresent,
			Evaluate: evalBoolIs("boot.grub_password_set", true),
		},
		{
			ID: "LASA-BOOT-004", Version: "1", Domain: "boot", Severity: "critical",
			Title:        "Kernel boot parameters do not disable CPU mitigations or MAC",
			Expected:     "boot.cmdline_mitigations_off=0 and boot.cmdline_mac_disabled=0",
			Explanation:  "Inspects strictly allowlisted security-disable flags in /proc/cmdline (mitigations=off, nopti, apparmor=0, selinux=0).",
			Impact:       "Disabling mitigations or MAC at boot removes core kernel security defenses.",
			Remediation:  "Remove mitigations=off / apparmor=0 / selinux=0 from GRUB_CMDLINE_LINUX and regenerate GRUB config.",
			Verification: "cat /proc/cmdline",
			References:   []string{"https://docs.kernel.org/admin-guide/kernel-parameters.html"},
			MandatoryIn:  nativeHostBaselines, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				mo, ok1, _ := ctx.obsBool("boot.cmdline_mitigations_off")
				md, ok2, _ := ctx.obsBool("boot.cmdline_mac_disabled")
				if !ok1 || !ok2 {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/proc/cmdline not inspected", Confidence: "low"}
				}
				if !mo && !md {
					return evalOutcome{Status: domain.ControlPass, Actual: "no security-disabling boot flags", Reason: "kernel boot command line does not disable mitigations or MAC", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("mitigations_off=%t mac_disabled=%t", mo, md), Reason: "kernel boot command line explicitly disables security protections", Confidence: "high"}
			},
		},

		// =====================================================================
		// 14. CONTAINER SECURITY (4 controls)
		// =====================================================================
		{
			ID: "LASA-CTR-001", Version: "1", Domain: "container", Severity: "high",
			Title:        "Container workload does not run with full host root capabilities (privileged)",
			Expected:     "No container processes with CAP_SYS_ADMIN / CAP_SYS_MODULE / CAP_SYS_PTRACE",
			Explanation:  "Checks running processes inside a container for excessive effective Linux capabilities indicating --privileged execution.",
			Impact:       "Privileged containers can trivially escape to the underlying host kernel and filesystem.",
			Remediation:  "Remove --privileged, drop ALL capabilities, and grant only required minimal capabilities.",
			Verification: "grep CapEff /proc/self/status",
			References:   []string{"https://man7.org/linux/man-pages/man7/capabilities.7.html"},
			MandatoryIn:  containerOnly, Applicable: appContainerOnly,
			Evaluate: evalCTR001Capabilities,
		},
		{
			ID: "LASA-CTR-002", Version: "1", Domain: "container", Severity: "high",
			Title:        "Container processes enforce NoNewPrivs and seccomp filtering",
			Expected:     "Workload processes have NoNewPrivs=1 and seccomp enabled",
			Explanation:  "Checks process NoNewPrivs and seccomp metadata inside container workloads.",
			Impact:       "Without NoNewPrivs and seccomp, SUID binaries and broad kernel syscalls remain reachable inside containers.",
			Remediation:  "Run containers with '--security-opt=no-new-privileges:true' and a seccomp profile.",
			Verification: "grep -E '^(NoNewPrivs|Seccomp):' /proc/1/status",
			References:   []string{"https://docs.kernel.org/userspace-api/no_new_privs.html"},
			MandatoryIn:  containerOnly, Applicable: appContainerOnly,
			Evaluate: evalCTR002NoNewPrivsSeccomp,
		},
		{
			ID: "LASA-CTR-003", Version: "1", Domain: "container", Severity: "medium",
			Title:        "Container workload avoids running as UID 0",
			Expected:     "PID 1 runs as non-root UID (or mapped rootless user namespace)",
			Explanation:  "Running containerized applications as non-root limits damage if a container escape or mounted-volume abuse occurs.",
			Impact:       "UID 0 inside a container maps to host UID 0 unless user namespaces are active.",
			Remediation:  "Set a non-root 'USER' directive in the container image or run with rootless / userns remapping.",
			Verification: "id",
			References:   []string{"https://docs.docker.com/engine/security/rootless/"},
			MandatoryIn:  containerOnly, Applicable: appContainerOnly,
			Evaluate: evalCTR003NonRoot,
		},
		{
			ID: "LASA-CTR-004", Version: "1", Domain: "container", Severity: "critical",
			Title:        "Host container runtime sockets are not mounted into containers",
			Expected:     "No docker.sock or containerd.sock accessible inside container",
			Explanation:  "Checks scanned container files for mounted host runtime control sockets.",
			Impact:       "Mounting /var/run/docker.sock into a container grants immediate full host root control.",
			Remediation:  "Remove host runtime socket bind mounts from container definitions.",
			Verification: "ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null",
			References:   []string{"https://docs.docker.com/engine/security/"},
			MandatoryIn:  containerOnly, Applicable: appContainerOnly,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				var found []string
				ctx.inventory("files")
				for _, f := range ctx.Snapshot.Files {
					if strings.HasSuffix(f.Path, "/docker.sock") ||
						strings.HasSuffix(f.Path, "/containerd.sock") ||
						strings.HasSuffix(f.Path, "/crio.sock") ||
						strings.HasSuffix(f.Path, "/podman.sock") {
						found = append(found, f.Path)
					}
				}
				if len(found) > 0 {
					return evalOutcome{Status: domain.ControlFail, Actual: strings.Join(found, ", "), Reason: "container runtime control socket is mounted inside container", Confidence: "high", Affected: found}
				}
				if len(ctx.Snapshot.Files) == 0 || filesystemCollectorIncomplete(ctx.Snapshot) {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "filesystem inspection incomplete", Reason: "filesystem collector did not complete cleanly; absence of mounted runtime sockets cannot be confirmed", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "0 runtime sockets exposed", Reason: "no host container runtime socket detected inside container", Confidence: "high"}
			},
		},

		// =====================================================================
		// 15. FILE INTEGRITY MONITORING (4 controls)
		// =====================================================================
		{
			ID: "LASA-INT-001", Version: "2", Domain: "integrity", Severity: "critical",
			Title:        "Critical privileged system binaries match native package database digests",
			Expected:     "fim.pkg_mismatch_count = 0 AND fim.pkg_missing_count = 0 AND fim.pkg_complete = true",
			Explanation:  "Verifies critical privileged authentication, SSH, sudo, service, loader, and package-manager binaries against the native package database (dpkg md5sums, RPM SQLite SHA-256 headers, Alpine APK Q1/Q2 digests, or Arch Pacman mtree SHA-256) using read-only streaming descriptor verification.",
			Impact:       "Modified or missing privileged binaries indicate potential tampering, trojanization, or package corruption.",
			Remediation:  "Investigate mismatched or missing binaries immediately and reinstall verified packages from trusted signed repositories.",
			Verification: "dpkg --verify / rpm -Va / apk audit / pacman -Qkk",
			References:   []string{"https://manpages.debian.org/dpkg.1", "https://rpm.org/"},
			Limitations:  []string{"Verifies consistency against the local package database (not proof against a privileged attacker who modified both the binary and local DB); dpkg md5sums use MD5. Legacy BDB/NDB RPM databases and incomplete/budget-capped runs report UNKNOWN rather than PASS."},
			MandatoryIn:  hostBaselines, Applicable: appAlways,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				mis, okMis, oMis := ctx.obsInt("fim.pkg_mismatch_count")
				miss, okMiss, _ := ctx.obsInt("fim.pkg_missing_count")
				unrd, _, _ := ctx.obsInt("fim.pkg_unreadable_count")
				chg, _, _ := ctx.obsInt("fim.pkg_changed_count")
				skip, _, _ := ctx.obsInt("fim.pkg_skipped_budget_count")
				comp, okComp, _ := ctx.obsBool("fim.pkg_complete")
				provider := ctx.obsVal("fim.pkg_provider")
				verified, _, _ := ctx.obsInt("fim.pkg_verified_count")

				// Confirmed tampering or missing packaged binaries ALWAYS fail even if other files were unreadable or budget-capped.
				if (okMis && mis > 0) || (okMiss && miss > 0) {
					detail := ctx.obsVal("fim.pkg_mismatch_detail")
					if detail == "" {
						detail = ctx.obsVal("fim.pkg_missing_detail")
					}
					return evalOutcome{
						Status:     domain.ControlFail,
						Actual:     fmt.Sprintf("mismatches=%d missing=%d verified=%d provider=%s", mis, miss, verified, provider),
						Reason:     "one or more critical packaged binaries failed digest/metadata verification or are missing: " + detail,
						Confidence: "high",
					}
				}
				if !okMis || !okComp || !comp {
					reason := ctx.obsVal("fim.pkg_incomplete_reason")
					if reason == "" {
						if oMis.State != domain.Observed {
							reason = "native package integrity metadata unavailable or unsupported (" + provider + ")"
						} else {
							reason = fmt.Sprintf("native package integrity verification incomplete (unreadable=%d changed=%d budget_skipped=%d)", unrd, chg, skip)
						}
					}
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     fmt.Sprintf("incomplete (provider=%s verified=%d unreadable=%d budget_skipped=%d)", provider, verified, unrd, skip),
						Reason:     reason,
						Confidence: "low",
					}
				}
				if verified == 0 {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     fmt.Sprintf("0 verified (provider=%s)", provider),
						Reason:     "no critical packaged binaries were verified",
						Confidence: "low",
					}
				}
				return evalOutcome{
					Status:     domain.ControlPass,
					Actual:     fmt.Sprintf("%d verified, 0 mismatches (provider=%s)", verified, provider),
					Reason:     "all inspected critical privileged binaries matched local native package database metadata",
					Confidence: "high",
				}
			},
		},
		{
			ID: "LASA-INT-002", Version: "1", Domain: "integrity", Severity: "medium",
			Title:        "File integrity monitoring tool (AIDE) configured",
			Expected:     "fim.aide_configured = 1",
			Explanation:  "Checks for AIDE configuration (/etc/aide/aide.conf or /etc/aide.conf).",
			Impact:       "Without periodic FIM, unauthorized binary or configuration modifications may go undetected.",
			Remediation:  "Install and initialize AIDE ('sudo apt install aide && sudo aideinit') with scheduled integrity checks.",
			Verification: "stat /etc/aide/aide.conf /etc/aide.conf 2>/dev/null",
			References:   []string{"https://aide.github.io/"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("fim.aide_configured", true),
		},
		{
			ID: "LASA-INT-003", Version: "1", Domain: "integrity", Severity: "low",
			Title:        "Linux Integrity Measurement Architecture (IMA) active",
			Expected:     "fim.ima_enabled = 1",
			Explanation:  "Checks /sys/kernel/security/ima/runtime_measurements_count.",
			Impact:       "Kernel-level runtime file measurement is unavailable without IMA.",
			Remediation:  "Enable IMA appraisal/measurement in kernel boot policy where hardware TPM support exists.",
			Verification: "cat /sys/kernel/security/ima/runtime_measurements_count 2>/dev/null",
			References:   []string{"https://sourceforge.net/p/linux-ima/wiki/Home/"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("fim.ima_enabled", true),
		},
		{
			ID: "LASA-INT-004", Version: "2", Domain: "integrity", Severity: "critical",
			Title:        "User-supplied integrity baseline completely matches host files",
			Expected:     "fim.baseline_mismatch_count = 0 AND fim.baseline_missing_count = 0 AND fim.baseline_complete = true",
			Explanation:  "Verifies files listed in the user-provided --integrity-baseline SHA-256/SHA-512 manifest with strict schema validation, regular-file enforcement, TOCTOU change detection, and explicit completeness checks.",
			Impact:       "Baseline mismatches or missing files indicate unauthorized tampering or untracked drift.",
			Remediation:  "Investigate mismatched or missing paths and restore from trusted packages or update your approved baseline.",
			Verification: "lasa scan --integrity-baseline <baseline.json>",
			References:   []string{"https://lasa.secureobs.com/"},
			Limitations:  []string{"Unsigned JSON manifests verify against the supplied local baseline without external cryptographic provenance."},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.read("fim.baseline_mismatch_count"); !ok {
					if _, ok2 := c.read("fim.baseline_complete"); !ok2 {
						return false, "no --integrity-baseline manifest was supplied"
					}
				}
				return true, ""
			},
			Evaluate: func(ctx *EvalContext) evalOutcome {
				mis, okMis, _ := ctx.obsInt("fim.baseline_mismatch_count")
				miss, okMiss, _ := ctx.obsInt("fim.baseline_missing_count")
				unrd, _, _ := ctx.obsInt("fim.baseline_unreadable_count")
				chg, _, _ := ctx.obsInt("fim.baseline_changed_count")
				skip, _, _ := ctx.obsInt("fim.baseline_skipped_budget_count")
				comp, okComp, _ := ctx.obsBool("fim.baseline_complete")
				verified, _, _ := ctx.obsInt("fim.baseline_verified_count")

				if (okMis && mis > 0) || (okMiss && miss > 0) {
					detail := ctx.obsVal("fim.baseline_mismatch_detail")
					if detail == "" {
						detail = ctx.obsVal("fim.baseline_missing_detail")
					}
					return evalOutcome{
						Status:     domain.ControlFail,
						Actual:     fmt.Sprintf("mismatches=%d missing=%d verified=%d", mis, miss, verified),
						Reason:     "custom integrity baseline detected modified or missing files: " + detail,
						Confidence: "high",
					}
				}
				if !okMis || !okComp || !comp {
					reason := ctx.obsVal("fim.baseline_incomplete_reason")
					if reason == "" {
						reason = fmt.Sprintf("custom integrity baseline verification was incomplete (unreadable=%d changed=%d budget_skipped=%d)", unrd, chg, skip)
					}
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     fmt.Sprintf("incomplete (verified=%d unreadable=%d changed=%d budget_skipped=%d)", verified, unrd, chg, skip),
						Reason:     reason,
						Confidence: "low",
					}
				}
				if verified == 0 {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     "0 entries verified",
						Reason:     "custom integrity baseline verified zero entries",
						Confidence: "low",
					}
				}
				return evalOutcome{
					Status:     domain.ControlPass,
					Actual:     fmt.Sprintf("%d verified, 0 mismatches", verified),
					Reason:     "all files in the user-supplied integrity baseline matched expected digests",
					Confidence: "high",
				}
			},
		},

		// =====================================================================
		// 16. WSL-SPECIFIC SECURITY (6 controls)
		// =====================================================================
		{
			ID: "LASA-WSL-001", Version: "2", Domain: "wsl", Severity: "high",
			Title:        "WSL Windows binary interop disabled in configuration and runtime",
			Expected:     "wsl.interop_enabled = false AND runtime binfmt_misc WSLInterop inactive",
			Explanation:  "When WSL interop is active at runtime (binfmt_misc/WSLInterop) or enabled in /etc/wsl.conf, any Linux process inside WSL can invoke Windows executables under the Windows user's privileges.",
			Impact:       "A compromised Linux script or package inside WSL can directly execute Windows payloads across the OS boundary.",
			Remediation:  "Add '[interop]\\nenabled=false' to /etc/wsl.conf and terminate the WSL distribution ('wsl --terminate <distro>') so the setting takes effect.",
			Verification: "grep -A3 '\\[interop\\]' /etc/wsl.conf && cat /proc/sys/fs/binfmt_misc/WSLInterop 2>/dev/null || true",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/wsl-config"},
			Limitations:  []string{"LASA assesses the Linux WSL guest only and does not audit Windows host security controls."},
			MandatoryIn:  wslOnly, Applicable: appWSLOnly,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				cfgEn, okCfg, _ := ctx.obsBool("wsl.interop_enabled")
				rtActive, okRT, _ := ctx.obsBool("wsl.runtime_interop_enabled")
				if (okRT && rtActive) || (okCfg && cfgEn) {
					return evalOutcome{
						Status:     domain.ControlFail,
						Actual:     fmt.Sprintf("config_enabled=%t runtime_active=%t", cfgEn, rtActive),
						Reason:     "Windows binary interop is enabled in configuration or still active at runtime",
						Confidence: "high",
					}
				}
				if !okCfg && !okRT {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "neither /etc/wsl.conf nor runtime binfmt_misc interop status was observed", Confidence: "low"}
				}
				if !okCfg {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "config=unknown runtime_active=false", Reason: "/etc/wsl.conf could not be read to verify persistent interop policy", Confidence: "low"}
				}
				if !okRT {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "config_enabled=false runtime=unknown", Reason: "runtime binfmt_misc WSLInterop status was not observed; persistent config alone cannot confirm runtime enforcement", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "config_enabled=false runtime_active=false", Reason: "WSL Windows binary interop is disabled in /etc/wsl.conf and inactive at runtime", Confidence: "high"}
			},
		},
		{
			ID: "LASA-WSL-002", Version: "2", Domain: "wsl", Severity: "medium",
			Title:        "WSL does not append Windows PATH into Linux PATH",
			Expected:     "wsl.append_windows_path = false AND wsl.windows_path_entries = 0",
			Explanation:  "By default, WSL appends Windows directories to the Linux PATH, exposing Linux shells to Windows binaries and writable user directories.",
			Impact:       "Increases cross-boundary execution and binary hijacking risk from Windows user directories.",
			Remediation:  "Add '[interop]\\nappendWindowsPath=false' to /etc/wsl.conf and restart the WSL distribution.",
			Verification: "grep -A3 '\\[interop\\]' /etc/wsl.conf && echo \"$PATH\"",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/wsl-config"},
			MandatoryIn:  wslOnly, Applicable: appWSLOnly,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				cfgApp, okCfg, _ := ctx.obsBool("wsl.append_windows_path")
				winPathN, okRT, _ := ctx.obsInt("wsl.runtime_windows_path_entries")
				if (okCfg && cfgApp) || (okRT && winPathN > 0) {
					return evalOutcome{
						Status:     domain.ControlFail,
						Actual:     fmt.Sprintf("config_append=%t runtime_win_path_entries=%d", cfgApp, winPathN),
						Reason:     "Windows PATH integration is enabled in configuration or active in the current Linux PATH",
						Confidence: "high",
					}
				}
				if !okCfg {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/etc/wsl.conf appendWindowsPath setting was not observed", Confidence: "low"}
				}
				if !okRT {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "config_append=false runtime_win_path_entries=unknown", Reason: "runtime Linux PATH inspection was not observed; persistent config alone cannot confirm runtime PATH", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "config_append=false runtime_win_path_entries=0", Reason: "Windows PATH integration is disabled in configuration and absent from current PATH", Confidence: "high"}
			},
		},
		{
			ID: "LASA-WSL-003", Version: "2", Domain: "wsl", Severity: "high",
			Title:        "WSL Windows DrvFs mounts enforce Linux permission metadata (or no Windows drives mounted)",
			Expected:     "Mount table observed AND wsl.windows_mounts_without_metadata = 0 AND (wsl.automount_enabled = false OR wsl.automount_metadata = true)",
			Explanation:  "Verifies both /etc/wsl.conf automount settings and live /proc/self/mountinfo DrvFs/9p mounts. Disabling automount in /etc/wsl.conf does not pass if manual Windows mounts exist without metadata, and missing mount evidence reports UNKNOWN rather than PASS. Note that DrvFs metadata reflects Linux-side permission bits and does not verify Windows NTFS ACL enforcement.",
			Impact:       "Files stored on Windows mounts without DrvFs metadata default to permissive 0777 bits, weakening Linux tool permission checks.",
			Remediation:  "Disable automount ('[automount]\\nenabled=false') and unmount manual DrvFs mounts, or enable metadata ('options = \"metadata,umask=22,fmask=11\"') in /etc/wsl.conf and restart the distribution.",
			Verification: "grep -E ' (9p|drvfs) ' /proc/self/mountinfo",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/file-permissions"},
			Limitations:  []string{"DrvFs metadata controls Linux-side permission representation only; effective Windows NTFS ACLs remain enforced by the Windows host outside LASA's scope."},
			MandatoryIn:  wslOnly, Applicable: appWSLOnly,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				autoEn, okAuto, _ := ctx.obsBool("wsl.automount_enabled")
				meta, okMeta, _ := ctx.obsBool("wsl.automount_metadata")
				noMetaCount, okNoMeta, _ := ctx.obsInt("wsl.windows_mounts_without_metadata")
				winMounts, okWinMounts, _ := ctx.obsInt("wsl.windows_mounts")

				// Live mounted Windows drives without metadata ALWAYS fail, even if automount=false in /etc/wsl.conf.
				if okNoMeta && noMetaCount > 0 {
					return evalOutcome{
						Status:     domain.ControlFail,
						Actual:     fmt.Sprintf("automount=%t metadata=%t live_win_mounts=%d mounts_without_metadata=%d", autoEn, meta, winMounts, noMetaCount),
						Reason:     "active Windows DrvFs/9p mount(s) observed without Linux permission metadata",
						Confidence: "high",
					}
				}
				if !okAuto || !okMeta || !okNoMeta {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     fmt.Sprintf("config_ok=%t mounts_observed=%t", okAuto && okMeta, okNoMeta),
						Reason:     "WSL /etc/wsl.conf or /proc/self/mountinfo Windows-mount evidence was not observed; missing mount data never passes",
						Confidence: "low",
					}
				}
				if !autoEn {
					if !okWinMounts {
						return evalOutcome{
							Status:     domain.ControlUnknown,
							Actual:     "automount=false live_win_mounts=unknown",
							Reason:     "automount is disabled in /etc/wsl.conf, but live Windows mount count was not observed",
							Confidence: "low",
						}
					}
					if winMounts == 0 {
						return evalOutcome{Status: domain.ControlPass, Actual: "automount=false live_win_mounts=0", Reason: "Windows automounting is disabled and zero live Windows DrvFs mounts were observed", Confidence: "high"}
					}
					return evalOutcome{Status: domain.ControlPass, Actual: fmt.Sprintf("automount=false live_win_mounts=%d (all with metadata)", winMounts), Reason: "all observed Windows mounts include Linux metadata option", Confidence: "high"}
				}
				if meta && noMetaCount == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: fmt.Sprintf("automount=true metadata=true live_win_mounts=%d", winMounts), Reason: "WSL automount and all observed Windows mounts enforce Linux metadata permissions", Confidence: "high"}
				}
				return evalOutcome{
					Status:     domain.ControlFail,
					Actual:     fmt.Sprintf("automount=%t metadata=%t mounts_without_metadata=%d", autoEn, meta, noMetaCount),
					Reason:     "WSL automount is enabled without DrvFs metadata option in /etc/wsl.conf",
					Confidence: "high",
				}
			},
		},
		{
			ID: "LASA-WSL-004", Version: "1", Domain: "wsl", Severity: "medium",
			Title:        "WSL uses WSL2 architecture (isolated Linux kernel VM) rather than legacy WSL1",
			Expected:     "platform.wsl_version = 2",
			Explanation:  "WSL2 runs a real Linux kernel inside a lightweight VM with namespaces and cgroups, whereas WSL1 translates syscalls on the Windows kernel without full Linux isolation.",
			Impact:       "WSL1 lacks native Linux kernel namespaces, seccomp, and complete procfs security controls.",
			Remediation:  "Upgrade the distribution to WSL2 from Windows: 'wsl --set-version <distro> 2'.",
			Verification: "uname -r",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/compare-versions"},
			MandatoryIn:  wslOnly, Applicable: appWSLOnly,
			Evaluate: evalEq("platform.wsl_version", "2"),
		},
		{
			ID: "LASA-WSL-005", Version: "2", Domain: "wsl", Severity: "low",
			Title:        "WSL systemd support enabled and active for native service and logging controls",
			Expected:     "wsl.systemd_enabled = true AND wsl.systemd_runtime_active = true",
			Explanation:  "Checks [boot] systemd=true in /etc/wsl.conf and verifies PID 1 is running systemd inside WSL2.",
			Impact:       "Without systemd, native service sandboxing and journald logging are inactive in WSL2.",
			Remediation:  "Add '[boot]\\nsystemd=true' to /etc/wsl.conf and terminate/restart the WSL2 distribution.",
			Verification: "grep -A2 '\\[boot\\]' /etc/wsl.conf && cat /proc/1/comm",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/systemd"},
			MandatoryIn:  hardenedOnly,
			Applicable: func(c *EvalContext) (bool, string) {
				if ok, r := appWSLOnly(c); !ok {
					return false, r
				}
				if c.obsVal("platform.wsl_version") == "1" {
					return false, "WSL1 does not support systemd"
				}
				return true, ""
			},
			Evaluate: func(ctx *EvalContext) evalOutcome {
				cfg, okCfg, _ := ctx.obsBool("wsl.systemd_enabled")
				rt, okRT, _ := ctx.obsBool("wsl.runtime_systemd_active")
				if (okCfg && !cfg) || (okRT && !rt) {
					return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("config=%t runtime=%t", cfg, rt), Reason: "WSL systemd is disabled in /etc/wsl.conf or not active as PID 1", Confidence: "high"}
				}
				if !okCfg || !okRT {
					return evalOutcome{Status: domain.ControlUnknown, Actual: fmt.Sprintf("config_observed=%t runtime_observed=%t", okCfg, okRT), Reason: "both /etc/wsl.conf systemd setting and PID 1 runtime state are required to confirm WSL systemd enforcement", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: fmt.Sprintf("config=%t runtime=%t", cfg, rt), Reason: "WSL systemd is enabled and active", Confidence: "high"}
			},
		},
		{
			ID: "LASA-WSL-006", Version: "1", Domain: "wsl", Severity: "medium",
			Title:        "Saved /etc/wsl.conf matches active WSL runtime state (no pending-restart drift)",
			Expected:     "wsl.config_runtime_drift_count = 0",
			Explanation:  "Detects divergence between saved /etc/wsl.conf settings (interop, automount, appendWindowsPath, systemd) and live runtime state (binfmt_misc/WSLInterop, active DrvFs mounts, PATH, PID 1).",
			Impact:       "Hardening edits written to /etc/wsl.conf do not take effect until the WSL distribution is restarted.",
			Remediation:  "Terminate and restart this specific WSL distribution from Windows ('wsl --terminate <distro>') so saved /etc/wsl.conf changes apply.",
			Verification: "lasa scan --baseline wsl --verbose",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/wsl-config"},
			MandatoryIn:  wslOnly, Applicable: appWSLOnly,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				n, ok, _ := ctx.obsInt("wsl.config_runtime_drift_count")
				if !ok {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "WSL config-vs-runtime drift could not be evaluated", Confidence: "low"}
				}
				if n == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "0 drift items", Reason: "saved /etc/wsl.conf settings match active WSL runtime state", Confidence: "high"}
				}
				detail := ctx.obsVal("wsl.config_runtime_drift_detail")
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("%d drift item(s)", n), Reason: "saved /etc/wsl.conf differs from active WSL runtime state (restart may be pending): " + detail, Confidence: "high"}
			},
		},
		{
			ID: "LASA-WSL-007", Version: "1", Domain: "wsl", Severity: "medium",
			Title:        "WSL2 Linux guest has an active runtime inbound firewall (Windows host firewall not assumed)",
			Expected:     "firewall.active = true AND firewall.default_input_deny = true",
			Explanation:  "Evaluates live Linux kernel netfilter state inside WSL2. In mirrored or bridged WSL2 networking modes, Linux services can be directly reachable beyond loopback, and LASA cannot verify Windows host Defender Firewall rules from inside the Linux guest.",
			Impact:       "Without guest-side filtering, listening services inside WSL2 rely solely on unverified Windows host firewall controls.",
			Remediation:  "Configure nftables or iptables inside WSL2 with default-deny inbound rules, and separately verify Windows host firewall rules on the Windows host.",
			Verification: "sudo nft list ruleset",
			References:   []string{"https://learn.microsoft.com/en-us/windows/wsl/networking"},
			Limitations:  []string{"Assesses the Linux WSL2 guest firewall only; Windows host Hyper-V and Windows Defender Firewall controls are outside Linux scanner scope."},
			MandatoryIn:  hardenedOnly,
			Applicable: func(c *EvalContext) (bool, string) {
				if ok, r := appWSLOnly(c); !ok {
					return false, r
				}
				if c.obsVal("platform.wsl_version") == "1" {
					return false, "WSL1 does not run a Linux netfilter stack"
				}
				return true, ""
			},
			Evaluate: func(ctx *EvalContext) evalOutcome {
				active, okAct, _ := ctx.obsBool("firewall.active")
				deny, okDeny, _ := ctx.obsBool("firewall.default_input_deny")
				if !okAct || !okDeny {
					return evalOutcome{Status: domain.ControlUnknown, Actual: fmt.Sprintf("active=%t default_input_deny=%t", active, deny), Reason: "WSL2 Linux guest kernel firewall state could not be verified (elevated NET_ADMIN / root may be required)", Confidence: "low"}
				}
				if active && deny {
					return evalOutcome{Status: domain.ControlPass, Actual: "active=true default_input_deny=true", Reason: "WSL2 Linux guest has an active default-deny inbound firewall (Windows host firewall not verified)", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("active=%t default_input_deny=%t", active, deny), Reason: "WSL2 Linux guest lacks an active default-deny inbound firewall", Confidence: "high"}
			},
		},
	}
}

// Catalog returns every original control. Legacy aliases and composite
// selections are resolved at policy load time, never emitted as extra results.
func Catalog() []ControlSpec {
	out := linuxCatalog()
	out = append(out, WindowsCatalog()...)
	return append(out, DarwinCatalog()...)
}

func linuxCatalog() []ControlSpec {
	out := baseCatalog()
	out = append(out, extendedCatalog()...)
	out = append(out, linuxV2Catalog()...)
	out = append(out, linuxV3Catalog()...)
	return append(out, linuxV4Catalog()...)
}

// CatalogForOS avoids building two unrelated catalogs during a scan.
// Empty OS is the legacy Linux representation.
func CatalogForOS(hostOS string) []ControlSpec {
	switch strings.ToLower(strings.TrimSpace(hostOS)) {
	case "", "linux":
		return linuxCatalog()
	case "windows":
		return WindowsCatalog()
	case "darwin":
		return DarwinCatalog()
	default:
		return nil
	}
}
