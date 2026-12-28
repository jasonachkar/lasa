// Package controlspec holds pure, zero-dependency declarative definitions for
// LASA's v4 cross-platform security controls and their corresponding read-only
// evidence collectors. Sharing these tables guarantees zero key drift and zero
// orphaned controls between collectors and the assessment engine.
package controlspec

// SourceKind identifies how a read-only collector gathers a control's evidence.
type SourceKind string

const (
	// Linux sources
	LinuxSysctl         SourceKind = "linux_sysctl"          // /proc/sys/... path (relative to Proc root)
	LinuxModprobe       SourceKind = "linux_modprobe"        // /etc/modprobe.d/* + /proc/modules effective disable check
	LinuxConfigKV       SourceKind = "linux_config_kv"       // /etc/... directive key=val / key val check
	LinuxConfigPresence SourceKind = "linux_config_presence" // /etc/... credential directive presence only (configured/absent)
	LinuxFileMode       SourceKind = "linux_file_mode"       // /etc/... or /var/... max octal mode + root owner check
	LinuxSysFile        SourceKind = "linux_sys_file"        // /sys/... read-only attribute check
	LinuxUnitEnabled    SourceKind = "linux_unit_enabled"    // systemd enablement link for any of the comma-separated units

	// Windows sources
	WinRegDWORD  SourceKind = "win_reg_dword"  // HKLM/HKCU DWORD policy value
	WinRegString SourceKind = "win_reg_string" // HKLM/HKCU String policy value

	// macOS sources
	MacSysctl   SourceKind = "mac_sysctl"    // IntSysctls[Target]
	MacPlist    SourceKind = "mac_plist"     // ReadPlist(Path)[Target]
	MacFileMode SourceKind = "mac_file_mode" // Stat(Path) max octal mode + root owner check
)

// EvalKind specifies how the collected observation value is evaluated.
type EvalKind string

const (
	EvalEq    EvalKind = "eq"
	EvalNotEq EvalKind = "neq"
	EvalMin   EvalKind = "min"
	EvalMax   EvalKind = "max"
	EvalRange EvalKind = "range"
	EvalBool  EvalKind = "bool"
)

// V4Item defines one genuine, OS-documented security control and its exact
// read-only evidence source.
type V4Item struct {
	ID          string
	Domain      string
	Severity    string
	Title       string
	Key         string
	SourceKind  SourceKind
	Root        string // Windows hive (HKLM/HKCU) or Linux/macOS path prefix
	Path        string // File/registry path
	Target      string // Directive name / registry value / module name / plist key
	Eval        EvalKind
	Want        string
	Num         int
	Baselines   []string
	NativeOnly  bool
	Remediation string
	Ref         string
}
