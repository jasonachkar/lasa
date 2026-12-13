// Package authz implements a reusable, deterministic, pure-Go model of
// effective Linux filesystem and resource authorization.
//
// It evaluates real/effective/saved/fs UIDs and GIDs, supplementary groups,
// Unix mode bits, POSIX ACLs (including mask and default ACLs), parent
// directory traversal (+x), sticky bit, SUID/SGID, process and file Linux
// capabilities, user-namespace UID/GID mappings, mount restrictions
// (ro/nosuid/nodev/noexec), immutable/append-only file attributes, and MAC
// confinement state.
//
// It never mutates host state and explicitly reports Unknown or Conditional
// when required evidence (such as parent directories or opaque MAC policy) is
// unavailable.
package authz

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// Linux capability bit numbers (from linux/capability.h).
const (
	CapChown         uint = 0
	CapDACOverride   uint = 1
	CapDACReadSearch uint = 2
	CapFOwner        uint = 3
	CapFSetID        uint = 4
	CapSetGID        uint = 6
	CapSetUID        uint = 7
	CapNetBindSvc    uint = 10
	CapNetAdmin      uint = 12
	CapNetRaw        uint = 13
	CapSysPtrace     uint = 19
	CapSysAdmin      uint = 21
	CapAuditControl  uint = 30
	CapBPF           uint = 39
)

// Outcome is the conservative result of an authorization query.
type Outcome string

const (
	OutcomeAllow       Outcome = "allow"
	OutcomeDeny        Outcome = "deny"
	OutcomeConditional Outcome = "conditional"
	OutcomeUnknown     Outcome = "unknown"
)

// AccessMode specifies the requested Linux filesystem operation.
type AccessMode uint8

const (
	AccessRead    AccessMode = 0o4
	AccessWrite   AccessMode = 0o2
	AccessExecute AccessMode = 0o1
)

func (m AccessMode) String() string {
	switch m {
	case AccessRead:
		return "read"
	case AccessWrite:
		return "write"
	case AccessExecute:
		return "execute"
	default:
		return "unknown"
	}
}

// IDMapping represents one line of /proc/<pid>/uid_map or gid_map:
// inside_id outside_id length.
type IDMapping struct {
	InsideID  uint32
	OutsideID uint32
	Length    uint32
}

// Subject describes the Linux actor whose effective access is evaluated.
type Subject struct {
	RealUID      uint32
	EffectiveUID uint32
	SavedUID     uint32
	FSUID        uint32
	HasFSUID     bool

	RealGID      uint32
	EffectiveGID uint32
	SavedGID     uint32
	FSGID        uint32
	HasFSGID     bool

	SupplementaryGIDs []uint32

	CapEffective uint64
	CapPermitted uint64
	CapBounding  uint64

	UserNamespace string
	UIDMap        []IDMapping
	GIDMap        []IDMapping

	// MACState: "unconfined", "complain", "enforcing", "permissive", or ""/"unknown".
	MACSystem string // "apparmor", "selinux", "none", ""
	MACState  string
	MACLabel  string
}

func (s Subject) fsuid() uint32 {
	if s.HasFSUID {
		return s.FSUID
	}
	return s.EffectiveUID
}

func (s Subject) fsgid() uint32 {
	if s.HasFSGID {
		return s.FSGID
	}
	return s.EffectiveGID
}

// HasCap reports whether the subject holds capability bit c in its effective set.
func (s Subject) HasCap(c uint) bool {
	if c >= 64 {
		return false
	}
	return (s.CapEffective & (uint64(1) << c)) != 0
}

// InGroup reports whether gid matches effective/fs GID or any supplementary group.
func (s Subject) InGroup(gid uint32) bool {
	if s.fsgid() == gid || s.EffectiveGID == gid {
		return true
	}
	for _, g := range s.SupplementaryGIDs {
		if g == gid {
			return true
		}
	}
	return false
}

// IsInitialNSRoot reports whether the subject has UID 0 mapped to host UID 0
// (or no user-namespace remapping was observed and UID is 0).
func (s Subject) IsInitialNSRoot() bool {
	if s.fsuid() != 0 {
		return false
	}
	if len(s.UIDMap) == 0 {
		return true
	}
	for _, m := range s.UIDMap {
		if m.InsideID == 0 && m.Length > 0 {
			return m.OutsideID == 0
		}
	}
	return false
}

// ACLTag enumerates POSIX.1e ACL entry types.
type ACLTag string

const (
	ACLUserObj  ACLTag = "user_obj"
	ACLUser     ACLTag = "user"
	ACLGroupObj ACLTag = "group_obj"
	ACLGroup    ACLTag = "group"
	ACLMask     ACLTag = "mask"
	ACLOther    ACLTag = "other"
)

// ACLEntry represents one POSIX ACL entry.
type ACLEntry struct {
	Tag     ACLTag
	ID      uint32 // used for ACLUser and ACLGroup
	Perms   uint8  // r=4, w=2, x=1
	Default bool
}

// MountInfo describes security-relevant mount flags governing a path.
type MountInfo struct {
	Target   string
	ReadOnly bool
	NoSUID   bool
	NoDev    bool
	NoExec   bool
}

// FileMeta describes a file or directory node evaluated by the authz engine.
type FileMeta struct {
	Path      string
	IsDir     bool
	IsSymlink bool
	Mode      uint32 // full mode bits including 07777 (SUID/SGID/sticky/rwx)
	UID       uint32
	GID       uint32

	// ACLKnown should be true when ACL absence or presence was verified.
	// If ACLKnown is false and ExtendedACLPresent is true, POSIX ACL grant/deny
	// cannot be fully determined and may yield Conditional/Unknown.
	ACLKnown           bool
	ExtendedACLPresent bool
	ACL                []ACLEntry

	// Immutable / append-only ext/xfs attributes (FS_IMMUTABLE_FL / FS_APPEND_FL).
	Immutable  bool
	AppendOnly bool

	// File capabilities (security.capability) and mount context.
	FileCapPermitted uint64
	FileCapEffective bool
	Mount            *MountInfo
}

// Decision is the evidence-backed result of an effective Linux authorization query.
type Decision struct {
	Outcome               Outcome  `json:"outcome"`
	Action                string   `json:"action"`
	Path                  string   `json:"path"`
	Reason                string   `json:"reason"`
	GrantingMechanisms    []string `json:"granting_mechanisms,omitempty"`
	RestrictingMechanisms []string `json:"restricting_mechanisms,omitempty"`
	MissingEvidence       []string `json:"missing_evidence,omitempty"`
	NamespaceScope        string   `json:"namespace_scope,omitempty"`
}

// CanTraverse evaluates whether subject s can traverse every ancestor directory
// in ancestors (ordered from root "/" down to the target's parent directory).
// If targetPath is nested deeper than "/", missing ancestor metadata produces
// Unknown rather than a false Allow.
func CanTraverse(s Subject, targetPath string, ancestors []FileMeta) Decision {
	clean := path.Clean(targetPath)
	dec := Decision{
		Action:         "traverse",
		Path:           clean,
		NamespaceScope: s.UserNamespace,
	}
	if clean == "/" || clean == "." {
		dec.Outcome = OutcomeAllow
		dec.Reason = "root directory requires no parent traversal"
		return dec
	}

	wantParents := parentDirs(clean)
	byPath := make(map[string]FileMeta, len(ancestors))
	for _, a := range ancestors {
		byPath[path.Clean(a.Path)] = a
	}

	var missing []string
	for _, p := range wantParents {
		meta, ok := byPath[p]
		if !ok {
			missing = append(missing, "missing_ancestor:"+p)
			continue
		}
		if !meta.IsDir {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "non_directory_ancestor:"+p)
			dec.Reason = fmt.Sprintf("ancestor %s is not a directory", p)
			return dec
		}
		step := evalDACAndACL(s, meta, AccessExecute)
		if step.Outcome == OutcomeDeny {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, fmt.Sprintf("ancestor_no_search:%s(%s)", p, step.Reason))
			dec.Reason = fmt.Sprintf("cannot traverse ancestor directory %s: %s", p, step.Reason)
			return dec
		}
		if step.Outcome == OutcomeUnknown {
			missing = append(missing, fmt.Sprintf("ancestor_acl_unknown:%s", p))
		}
	}

	if len(missing) > 0 {
		dec.Outcome = OutcomeUnknown
		dec.MissingEvidence = missing
		dec.Reason = "incomplete ancestor directory metadata prevents confirming traversal"
		return dec
	}
	dec.Outcome = OutcomeAllow
	dec.GrantingMechanisms = append(dec.GrantingMechanisms, "ancestor_search_permitted")
	dec.Reason = fmt.Sprintf("all %d ancestor directories permit traversal", len(wantParents))
	return dec
}

// CanRead evaluates effective read permission on target given its ancestor directories.
func CanRead(s Subject, target FileMeta, ancestors []FileMeta) Decision {
	return evaluateAccess(s, target, ancestors, AccessRead)
}

// CanWrite evaluates effective write permission on target given its ancestor directories.
func CanWrite(s Subject, target FileMeta, ancestors []FileMeta) Decision {
	return evaluateAccess(s, target, ancestors, AccessWrite)
}

// CanExecute evaluates effective execute permission on target given its ancestor directories.
func CanExecute(s Subject, target FileMeta, ancestors []FileMeta) Decision {
	return evaluateAccess(s, target, ancestors, AccessExecute)
}

// CanUnlinkInDir evaluates whether subject s can unlink or rename an entry
// owned by entryUID inside parentDir (modeling the POSIX sticky bit 01000).
func CanUnlinkInDir(s Subject, parentDir FileMeta, entryUID uint32, ancestors []FileMeta) Decision {
	dec := evaluateAccess(s, parentDir, ancestors, AccessWrite)
	dec.Action = "unlink"
	if dec.Outcome == OutcomeDeny || dec.Outcome == OutcomeUnknown {
		return dec
	}
	if parentDir.Mode&0o1000 != 0 {
		// Sticky bit set: only file owner, dir owner, or CAP_FOWNER/host-root may unlink.
		if s.fsuid() != entryUID && s.fsuid() != parentDir.UID && !s.HasCap(CapFOwner) && !s.IsInitialNSRoot() {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "sticky_bit")
			dec.Reason = fmt.Sprintf("parent directory %s has sticky bit set and subject uid=%d owns neither entry (uid=%d) nor directory (uid=%d)", parentDir.Path, s.fsuid(), entryUID, parentDir.UID)
			return dec
		}
		dec.GrantingMechanisms = append(dec.GrantingMechanisms, "sticky_bit_satisfied")
	}
	return dec
}

// EffectiveExecPrivilege summarizes privilege elevation that occurs if s executes target.
type EffectiveExecPrivilege struct {
	Allowed             bool     `json:"allowed"`
	ElevatesUID         bool     `json:"elevates_uid"`
	TargetUID           uint32   `json:"target_uid"`
	ElevatesGID         bool     `json:"elevates_gid"`
	TargetGID           uint32   `json:"target_gid"`
	GrantsFileCaps      bool     `json:"grants_file_caps"`
	BlockedByMountFlags []string `json:"blocked_by_mount_flags,omitempty"`
}

// EvaluateExecPrivilege assesses whether executing target grants SUID/SGID or
// file capabilities after accounting for mount nosuid/noexec flags.
func EvaluateExecPrivilege(s Subject, target FileMeta, ancestors []FileMeta) EffectiveExecPrivilege {
	res := EffectiveExecPrivilege{
		TargetUID: s.EffectiveUID,
		TargetGID: s.EffectiveGID,
	}
	execDec := CanExecute(s, target, ancestors)
	if execDec.Outcome == OutcomeDeny {
		if target.Mount != nil && target.Mount.NoExec {
			res.BlockedByMountFlags = append(res.BlockedByMountFlags, "noexec")
		}
		return res
	}
	res.Allowed = execDec.Outcome == OutcomeAllow || execDec.Outcome == OutcomeConditional
	if target.Mount != nil && target.Mount.NoSUID {
		if target.Mode&(0o4000|0o2000) != 0 || target.FileCapPermitted != 0 {
			res.BlockedByMountFlags = append(res.BlockedByMountFlags, "nosuid")
		}
		return res
	}
	if target.Mode&0o4000 != 0 && target.UID != s.EffectiveUID {
		res.ElevatesUID = true
		res.TargetUID = target.UID
	}
	if target.Mode&0o2000 != 0 && target.GID != s.EffectiveGID {
		res.ElevatesGID = true
		res.TargetGID = target.GID
	}
	if target.FileCapPermitted != 0 {
		res.GrantsFileCaps = true
	}
	return res
}

func evaluateAccess(s Subject, target FileMeta, ancestors []FileMeta, mode AccessMode) Decision {
	clean := path.Clean(target.Path)
	dec := Decision{
		Action:         mode.String(),
		Path:           clean,
		NamespaceScope: s.UserNamespace,
	}

	// 1. Mount restrictions (hard kernel enforcement that even root/CAP_DAC_OVERRIDE cannot bypass)
	if target.Mount != nil {
		if mode == AccessWrite && target.Mount.ReadOnly {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mount_ro")
			dec.Reason = fmt.Sprintf("mount %s is read-only", target.Mount.Target)
			return dec
		}
		if mode == AccessExecute && !target.IsDir && target.Mount.NoExec {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mount_noexec")
			dec.Reason = fmt.Sprintf("mount %s has noexec flag", target.Mount.Target)
			return dec
		}
	}

	// 2. Immutable file attribute prevents writes even for UID 0 / CAP_DAC_OVERRIDE
	if mode == AccessWrite && target.Immutable {
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "fs_immutable")
		dec.Reason = "file has immutable (FS_IMMUTABLE_FL) attribute set"
		return dec
	}

	// 3. Ancestor directory traversal check
	trav := CanTraverse(s, clean, ancestors)
	if trav.Outcome == OutcomeDeny {
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, trav.RestrictingMechanisms...)
		dec.Reason = trav.Reason
		return dec
	}
	if trav.Outcome == OutcomeUnknown {
		dec.MissingEvidence = append(dec.MissingEvidence, trav.MissingEvidence...)
	}

	// 4. Target DAC + POSIX ACL + capability evaluation
	dac := evalDACAndACL(s, target, mode)
	dec.GrantingMechanisms = append(dec.GrantingMechanisms, dac.GrantingMechanisms...)
	dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, dac.RestrictingMechanisms...)
	dec.MissingEvidence = append(dec.MissingEvidence, dac.MissingEvidence...)

	if dac.Outcome == OutcomeDeny {
		dec.Outcome = OutcomeDeny
		dec.Reason = dac.Reason
		return dec
	}

	// 5. Append-only allows append writes only, not arbitrary overwrite
	if mode == AccessWrite && target.AppendOnly {
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "fs_append_only")
		dec.Outcome = OutcomeConditional
		dec.Reason = dac.Reason + "; however FS_APPEND_FL restricts writes to append-only"
		return dec
	}

	// 6. Incomplete ancestor or ACL evidence cannot become an unconditional Allow
	if len(dec.MissingEvidence) > 0 || dac.Outcome == OutcomeUnknown {
		dec.Outcome = OutcomeUnknown
		dec.Reason = "required traversal or POSIX ACL metadata is missing"
		return dec
	}

	// 7. MAC confinement: enforcing AppArmor/SELinux can deny access even when DAC permits it.
	// Without parsing the full binary MAC policy for this exact path, an enforcing MAC profile
	// makes DAC-permitted access Conditional rather than guaranteed Allow.
	if strings.EqualFold(s.MACState, "enforcing") {
		dec.Outcome = OutcomeConditional
		macDesc := s.MACSystem
		if macDesc == "" {
			macDesc = "mac"
		}
		if s.MACLabel != "" {
			macDesc += ":" + s.MACLabel
		}
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mac_enforcing:"+macDesc)
		dec.Reason = fmt.Sprintf("DAC permits %s (%s), subject to enforcing MAC policy (%s)", mode.String(), dac.Reason, macDesc)
		return dec
	}

	dec.Outcome = OutcomeAllow
	dec.Reason = dac.Reason
	return dec
}

func evalDACAndACL(s Subject, target FileMeta, mode AccessMode) Decision {
	dec := Decision{Action: mode.String(), Path: target.Path}
	need := uint8(mode)
	fsuid := s.fsuid()

	// Capability overrides (Linux kernel generic_permission semantics):
	// - CAP_DAC_OVERRIDE bypasses read/write on all files and execute on directories,
	//   and bypasses execute on regular files only if at least one execute bit (0111) is set.
	// - CAP_DAC_READ_SEARCH bypasses read on files and read+execute on directories.
	if s.HasCap(CapDACOverride) {
		if mode != AccessExecute || target.IsDir || (target.Mode&0o111) != 0 {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, "CAP_DAC_OVERRIDE")
			dec.Reason = "permitted via CAP_DAC_OVERRIDE"
			return dec
		}
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "no_execute_bit_for_dac_override")
		dec.Reason = "CAP_DAC_OVERRIDE requires at least one execute bit (0111) on regular files"
		return dec
	}
	if s.HasCap(CapDACReadSearch) {
		if mode == AccessRead || (mode == AccessExecute && target.IsDir) {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, "CAP_DAC_READ_SEARCH")
			dec.Reason = "permitted via CAP_DAC_READ_SEARCH"
			return dec
		}
	}

	// Host root without explicit capability drop defaults to CAP_DAC_OVERRIDE only when
	// CapEffective is explicitly populated; if CapEffective == 0 we do NOT assume root bypass!
	// (Callers modeling UID 0 with full caps set CapEffective appropriately.)

	// POSIX.1e ACL evaluation precedence:
	// 1. Owner match (ACL_USER_OBJ / owner mode bits) - NOT masked by ACL_MASK
	if fsuid == target.UID {
		perms := uint8((target.Mode >> 6) & 0o7)
		if perms&need == need {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("owner_mode:%04o", target.Mode&0o7777))
			dec.Reason = fmt.Sprintf("owner uid=%d has %s bit in mode %04o", fsuid, mode.String(), target.Mode&0o7777)
			return dec
		}
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, fmt.Sprintf("owner_mode_denied:%04o", target.Mode&0o7777))
		dec.Reason = fmt.Sprintf("owner uid=%d lacks %s bit in mode %04o", fsuid, mode.String(), target.Mode&0o7777)
		return dec
	}

	// If extended ACLs exist on the file but were not collected, we cannot rule out a
	// named-user or named-group ACL grant/restriction -> Unknown.
	if target.ExtendedACLPresent && !target.ACLKnown {
		dec.Outcome = OutcomeUnknown
		dec.MissingEvidence = append(dec.MissingEvidence, "extended_posix_acl_uncollected:"+target.Path)
		dec.Reason = "extended POSIX ACL is present on target but entries were not collected"
		return dec
	}

	// Determine ACL mask (if extended ACL entries are supplied)
	hasMask := false
	var maskPerms uint8 = 0o7
	for _, e := range target.ACL {
		if !e.Default && e.Tag == ACLMask {
			hasMask = true
			maskPerms = e.Perms & 0o7
			break
		}
	}

	// 2. Named user ACL entry (ACL_USER) masked by ACL_MASK
	for _, e := range target.ACL {
		if !e.Default && e.Tag == ACLUser && e.ID == fsuid {
			eff := e.Perms & 0o7
			if hasMask {
				eff &= maskPerms
			}
			if eff&need == need {
				dec.Outcome = OutcomeAllow
				dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("acl_user:%d", fsuid))
				dec.Reason = fmt.Sprintf("POSIX ACL user:%d grants %s (after mask %o)", fsuid, mode.String(), maskPerms)
				return dec
			}
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, fmt.Sprintf("acl_user_denied:%d", fsuid))
			dec.Reason = fmt.Sprintf("POSIX ACL user:%d denies %s (after mask %o)", fsuid, mode.String(), maskPerms)
			return dec
		}
	}

	// 3. Group matching (ACL_GROUP_OBJ + all matching ACL_GROUP entries; union of matching group perms, masked by ACL_MASK)
	groupMatched := false
	var groupUnion uint8
	if s.InGroup(target.GID) {
		groupMatched = true
		gPerms := uint8((target.Mode >> 3) & 0o7)
		// When an extended ACL with a mask is present, the mode group bits reflect the mask,
		// so prefer explicit ACL_GROUP_OBJ entry when present.
		for _, e := range target.ACL {
			if !e.Default && e.Tag == ACLGroupObj {
				gPerms = e.Perms & 0o7
				break
			}
		}
		if hasMask {
			gPerms &= maskPerms
		}
		groupUnion |= gPerms
	}
	for _, e := range target.ACL {
		if !e.Default && e.Tag == ACLGroup && s.InGroup(e.ID) {
			groupMatched = true
			gp := e.Perms & 0o7
			if hasMask {
				gp &= maskPerms
			}
			groupUnion |= gp
		}
	}
	if groupMatched {
		if groupUnion&need == need {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, "group_or_acl_group")
			dec.Reason = fmt.Sprintf("group membership grants %s (effective group perms %o)", mode.String(), groupUnion)
			return dec
		}
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "group_mode_denied")
		dec.Reason = fmt.Sprintf("matched group(s) lack %s bit (effective group perms %o)", mode.String(), groupUnion)
		return dec
	}

	// 4. Other (world) permission bits
	otherPerms := uint8(target.Mode & 0o7)
	if otherPerms&need == need {
		dec.Outcome = OutcomeAllow
		dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("other_mode:%04o", target.Mode&0o7777))
		dec.Reason = fmt.Sprintf("world/other bits in mode %04o grant %s", target.Mode&0o7777, mode.String())
		return dec
	}
	dec.Outcome = OutcomeDeny
	dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, fmt.Sprintf("other_mode_denied:%04o", target.Mode&0o7777))
	dec.Reason = fmt.Sprintf("world/other bits in mode %04o deny %s", target.Mode&0o7777, mode.String())
	return dec
}

// ParseIDMap parses /proc/<pid>/uid_map or gid_map text into structured IDMappings.
func ParseIDMap(raw string) []IDMapping {
	var out []IDMapping
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		var in, outID, length uint32
		if _, err := fmt.Sscanf(fields[0]+" "+fields[1]+" "+fields[2], "%d %d %d", &in, &outID, &length); err == nil {
			out = append(out, IDMapping{InsideID: in, OutsideID: outID, Length: length})
		}
	}
	return out
}

// NonRootWritableAncestor checks whether any ancestor directory of targetPath is
// writable by an unprivileged subject (uid=65534, gid=65534, no caps), which
// enables binary/config replacement even if the target file itself is root-owned 0600!
func NonRootWritableAncestor(targetPath string, ancestors []FileMeta) []string {
	unpriv := Subject{
		RealUID: 65534, EffectiveUID: 65534, SavedUID: 65534, FSUID: 65534, HasFSUID: true,
		RealGID: 65534, EffectiveGID: 65534, SavedGID: 65534, FSGID: 65534, HasFSGID: true,
	}
	byPath := make(map[string]FileMeta, len(ancestors))
	for _, a := range ancestors {
		byPath[path.Clean(a.Path)] = a
	}
	var writable []string
	for _, p := range parentDirs(path.Clean(targetPath)) {
		meta, ok := byPath[p]
		if !ok {
			continue
		}
		// Skip world-writable sticky directories like /tmp only if sticky bit is set and owner is root
		dec := evalDACAndACL(unpriv, meta, AccessWrite)
		if dec.Outcome == OutcomeAllow && !(meta.Mode&0o1000 != 0 && meta.UID == 0) {
			writable = append(writable, p)
		}
	}
	sort.Strings(writable)
	return writable
}

func parentDirs(cleanPath string) []string {
	if cleanPath == "/" || cleanPath == "." || cleanPath == "" {
		return nil
	}
	var dirs []string
	cur := path.Dir(cleanPath)
	for {
		dirs = append(dirs, cur)
		if cur == "/" || cur == "." {
			break
		}
		next := path.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	// Reverse so order is "/" -> "/etc" -> "/etc/ssh"
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}
	return dirs
}
