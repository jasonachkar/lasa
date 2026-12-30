// Package authz implements a reusable, deterministic, pure-Go model of
// effective Linux filesystem and resource authorization.
//
// It evaluates real/effective/saved/fs UIDs and GIDs, supplementary groups,
// Unix mode bits, POSIX ACLs (including mask and default ACL inheritance),
// parent directory traversal (+x), sticky bit, SUID/SGID, process and file
// Linux capabilities scoped to user namespaces, user-namespace UID/GID
// mappings, mount namespaces, idmapped mounts, mount restrictions
// (ro/nosuid/nodev/noexec), filesystem-specific remote policies, immutable and
// append-only file attributes, directory entry create/unlink/rename/replace
// semantics, and MAC confinement state.
//
// It never mutates host state and explicitly reports Unknown or Conditional
// when required evidence (such as parent directories, user-namespace mappings,
// idmapped mount maps, extended ACLs, or opaque MAC policy) is unavailable.
package authz

import (
	"fmt"
	"path"
	"sort"
	"strconv"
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

// OverflowID is the Linux kernel fallback UID/GID for unmapped namespace IDs.
const OverflowID uint32 = 65534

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

// IDMapping represents one line of /proc/<pid>/uid_map, gid_map, or an idmapped mount map:
// inside_id outside_id length.
type IDMapping struct {
	InsideID  uint32 `json:"inside_id"`
	OutsideID uint32 `json:"outside_id"`
	Length    uint32 `json:"length"`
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

	UserNamespace  string
	InitialUserNS  string
	MountNamespace string
	UIDMap         []IDMapping
	GIDMap         []IDMapping

	// MACState: "unconfined", "complain", "enforcing", "permissive", or ""/"unknown".
	MACSystem string // "apparmor", "selinux", "landlock", "smack", "tomoyo", "none", ""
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

// InGroup reports whether gid matches the subject's Linux filesystem GID
// (fsgid, falling back to egid only when HasFSGID is false) or any
// supplementary group, matching Linux kernel in_group_p() VFS semantics.
func (s Subject) InGroup(gid uint32) bool {
	if s.fsgid() == gid {
		return true
	}
	for _, g := range s.SupplementaryGIDs {
		if g == gid {
			return true
		}
	}
	return false
}

// MapUIDToHost translates an in-namespace UID to its outside/host UID using UIDMap.
// Returns (hostUID, true) if mapped, or (OverflowID, false) if unmapped or UIDMap is absent.
func (s Subject) MapUIDToHost(insideUID uint32) (uint32, bool) {
	return TranslateID(insideUID, s.UIDMap)
}

// TranslateID maps an inside ID through a slice of IDMappings.
func TranslateID(id uint32, mappings []IDMapping) (uint32, bool) {
	for _, m := range mappings {
		if m.Length == 0 {
			continue
		}
		if id >= m.InsideID && uint64(id-m.InsideID) < uint64(m.Length) {
			return m.OutsideID + (id - m.InsideID), true
		}
	}
	return OverflowID, false
}

// InitialNSRootStatus evaluates whether the subject has verified UID 0 authority
// in the initial user namespace. Missing UID mapping evidence NEVER establishes
// initial-user-namespace root; it returns (false, OutcomeUnknown).
func (s Subject) InitialNSRootStatus() (bool, Outcome) {
	if s.fsuid() != 0 {
		return false, OutcomeDeny
	}
	if s.InitialUserNS != "" && s.UserNamespace != "" && s.UserNamespace != s.InitialUserNS {
		return false, OutcomeDeny
	}
	if len(s.UIDMap) == 0 {
		return false, OutcomeUnknown
	}
	hostUID, ok := s.MapUIDToHost(0)
	if !ok {
		return false, OutcomeDeny
	}
	if hostUID == 0 {
		return true, OutcomeAllow
	}
	return false, OutcomeDeny
}

// IsInitialNSRoot reports whether the subject has positively verified UID 0 mapped
// to host UID 0 in the initial user namespace. Missing UIDMap returns false.
func (s Subject) IsInitialNSRoot() bool {
	ok, outcome := s.InitialNSRootStatus()
	return ok && outcome == OutcomeAllow
}

// InUserNamespaceRoot reports whether the subject is UID 0 inside a non-initial
// (remapped) user namespace rather than host UID 0.
func (s Subject) InUserNamespaceRoot() bool {
	if s.fsuid() != 0 {
		return false
	}
	if s.InitialUserNS != "" && s.UserNamespace != "" && s.UserNamespace != s.InitialUserNS {
		return true
	}
	if len(s.UIDMap) == 0 {
		return false
	}
	hostUID, ok := s.MapUIDToHost(0)
	return !ok || hostUID != 0
}

// HasCapabilityForResource conservatively determines whether capability c held
// by subject s applies to a resource owned by resourceUserNS.
//
// Empty namespace identifiers NEVER establish initial-user-namespace authority.
// An observed 0->0 UID mapping alone is insufficient without matching the
// verified initial user namespace identity.
func (s Subject) HasCapabilityForResource(c uint, resourceUserNS string) Outcome {
	if !s.HasCap(c) {
		return OutcomeDeny
	}
	// Exact same verified user namespace: capability applies within its own namespace.
	if resourceUserNS != "" && s.UserNamespace != "" && resourceUserNS == s.UserNamespace {
		return OutcomeAllow
	}
	// Positively verified initial user namespace: capability applies across host
	// and child namespaces regardless of fsuid (e.g. non-root service with
	// ambient or file CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH).
	if s.UserNamespace != "" && s.InitialUserNS != "" && s.UserNamespace == s.InitialUserNS && len(s.UIDMap) > 0 {
		if hostZero, ok := s.MapUIDToHost(0); ok && hostZero == 0 {
			return OutcomeAllow
		}
		return OutcomeDeny
	}
	// Positively remapped user namespace targeting host/initial resource -> DENY.
	if s.InUserNamespaceRoot() {
		if resourceUserNS == "" {
			return OutcomeDeny
		}
		return OutcomeUnknown
	}
	if len(s.UIDMap) > 0 {
		if hostZero, ok := s.MapUIDToHost(0); !ok || hostZero != 0 {
			if resourceUserNS == "" {
				return OutcomeDeny
			}
			return OutcomeUnknown
		}
	}
	// Missing namespace identity, missing initial userns anchor, or unverified nested ancestry -> UNKNOWN.
	return OutcomeUnknown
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
	Tag     ACLTag `json:"tag"`
	ID      uint32 `json:"id,omitempty"` // used for ACLUser and ACLGroup
	Perms   uint8  `json:"perms"`        // r=4, w=2, x=1
	Default bool   `json:"default,omitempty"`
}

// MountInfo describes security-relevant mount flags governing a path.
type MountInfo struct {
	Target     string      `json:"target"`
	Namespace  string      `json:"namespace,omitempty"`
	Filesystem string      `json:"filesystem,omitempty"`
	ReadOnly   bool        `json:"read_only"`
	NoSUID     bool        `json:"nosuid"`
	NoDev      bool        `json:"nodev"`
	NoExec     bool        `json:"noexec"`
	IDMapped   bool        `json:"idmapped,omitempty"`
	IDMap      []IDMapping `json:"id_map,omitempty"`
}

// FileMeta describes a file or directory node evaluated by the authz engine.
type FileMeta struct {
	Path        string
	IsDir       bool
	IsSymlink   bool
	IsDevice    bool
	Mode        uint32 // full mode bits including 07777 (SUID/SGID/sticky/rwx)
	UID         uint32
	GID         uint32
	OwnerUserNS string // owning user namespace inode if known; "" implies initial user namespace

	// ACLKnown should be true when ACL absence or presence was verified.
	// If ACLKnown is false and ExtendedACLPresent is true, POSIX ACL grant/deny
	// cannot be fully determined and may yield Unknown.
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

// EffectiveNewObjectACL computes the POSIX access ACL and resulting mode bits
// inherited by a newly created file or directory inside parentDir.
// When parentDir carries Default ACL entries, umask is ignored per POSIX.1e
// and createMode intersects USER_OBJ, MASK (or GROUP_OBJ), and OTHER.
func EffectiveNewObjectACL(parentDir FileMeta, createMode uint32, umask uint32) ([]ACLEntry, uint32) {
	var defaults []ACLEntry
	for _, e := range parentDir.ACL {
		if e.Default {
			defaults = append(defaults, e)
		}
	}
	if len(defaults) == 0 {
		return nil, createMode &^ umask & 0o777
	}
	hasMask := false
	for _, e := range defaults {
		if e.Tag == ACLMask {
			hasMask = true
			break
		}
	}
	uBits := uint8((createMode >> 6) & 0o7)
	gBits := uint8((createMode >> 3) & 0o7)
	oBits := uint8(createMode & 0o7)

	out := make([]ACLEntry, 0, len(defaults))
	var resU, resG, resO uint8
	for _, e := range defaults {
		entry := ACLEntry{Tag: e.Tag, ID: e.ID, Perms: e.Perms & 0o7, Default: false}
		switch e.Tag {
		case ACLUserObj:
			entry.Perms &= uBits
			resU = entry.Perms
		case ACLMask:
			entry.Perms &= gBits
			resG = entry.Perms
		case ACLGroupObj:
			if !hasMask {
				entry.Perms &= gBits
				resG = entry.Perms
			}
		case ACLOther:
			entry.Perms &= oBits
			resO = entry.Perms
		}
		out = append(out, entry)
	}
	effMode := (uint32(resU) << 6) | (uint32(resG) << 3) | uint32(resO)
	return out, effMode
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

// CanWrite evaluates effective write permission on target file contents given its ancestor directories.
func CanWrite(s Subject, target FileMeta, ancestors []FileMeta) Decision {
	return evaluateAccess(s, target, ancestors, AccessWrite)
}

// CanExecute evaluates effective execute permission on target given its ancestor directories.
func CanExecute(s Subject, target FileMeta, ancestors []FileMeta) Decision {
	return evaluateAccess(s, target, ancestors, AccessExecute)
}

// CanCreateInDir evaluates whether subject s can create a new directory entry
// inside parentDir (requiring both write and search/execute permission on parentDir).
func CanCreateInDir(s Subject, parentDir FileMeta, ancestors []FileMeta) Decision {
	if !parentDir.IsDir {
		return Decision{
			Outcome:               OutcomeDeny,
			Action:                "create",
			Path:                  path.Clean(parentDir.Path),
			RestrictingMechanisms: []string{"target_not_directory"},
			Reason:                "cannot create directory entry in non-directory",
			NamespaceScope:        s.UserNamespace,
		}
	}
	wDec := evaluateAccess(s, parentDir, ancestors, AccessWrite)
	wDec.Action = "create"
	if wDec.Outcome == OutcomeDeny || wDec.Outcome == OutcomeUnknown {
		return wDec
	}
	xDec := evaluateAccess(s, parentDir, ancestors, AccessExecute)
	if xDec.Outcome == OutcomeDeny {
		xDec.Action = "create"
		xDec.Reason = "directory search permission (+x) required to create entries: " + xDec.Reason
		return xDec
	}
	if xDec.Outcome == OutcomeUnknown {
		xDec.Action = "create"
		return xDec
	}
	if xDec.Outcome == OutcomeConditional && wDec.Outcome == OutcomeAllow {
		wDec.Outcome = OutcomeConditional
		wDec.RestrictingMechanisms = append(wDec.RestrictingMechanisms, xDec.RestrictingMechanisms...)
	}
	// Note: FS_APPEND_FL on a directory permits creating entries (unlike unlink).
	if parentDir.AppendOnly && wDec.Outcome == OutcomeConditional {
		// Append-only directory allows entry creation if no other conditional blocker exists.
		onlyAppend := true
		for _, r := range wDec.RestrictingMechanisms {
			if r != "fs_append_only" {
				onlyAppend = false
				break
			}
		}
		if onlyAppend {
			wDec.Outcome = OutcomeAllow
			wDec.Reason = "directory permits entry creation (FS_APPEND_FL allows adding entries)"
		}
	}
	return wDec
}

// CanUnlinkInDir evaluates whether subject s can unlink an entry owned by
// entryUID inside parentDir (modeling write+search on parentDir, FS_IMMUTABLE_FL,
// FS_APPEND_FL, and the POSIX sticky bit 01000).
func CanUnlinkInDir(s Subject, parentDir FileMeta, entryUID uint32, ancestors []FileMeta) Decision {
	if !parentDir.IsDir {
		return Decision{
			Outcome:               OutcomeDeny,
			Action:                "unlink",
			Path:                  path.Clean(parentDir.Path),
			RestrictingMechanisms: []string{"target_not_directory"},
			Reason:                "cannot unlink entry from non-directory",
			NamespaceScope:        s.UserNamespace,
		}
	}
	// Append-only directory strictly forbids unlinking or renaming entries.
	if parentDir.AppendOnly {
		return Decision{
			Outcome:               OutcomeDeny,
			Action:                "unlink",
			Path:                  path.Clean(parentDir.Path),
			RestrictingMechanisms: []string{"fs_append_only_dir"},
			Reason:                fmt.Sprintf("parent directory %s has FS_APPEND_FL set, preventing entry removal", parentDir.Path),
			NamespaceScope:        s.UserNamespace,
		}
	}
	dec := evaluateAccess(s, parentDir, ancestors, AccessWrite)
	dec.Action = "unlink"
	if dec.Outcome == OutcomeDeny || dec.Outcome == OutcomeUnknown {
		return dec
	}
	xDec := evaluateAccess(s, parentDir, ancestors, AccessExecute)
	if xDec.Outcome == OutcomeDeny {
		xDec.Action = "unlink"
		xDec.Reason = "directory search permission (+x) required to unlink entries: " + xDec.Reason
		return xDec
	}
	if xDec.Outcome == OutcomeUnknown {
		xDec.Action = "unlink"
		return xDec
	}
	if parentDir.Mode&0o1000 != 0 {
		// Sticky bit set: only file owner, dir owner, or CAP_FOWNER in the owning userns may unlink.
		dirUID := effectiveOwnerUID(parentDir)
		capFowner := s.HasCapabilityForResource(CapFOwner, parentDir.OwnerUserNS)
		if s.fsuid() != entryUID && s.fsuid() != dirUID && capFowner != OutcomeAllow {
			if capFowner == OutcomeUnknown {
				dec.Outcome = OutcomeUnknown
				dec.MissingEvidence = append(dec.MissingEvidence, "sticky_cap_fowner_namespace_unknown")
				dec.Reason = "cannot confirm CAP_FOWNER namespace scope for sticky directory"
				return dec
			}
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "sticky_bit")
			dec.Reason = fmt.Sprintf("parent directory %s has sticky bit set and subject uid=%d owns neither entry (uid=%d) nor directory (uid=%d)", parentDir.Path, s.fsuid(), entryUID, dirUID)
			return dec
		}
		dec.GrantingMechanisms = append(dec.GrantingMechanisms, "sticky_bit_satisfied")
	}
	return dec
}

// CanReplaceEntry explicitly evaluates whether subject s can replace target by
// unlinking and recreating its directory entry in parentDir, distinct from
// modifying target's file contents directly via CanWrite.
func CanReplaceEntry(s Subject, parentDir FileMeta, target FileMeta, ancestors []FileMeta) Decision {
	if target.Immutable || target.AppendOnly {
		return Decision{
			Outcome:               OutcomeDeny,
			Action:                "replace_entry",
			Path:                  path.Clean(target.Path),
			RestrictingMechanisms: []string{"target_immutable_or_append_only"},
			Reason:                "target file has FS_IMMUTABLE_FL or FS_APPEND_FL set, preventing unlink/replacement",
			NamespaceScope:        s.UserNamespace,
		}
	}
	unlinkDec := CanUnlinkInDir(s, parentDir, effectiveOwnerUID(target), ancestors)
	unlinkDec.Action = "replace_entry"
	unlinkDec.Path = path.Clean(target.Path)
	if unlinkDec.Outcome == OutcomeDeny || unlinkDec.Outcome == OutcomeUnknown {
		return unlinkDec
	}
	createDec := CanCreateInDir(s, parentDir, ancestors)
	if createDec.Outcome == OutcomeDeny {
		createDec.Action = "replace_entry"
		createDec.Path = path.Clean(target.Path)
		return createDec
	}
	if createDec.Outcome == OutcomeUnknown {
		createDec.Action = "replace_entry"
		createDec.Path = path.Clean(target.Path)
		return createDec
	}
	unlinkDec.GrantingMechanisms = append(unlinkDec.GrantingMechanisms, "directory_entry_replacement")
	unlinkDec.Reason = fmt.Sprintf("subject can unlink and recreate directory entry %s in %s (distinct from in-place content write)", target.Path, parentDir.Path)
	return unlinkDec
}

// CanRename evaluates whether subject s can rename an entry owned by srcEntryUID
// from srcDir to dstDir (optionally overwriting an existing entry owned by dstEntryUID).
func CanRename(s Subject, srcDir FileMeta, srcEntryUID uint32, dstDir FileMeta, dstExists bool, dstEntryUID uint32, srcAncestors, dstAncestors []FileMeta) Decision {
	srcDec := CanUnlinkInDir(s, srcDir, srcEntryUID, srcAncestors)
	srcDec.Action = "rename"
	if srcDec.Outcome == OutcomeDeny || srcDec.Outcome == OutcomeUnknown {
		return srcDec
	}
	var dstDec Decision
	if dstExists {
		dstDec = CanUnlinkInDir(s, dstDir, dstEntryUID, dstAncestors)
	} else {
		dstDec = CanCreateInDir(s, dstDir, dstAncestors)
	}
	if dstDec.Outcome == OutcomeDeny || dstDec.Outcome == OutcomeUnknown {
		dstDec.Action = "rename"
		return dstDec
	}
	if dstDec.Outcome == OutcomeConditional && srcDec.Outcome == OutcomeAllow {
		srcDec.Outcome = OutcomeConditional
		srcDec.RestrictingMechanisms = append(srcDec.RestrictingMechanisms, dstDec.RestrictingMechanisms...)
	}
	srcDec.Reason = fmt.Sprintf("rename permitted from %s to %s", srcDir.Path, dstDir.Path)
	return srcDec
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
	if execDec.Outcome == OutcomeDeny || execDec.Outcome == OutcomeUnknown {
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
	effUID := effectiveOwnerUID(target)
	effGID := effectiveOwnerGID(target)
	if target.Mode&0o4000 != 0 && effUID != s.EffectiveUID {
		res.ElevatesUID = true
		res.TargetUID = effUID
	}
	if target.Mode&0o2000 != 0 && effGID != s.EffectiveGID {
		res.ElevatesGID = true
		res.TargetGID = effGID
	}
	if target.FileCapPermitted != 0 {
		res.GrantsFileCaps = true
	}
	return res
}

func effectiveOwnerUID(target FileMeta) uint32 {
	if target.Mount != nil && target.Mount.IDMapped && len(target.Mount.IDMap) > 0 {
		mapped, ok := TranslateID(target.UID, target.Mount.IDMap)
		if ok {
			return mapped
		}
		return OverflowID
	}
	return target.UID
}

func effectiveOwnerGID(target FileMeta) uint32 {
	if target.Mount != nil && target.Mount.IDMapped && len(target.Mount.IDMap) > 0 {
		mapped, ok := TranslateID(target.GID, target.Mount.IDMap)
		if ok {
			return mapped
		}
		return OverflowID
	}
	return target.GID
}

func isRemoteOrFUSEFilesystem(fs string) bool {
	low := strings.ToLower(strings.TrimSpace(fs))
	return low == "nfs" || low == "nfs4" || low == "cifs" || low == "smb3" || strings.HasPrefix(low, "fuse")
}

func evaluateAccess(s Subject, target FileMeta, ancestors []FileMeta, mode AccessMode) Decision {
	clean := path.Clean(target.Path)
	dec := Decision{
		Action:         mode.String(),
		Path:           clean,
		NamespaceScope: s.UserNamespace,
	}

	// 1. Mount namespace scoping and mount restrictions
	if target.Mount != nil {
		// Never apply mount restrictions from an unrelated OR unverified mount namespace!
		if target.Mount.Namespace != "" && s.MountNamespace != "" && target.Mount.Namespace != s.MountNamespace {
			dec.Outcome = OutcomeUnknown
			dec.MissingEvidence = append(dec.MissingEvidence, "mount_namespace_mismatch:"+target.Mount.Namespace)
			dec.Reason = fmt.Sprintf("mount metadata namespace %s differs from subject mount namespace %s", target.Mount.Namespace, s.MountNamespace)
			return dec
		}
		if (target.Mount.Namespace != "" && s.MountNamespace == "") || (target.Mount.Namespace == "" && s.MountNamespace != "") {
			dec.Outcome = OutcomeUnknown
			dec.MissingEvidence = append(dec.MissingEvidence, "mount_namespace_scope_unverified")
			dec.Reason = "mount namespace identity missing on subject or mount; cannot confirm mount applies to subject"
			return dec
		}
		if target.Mount.IDMapped && len(target.Mount.IDMap) == 0 {
			dec.Outcome = OutcomeUnknown
			dec.MissingEvidence = append(dec.MissingEvidence, "idmapped_mount_map_missing:"+target.Mount.Target)
			dec.Reason = fmt.Sprintf("mount %s is idmapped but its ID mapping table was not collected", target.Mount.Target)
			return dec
		}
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
		if target.IsDevice && target.Mount.NoDev {
			dec.Outcome = OutcomeDeny
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mount_nodev")
			dec.Reason = fmt.Sprintf("mount %s has nodev flag blocking device node access", target.Mount.Target)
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

	// 4. Target DAC + POSIX ACL + scoped capability evaluation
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

	// 6. Incomplete ancestor, idmap, or ACL evidence cannot become an unconditional Allow
	if len(dec.MissingEvidence) > 0 || dac.Outcome == OutcomeUnknown {
		dec.Outcome = OutcomeUnknown
		dec.Reason = "required traversal, namespace, or POSIX ACL metadata is missing"
		return dec
	}

	// 7. Remote/FUSE filesystem server-side restrictions (e.g. NFS root_squash, SMB ACLs)
	if target.Mount != nil && isRemoteOrFUSEFilesystem(target.Mount.Filesystem) {
		dec.Outcome = OutcomeConditional
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "fs_remote_policy:"+target.Mount.Filesystem)
		dec.Reason = fmt.Sprintf("local DAC permits %s (%s), subject to %s server/daemon policy", mode.String(), dac.Reason, target.Mount.Filesystem)
		return dec
	}

	// 8. MAC confinement: enforcing AppArmor/SELinux/Landlock/Smack/TOMOYO — OR
	// explicitly unknown MAC confinement state — makes DAC-permitted access
	// Conditional rather than claiming unconditional effective access!
	if strings.EqualFold(s.MACState, "enforcing") || strings.EqualFold(s.MACState, "unknown") {
		dec.Outcome = OutcomeConditional
		macDesc := s.MACSystem
		if macDesc == "" {
			macDesc = "mac"
		}
		if s.MACLabel != "" {
			macDesc += ":" + s.MACLabel
		}
		if strings.EqualFold(s.MACState, "unknown") {
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mac_state_unknown:"+macDesc)
			dec.Reason = fmt.Sprintf("DAC permits %s (%s), but MAC confinement state is unknown (cannot infer unconfined)", mode.String(), dac.Reason)
		} else {
			dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "mac_enforcing:"+macDesc)
			dec.Reason = fmt.Sprintf("DAC permits %s (%s), subject to enforcing MAC policy (%s)", mode.String(), dac.Reason, macDesc)
		}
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
	ownerUID := effectiveOwnerUID(target)
	ownerGID := effectiveOwnerGID(target)

	// Cross-user-namespace UID/GID translation (Linux kernel from_kuid/make_kuid semantics):
	// When subject and target reside in different user namespaces, never compare
	// inside-namespace UID 0 directly against host UID 0.
	inGroupFn := s.InGroup
	gidMapUnknown := false
	targetIsInitial := target.OwnerUserNS == "" || (s.InitialUserNS != "" && target.OwnerUserNS == s.InitialUserNS)
	if s.UserNamespace != "" && target.OwnerUserNS != "" && s.UserNamespace != target.OwnerUserNS && !targetIsInitial {
		dec.Outcome = OutcomeUnknown
		dec.MissingEvidence = append(dec.MissingEvidence, "cross_user_namespace_target_unmappable")
		dec.Reason = fmt.Sprintf("cannot map subject UID/GID from %s to non-initial target user namespace %s", s.UserNamespace, target.OwnerUserNS)
		return dec
	}
	remappedSubject := (s.InitialUserNS != "" && s.UserNamespace != "" && s.UserNamespace != s.InitialUserNS) ||
		(target.OwnerUserNS != "" && s.UserNamespace != "" && s.UserNamespace != target.OwnerUserNS)
	if targetIsInitial && (remappedSubject || (len(s.UIDMap) > 0 && s.UserNamespace != target.OwnerUserNS)) {
		if len(s.UIDMap) == 0 {
			dec.Outcome = OutcomeUnknown
			dec.MissingEvidence = append(dec.MissingEvidence, "subject_userns_uid_map_missing")
			dec.Reason = "subject resides in a non-initial user namespace without UID mapping evidence"
			return dec
		}
		mappedUID, ok := s.MapUIDToHost(fsuid)
		if ok {
			fsuid = mappedUID
		} else {
			fsuid = OverflowID
		}
		if len(s.GIDMap) > 0 {
			translated := make([]uint32, 0, 1+len(s.SupplementaryGIDs))
			if mg, gok := TranslateID(s.fsgid(), s.GIDMap); gok {
				translated = append(translated, mg)
			}
			for _, g := range s.SupplementaryGIDs {
				if mg, gok := TranslateID(g, s.GIDMap); gok {
					translated = append(translated, mg)
				}
			}
			inGroupFn = func(gid uint32) bool {
				for _, tg := range translated {
					if tg == gid {
						return true
					}
				}
				return false
			}
		} else if remappedSubject {
			gidMapUnknown = true
			inGroupFn = func(uint32) bool { return false }
		}
	}

	// Capability overrides (Linux kernel generic_permission semantics),
	// scoped to the resource's owning user namespace!
	capUnknown := false
	dacOverrideApplies := mode != AccessExecute || target.IsDir || (target.Mode&0o111) != 0
	if capScope := s.HasCapabilityForResource(CapDACOverride, target.OwnerUserNS); capScope == OutcomeAllow {
		if dacOverrideApplies {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, "CAP_DAC_OVERRIDE")
			dec.Reason = "permitted via scoped CAP_DAC_OVERRIDE"
			return dec
		}
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, "no_execute_bit_for_dac_override")
		dec.Reason = "CAP_DAC_OVERRIDE requires at least one execute bit (0111) on regular files"
		return dec
	} else if capScope == OutcomeUnknown && dacOverrideApplies {
		capUnknown = true
		dec.MissingEvidence = append(dec.MissingEvidence, "capability_userns_scope_unknown")
	}

	dacReadSearchApplies := mode == AccessRead || (mode == AccessExecute && target.IsDir)
	if capScope := s.HasCapabilityForResource(CapDACReadSearch, target.OwnerUserNS); capScope == OutcomeAllow {
		if dacReadSearchApplies {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, "CAP_DAC_READ_SEARCH")
			dec.Reason = "permitted via scoped CAP_DAC_READ_SEARCH"
			return dec
		}
	} else if capScope == OutcomeUnknown && dacReadSearchApplies {
		capUnknown = true
		dec.MissingEvidence = append(dec.MissingEvidence, "capability_userns_scope_unknown")
	}

	denyResult := func(mech, reason string) Decision {
		if capUnknown {
			dec.Outcome = OutcomeUnknown
			dec.Reason = "DAC denies access, but subject holds a potentially overriding capability whose user-namespace scope is unknown"
			return dec
		}
		dec.Outcome = OutcomeDeny
		dec.RestrictingMechanisms = append(dec.RestrictingMechanisms, mech)
		dec.Reason = reason
		return dec
	}

	// POSIX.1e ACL evaluation precedence (strictly ignoring Default:true entries!):
	// 1. Owner match (ACL_USER_OBJ / owner mode bits) - NOT masked by ACL_MASK
	if fsuid == ownerUID && fsuid != OverflowID {
		perms := uint8((target.Mode >> 6) & 0o7)
		for _, e := range target.ACL {
			if !e.Default && e.Tag == ACLUserObj {
				perms = e.Perms & 0o7
				break
			}
		}
		if perms&need == need {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("owner_mode:%04o", target.Mode&0o7777))
			dec.Reason = fmt.Sprintf("owner uid=%d has %s bit in mode %04o", fsuid, mode.String(), target.Mode&0o7777)
			return dec
		}
		return denyResult(
			fmt.Sprintf("owner_mode_denied:%04o", target.Mode&0o7777),
			fmt.Sprintf("owner uid=%d lacks %s bit in mode %04o", fsuid, mode.String(), target.Mode&0o7777),
		)
	}

	// If ACL presence itself is unknown (e.g. getxattr error / EACCES) OR extended
	// ACLs exist but were not collected, we cannot establish non-owner access from
	// mode bits alone -> Unknown (never silently fall back to mode bits!).
	if !target.ACLKnown {
		dec.Outcome = OutcomeUnknown
		if target.ExtendedACLPresent {
			dec.MissingEvidence = append(dec.MissingEvidence, "extended_posix_acl_uncollected:"+target.Path)
			dec.Reason = "extended POSIX ACL is present on target but entries were not collected"
		} else {
			dec.MissingEvidence = append(dec.MissingEvidence, "posix_acl_presence_unknown:"+target.Path)
			dec.Reason = "POSIX ACL presence on target was not verified (collection incomplete or denied)"
		}
		return dec
	}

	// Determine ACL mask (if non-default extended ACL entries are supplied)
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
	if fsuid != OverflowID {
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
				return denyResult(
					fmt.Sprintf("acl_user_denied:%d", fsuid),
					fmt.Sprintf("POSIX ACL user:%d denies %s (after mask %o)", fsuid, mode.String(), maskPerms),
				)
			}
		}
	}

	// 3. Group matching (ACL_GROUP_OBJ + all matching ACL_GROUP entries; union of matching group perms, masked by ACL_MASK)
	if gidMapUnknown {
		otherPerms := uint8(target.Mode & 0o7)
		for _, e := range target.ACL {
			if !e.Default && e.Tag == ACLOther {
				otherPerms = e.Perms & 0o7
				break
			}
		}
		otherGrants := otherPerms&need == need
		gObjPerms := uint8((target.Mode >> 3) & 0o7)
		for _, e := range target.ACL {
			if !e.Default && e.Tag == ACLGroupObj {
				gObjPerms = e.Perms & 0o7
				break
			}
		}
		if hasMask {
			gObjPerms &= maskPerms
		}
		anyGroupGrants := gObjPerms&need == need
		anyGroupDenies := gObjPerms&need != need
		for _, e := range target.ACL {
			if !e.Default && e.Tag == ACLGroup {
				gp := e.Perms & 0o7
				if hasMask {
					gp &= maskPerms
				}
				if gp&need == need {
					anyGroupGrants = true
				} else {
					anyGroupDenies = true
				}
			}
		}
		if !otherGrants && !anyGroupGrants {
			return denyResult(
				fmt.Sprintf("other_mode_denied:%04o", target.Mode&0o7777),
				fmt.Sprintf("neither group nor world bits in mode %04o grant %s", target.Mode&0o7777, mode.String()),
			)
		}
		if otherGrants && !anyGroupDenies {
			dec.Outcome = OutcomeAllow
			dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("group_and_other_mode:%04o", target.Mode&0o7777))
			dec.Reason = fmt.Sprintf("both group and world bits in mode %04o grant %s", target.Mode&0o7777, mode.String())
			return dec
		}
		dec.Outcome = OutcomeUnknown
		dec.MissingEvidence = append(dec.MissingEvidence, "subject_userns_gid_map_missing")
		dec.Reason = "subject resides in a non-initial user namespace without GID mapping evidence"
		return dec
	}
	groupMatched := false
	var groupUnion uint8
	if inGroupFn(ownerGID) {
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
		if !e.Default && e.Tag == ACLGroup && inGroupFn(e.ID) {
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
		return denyResult(
			"group_mode_denied",
			fmt.Sprintf("matched group(s) lack %s bit (effective group perms %o)", mode.String(), groupUnion),
		)
	}

	// 4. Other (world) permission bits (NOT masked by ACL_MASK)
	otherPerms := uint8(target.Mode & 0o7)
	for _, e := range target.ACL {
		if !e.Default && e.Tag == ACLOther {
			otherPerms = e.Perms & 0o7
			break
		}
	}
	if otherPerms&need == need {
		dec.Outcome = OutcomeAllow
		dec.GrantingMechanisms = append(dec.GrantingMechanisms, fmt.Sprintf("other_mode:%04o", target.Mode&0o7777))
		dec.Reason = fmt.Sprintf("world/other bits in mode %04o grant %s", target.Mode&0o7777, mode.String())
		return dec
	}
	return denyResult(
		fmt.Sprintf("other_mode_denied:%04o", target.Mode&0o7777),
		fmt.Sprintf("world/other bits in mode %04o deny %s", target.Mode&0o7777, mode.String()),
	)
}

// ParseIDMapStrict parses and validates /proc/<pid>/uid_map or gid_map text,
// rejecting malformed lines, zero-length extents, uint32 range overflows, and
// overlapping inside ID ranges.
func ParseIDMapStrict(raw string) ([]IDMapping, error) {
	var out []IDMapping
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) != 3 {
			return nil, fmt.Errorf("malformed id_map line %q", s)
		}
		in, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid inside id in id_map line %q: %w", s, err)
		}
		outID, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid outside id in id_map line %q: %w", s, err)
		}
		length, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid length in id_map line %q: %w", s, err)
		}
		const maxU32 = uint64(^uint32(0))
		if length == 0 || in+length > maxU32+1 || outID+length > maxU32+1 {
			return nil, fmt.Errorf("id_map range overflow or zero length in %q", s)
		}
		m := IDMapping{InsideID: uint32(in), OutsideID: uint32(outID), Length: uint32(length)}
		// Check for overlapping inside ranges.
		for _, prev := range out {
			pStart, pEnd := uint64(prev.InsideID), uint64(prev.InsideID)+uint64(prev.Length)
			cStart, cEnd := uint64(m.InsideID), uint64(m.InsideID)+uint64(m.Length)
			if pStart < cEnd && cStart < pEnd {
				return nil, fmt.Errorf("overlapping id_map inside ranges: %+v vs %+v", prev, m)
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// ParseIDMap parses /proc/<pid>/uid_map or gid_map text into structured IDMappings,
// returning nil if the mapping is malformed or invalid.
func ParseIDMap(raw string) []IDMapping {
	m, err := ParseIDMapStrict(raw)
	if err != nil {
		return nil
	}
	return m
}

// NonRootWritableAncestor checks whether any ancestor directory of targetPath is
// writable or owned by a non-root principal (non-root owner, non-root group
// write, world write without root-owned sticky bit, or non-root POSIX ACL write),
// which enables binary/config replacement even if the target file itself is
// root-owned 0600.
func NonRootWritableAncestor(targetPath string, ancestors []FileMeta) []string {
	writable, _ := NonRootWritableAncestorStatus(targetPath, ancestors)
	return writable
}

// NonRootWritableAncestorStatus returns unsafe non-root-writable ancestor paths
// and whether any inspected ancestor lacked verified POSIX ACL metadata.
func NonRootWritableAncestorStatus(targetPath string, ancestors []FileMeta) ([]string, bool) {
	byPath := make(map[string]FileMeta, len(ancestors))
	for _, a := range ancestors {
		byPath[path.Clean(a.Path)] = a
	}
	var writable []string
	hasUnknownACL := false
	for _, p := range parentDirs(path.Clean(targetPath)) {
		meta, ok := byPath[p]
		if !ok {
			continue
		}
		ownerUID := effectiveOwnerUID(meta)
		ownerGID := effectiveOwnerGID(meta)
		rootSticky := meta.Mode&0o1000 != 0 && ownerUID == 0
		unsafe := false

		// 1. Non-root owner controls directory permissions and entry replacement.
		if ownerUID != 0 {
			unsafe = true
		}

		// Determine effective ACL mask if present.
		hasMask := false
		var maskPerms uint8 = 0o7
		for _, e := range meta.ACL {
			if !e.Default && e.Tag == ACLMask {
				hasMask = true
				maskPerms = e.Perms & 0o7
				break
			}
		}

		// 2. World-writable without root-owned sticky bit.
		if !unsafe && !rootSticky {
			otherPerms := uint8(meta.Mode & 0o7)
			for _, e := range meta.ACL {
				if !e.Default && e.Tag == ACLOther {
					otherPerms = e.Perms & 0o7
					break
				}
			}
			if otherPerms&0o2 != 0 {
				unsafe = true
			}
		}

		// 3. Non-root group-writable without root-owned sticky bit.
		if !unsafe && !rootSticky && ownerGID != 0 {
			gPerms := uint8((meta.Mode >> 3) & 0o7)
			for _, e := range meta.ACL {
				if !e.Default && e.Tag == ACLGroupObj {
					gPerms = e.Perms & 0o7
					break
				}
			}
			if hasMask {
				gPerms &= maskPerms
			}
			if gPerms&0o2 != 0 {
				unsafe = true
			}
		}

		// 4. Non-root POSIX ACL user/group write without root-owned sticky bit.
		if !unsafe && !rootSticky {
			for _, e := range meta.ACL {
				if e.Default {
					continue
				}
				if (e.Tag == ACLUser || e.Tag == ACLGroup) && e.ID != 0 {
					eff := e.Perms & 0o7
					if hasMask {
						eff &= maskPerms
					}
					if eff&0o2 != 0 {
						unsafe = true
						break
					}
				}
			}
		}

		if unsafe {
			writable = append(writable, p)
		} else if !meta.ACLKnown && !rootSticky {
			hasUnknownACL = true
		}
	}
	sort.Strings(writable)
	return writable, hasUnknownACL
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
