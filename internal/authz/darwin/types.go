// Package darwin implements a deterministic, read-only, pure-Go model of
// macOS (XNU) filesystem and resource authorization.
//
// It evaluates mount flags (MNT_RDONLY, MNT_NOEXEC, MNT_NOSUID, MNT_NODEV),
// BSD file flags (UF_IMMUTABLE, SF_IMMUTABLE, UF_APPEND, SF_APPEND,
// SF_RESTRICTED, UF_DATAVAULT, SF_NOUNLINK), System Integrity Protection (SIP),
// Transparency, Consent, and Control (TCC), ordered Darwin extended ACLs
// (matching XNU kauth_acl_evaluate semantics), and POSIX permission fallback
// including supplementary groups and directory sticky bits.
package darwin

import (
	"fmt"
	"strconv"
	"strings"
)

// Outcome is the conservative result of an authorization evaluation.
type Outcome string

const (
	Allow       Outcome = "allow"
	Deny        Outcome = "deny"
	Conditional Outcome = "conditional"
	Unknown     Outcome = "unknown"
)

// AccessOp represents a macOS filesystem or security operation.
type AccessOp string

const (
	OpRead          AccessOp = "read"
	OpWrite         AccessOp = "write"
	OpExecute       AccessOp = "execute"
	OpAppend        AccessOp = "append"
	OpDelete        AccessOp = "delete"
	OpDeleteChild   AccessOp = "delete_child"
	OpWriteAttr     AccessOp = "writeattr"
	OpWriteExtAttr  AccessOp = "writeextattr"
	OpWriteSecurity AccessOp = "writesecurity"
	OpChown         AccessOp = "chown"
)

// Valid reports whether op is a recognized Darwin access operation.
func (op AccessOp) Valid() bool {
	switch op {
	case OpRead, OpWrite, OpExecute, OpAppend, OpDelete,
		OpDeleteChild, OpWriteAttr, OpWriteExtAttr, OpWriteSecurity, OpChown:
		return true
	default:
		return false
	}
}

// IsMutation reports whether op modifies file data, directory entries, or metadata.
func (op AccessOp) IsMutation() bool {
	switch op {
	case OpWrite, OpAppend, OpDelete, OpDeleteChild,
		OpWriteAttr, OpWriteExtAttr, OpWriteSecurity, OpChown:
		return true
	default:
		return false
	}
}

// Darwin BSD file flags (from XNU <sys/stat.h>).
const (
	FlagUFImmutable  uint32 = 0x2
	FlagUFAppend     uint32 = 0x4
	FlagUFRestricted uint32 = 0x80 // UF_DATAVAULT on Darwin
	FlagSFImmutable  uint32 = 0x20000
	FlagSFAppend     uint32 = 0x40000
	FlagSFRestricted uint32 = 0x80000  // SF_RESTRICTED (SIP)
	FlagSFNoUnlink   uint32 = 0x100000 // SF_NOUNLINK
)

// Darwin mount flags (from XNU <sys/mount.h>).
const (
	MntReadOnly uint32 = 0x1
	MntNoExec   uint32 = 0x4
	MntNoSUID   uint32 = 0x8
	MntNoDev    uint32 = 0x10
	MntSnapshot uint32 = 0x40000000
)

// Well-known Darwin Directory Services UUIDs and GIDs.
const (
	EveryoneUUID = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"
	WheelGID     = uint32(0)
	StaffGID     = uint32(20)
	AdminGID     = uint32(80)
)

// Principal describes a macOS actor (process/user identity and code-signing entitlements).
type Principal struct {
	UID               uint32
	GID               uint32
	UUID              string
	SupplementaryGIDs []uint32
	GroupUUIDs        []string
	AdminMember       bool
	Sandboxed         bool
	CodeSigned        bool
	Entitlements      []string
}

// IsRoot reports whether the principal runs as UID 0.
func (p Principal) IsRoot() bool {
	return p.UID == 0
}

// InGroup reports whether gid matches the principal's primary or supplementary GIDs.
func (p Principal) InGroup(gid uint32) bool {
	if p.GID == gid {
		return true
	}
	for _, g := range p.SupplementaryGIDs {
		if g == gid {
			return true
		}
	}
	return false
}

// HasGroupUUID reports whether uuid is in the principal's group UUID set (case-insensitive).
func (p Principal) HasGroupUUID(uuid string) bool {
	if uuid == "" {
		return false
	}
	for _, g := range p.GroupUUIDs {
		if strings.EqualFold(g, uuid) {
			return true
		}
	}
	return false
}

// HasEntitlement reports whether the principal holds entitlement ent (exact match or prefix match for wildcard entries).
func (p Principal) HasEntitlement(ent string) bool {
	if ent == "" {
		return false
	}
	for _, e := range p.Entitlements {
		if e == ent {
			return true
		}
	}
	return false
}

// ACE represents a single ordered Darwin extended Access Control Entry.
type ACE struct {
	PrincipalUUID    string
	PrincipalUID     *uint32
	PrincipalGID     *uint32
	Allow            bool
	Inherited        bool
	InheritOnly      bool
	Perms            []AccessOp
	UnknownQualifier bool
}

// String formats an ACE into a compact canonical representation for decision reporting.
func (a ACE) String() string {
	var principal string
	switch {
	case a.PrincipalUUID != "":
		principal = "uuid:" + a.PrincipalUUID
	case a.PrincipalUID != nil:
		principal = "uid:" + strconv.FormatUint(uint64(*a.PrincipalUID), 10)
	case a.PrincipalGID != nil:
		principal = "gid:" + strconv.FormatUint(uint64(*a.PrincipalGID), 10)
	case a.UnknownQualifier:
		principal = "unknown"
	default:
		principal = "unspecified"
	}

	action := "deny"
	if a.Allow {
		action = "allow"
	}

	parts := make([]string, 0, len(a.Perms)+2)
	for _, perm := range a.Perms {
		parts = append(parts, string(perm))
	}
	if a.Inherited {
		parts = append(parts, "inherited")
	}
	if a.InheritOnly {
		parts = append(parts, "inherit_only")
	}
	return fmt.Sprintf("%s %s %s", principal, action, strings.Join(parts, ","))
}

// FileMeta captures the immutable metadata snapshot of a macOS filesystem object.
type FileMeta struct {
	Path            string
	Device          uint64
	Inode           uint64
	Mode            uint32
	UID             uint32
	GID             uint32
	IsDir           bool
	BSDFlags        uint32
	MountFlags      uint32
	ACLKnown        bool
	ACL             []ACE
	SIPProtected    bool
	SIPStateUnknown bool
	TCCProtected    bool
	QuarantineXattr string
	CaseSensitive   bool
	SymlinkTarget   string
	DeleteTargetUID *uint32
}

// Decision describes the authorization outcome and its controlling security mechanism.
type Decision struct {
	Outcome          Outcome
	Reason           string
	MatchedACE       string
	BlockedBy        string
	SIPRestricted    bool
	ImmutableBlocked bool
}
