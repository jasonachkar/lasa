// Package winacl implements a deterministic, pure-Go model of Windows
// authorization: SDDL and self-relative binary SECURITY_DESCRIPTOR parsing,
// Mandatory Integrity Control (MIC), generic-to-specific access right mapping,
// DACL evaluation (including DenyOnly, disabled groups, InheritOnly,
// OWNER_RIGHTS, conditional/callback ACEs, restricted token dual-checks, and
// privileged bypass paths), and non-admin modification helpers.
//
// It never mutates host state or executes external binaries, and explicitly
// reports Conditional or Unknown when access cannot be proven safely.
package winacl

import (
	"fmt"
	"strconv"
	"strings"
)

// Outcome is the conservative result of a Windows authorization check.
type Outcome string

const (
	Allow       Outcome = "allow"
	Deny        Outcome = "deny"
	Conditional Outcome = "conditional"
	Unknown     Outcome = "unknown"
)

// Well-known Windows Security Identifiers (SIDs).
const (
	WorldSID                 = "S-1-1-0"
	InteractiveSID           = "S-1-5-4"
	ServiceSID               = "S-1-5-6"
	AnonymousSID             = "S-1-5-7"
	SelfSID                  = "S-1-5-10"
	AuthenticatedUsersSID    = "S-1-5-11"
	RestrictedCodeSID        = "S-1-5-12"
	LocalSystemSID           = "S-1-5-18"
	LocalServiceSID          = "S-1-5-19"
	NetworkServiceSID        = "S-1-5-20"
	AdministratorsSID        = "S-1-5-32-544"
	UsersSID                 = "S-1-5-32-545"
	GuestsSID                = "S-1-5-32-546"
	PowerUsersSID            = "S-1-5-32-547"
	BackupOperatorsSID       = "S-1-5-32-551"
	RemoteDesktopUsersSID    = "S-1-5-32-555"
	RemoteManagementUsersSID = "S-1-5-32-580"
	OwnerRightsSID           = "S-1-3-4"
	CreatorOwnerSID          = "S-1-3-0"
	CreatorGroupSID          = "S-1-3-1"
	AllAppPackagesSID        = "S-1-15-2-1"
	AllRestrictedAppPkgSID   = "S-1-15-2-2"
	TrustedInstallerSID      = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

	// Mandatory Integrity Level SIDs (SECURITY_MANDATORY_LABEL_AUTHORITY = S-1-16).
	IntegrityUntrusted  = "S-1-16-0"
	IntegrityLow        = "S-1-16-4096"
	IntegrityMedium     = "S-1-16-8192"
	IntegrityMediumPlus = "S-1-16-8448"
	IntegrityHigh       = "S-1-16-12288"
	IntegritySystem     = "S-1-16-16384"
	IntegrityProtected  = "S-1-16-20480"
)

// Well-known Windows security privilege names.
const (
	PrivSeTakeOwnership      = "SeTakeOwnershipPrivilege"
	PrivSeRestore            = "SeRestorePrivilege"
	PrivSeBackup             = "SeBackupPrivilege"
	PrivSeSecurity           = "SeSecurityPrivilege"
	PrivSeDebug              = "SeDebugPrivilege"
	PrivSeImpersonate        = "SeImpersonatePrivilege"
	PrivSeAssignPrimaryToken = "SeAssignPrimaryTokenPrivilege"
)

// IntegrityLevel represents a Windows Mandatory Integrity Control (MIC) RID.
type IntegrityLevel uint32

const (
	Untrusted        IntegrityLevel = 0x0000
	Low              IntegrityLevel = 0x1000
	Medium           IntegrityLevel = 0x2000
	MediumPlus       IntegrityLevel = 0x2100
	High             IntegrityLevel = 0x3000
	System           IntegrityLevel = 0x4000
	ProtectedProcess IntegrityLevel = 0x5000
)

// String returns a human-readable name for the integrity level.
func (l IntegrityLevel) String() string {
	switch l {
	case Untrusted:
		return "untrusted"
	case Low:
		return "low"
	case Medium:
		return "medium"
	case MediumPlus:
		return "medium_plus"
	case High:
		return "high"
	case System:
		return "system"
	case ProtectedProcess:
		return "protected_process"
	default:
		return fmt.Sprintf("0x%04x", uint32(l))
	}
}

// SID returns the canonical S-1-16-<rid> SID for this integrity level.
func (l IntegrityLevel) SID() string {
	return fmt.Sprintf("S-1-16-%d", uint32(l))
}

// ParseIntegritySID converts a Mandatory Integrity Level SID (S-1-16-<rid>)
// into its IntegrityLevel RID.
func ParseIntegritySID(sid string) (IntegrityLevel, bool) {
	norm := strings.ToUpper(strings.TrimSpace(sid))
	const prefix = "S-1-16-"
	if !strings.HasPrefix(norm, prefix) {
		return 0, false
	}
	ridStr := norm[len(prefix):]
	if ridStr == "" || strings.Contains(ridStr, "-") {
		return 0, false
	}
	v, err := strconv.ParseUint(ridStr, 10, 32)
	if err != nil {
		return 0, false
	}
	return IntegrityLevel(v), true
}

// Mandatory label policy bits (SYSTEM_MANDATORY_LABEL_*).
const (
	MandatoryNoWriteUp   uint32 = 0x00000001
	MandatoryNoReadUp    uint32 = 0x00000002
	MandatoryNoExecuteUp uint32 = 0x00000004
)

// MandatoryLabel represents a SYSTEM_MANDATORY_LABEL_ACE in an object's SACL.
type MandatoryLabel struct {
	Level  IntegrityLevel
	Policy uint32
	SID    string
}

// GroupEntry represents a group SID and its attributes inside a Windows access token.
type GroupEntry struct {
	SID       string
	Enabled   bool
	DenyOnly  bool
	Owner     bool
	Integrity bool
	Resource  bool
}

// PrivilegeEntry represents a privilege LUID/name and state inside a Windows access token.
type PrivilegeEntry struct {
	Name             string
	Enabled          bool
	EnabledByDefault bool
}

// Token models a Windows security access token.
type Token struct {
	UserSID         string
	OwnerSID        string
	PrimaryGroupSID string
	Groups          []GroupEntry
	RestrictedSIDs  []string
	Privileges      []PrivilegeEntry
	Integrity       IntegrityLevel
	Elevated        bool
	SplitToken      bool
	AppContainer    bool
	Capabilities    []string
}

// ObjectType identifies the Windows securable object type used for generic
// right mapping and Mandatory Integrity Control enforcement.
type ObjectType string

const (
	ObjectFile          ObjectType = "file"
	ObjectDirectory     ObjectType = "directory"
	ObjectRegistryKey   ObjectType = "registry_key"
	ObjectService       ObjectType = "service"
	ObjectScheduledTask ObjectType = "scheduled_task"
	ObjectNamedPipe     ObjectType = "named_pipe"
)

// Generic, special, standard, and object-specific Windows access right bitmasks.
const (
	// Generic access rights.
	GenericRead    uint32 = 0x80000000
	GenericWrite   uint32 = 0x40000000
	GenericExecute uint32 = 0x20000000
	GenericAll     uint32 = 0x10000000
	genericMask    uint32 = GenericRead | GenericWrite | GenericExecute | GenericAll

	// Special access rights.
	MaximumAllowed       uint32 = 0x02000000
	AccessSystemSecurity uint32 = 0x01000000

	// Standard access rights.
	StandardDelete         uint32 = 0x00010000
	StandardReadControl    uint32 = 0x00020000
	StandardWriteDAC       uint32 = 0x00040000
	StandardWriteOwner     uint32 = 0x00080000
	StandardSynchronize    uint32 = 0x00100000
	StandardRightsRequired uint32 = 0x000F0000
	StandardRightsAll      uint32 = 0x001F0000

	// File and directory access rights.
	FileReadData        uint32 = 0x00000001 // FILE_LIST_DIRECTORY for directories
	FileWriteData       uint32 = 0x00000002 // FILE_ADD_FILE for directories
	FileAppendData      uint32 = 0x00000004 // FILE_ADD_SUBDIRECTORY for directories
	FileReadEA          uint32 = 0x00000008
	FileWriteEA         uint32 = 0x00000010
	FileExecute         uint32 = 0x00000020 // FILE_TRAVERSE for directories
	FileDeleteChild     uint32 = 0x00000040
	FileReadAttributes  uint32 = 0x00000080
	FileWriteAttributes uint32 = 0x00000100
	FileGenericRead     uint32 = StandardReadControl | FileReadData | FileReadAttributes | FileReadEA | StandardSynchronize
	FileGenericWrite    uint32 = StandardReadControl | FileWriteData | FileWriteAttributes | FileWriteEA | FileAppendData | StandardSynchronize
	FileGenericExecute  uint32 = StandardReadControl | FileReadAttributes | FileExecute | StandardSynchronize
	FileAllAccess       uint32 = StandardRightsRequired | StandardSynchronize | 0x000001FF

	// Registry key access rights.
	KeyQueryValue       uint32 = 0x00000001
	KeySetValue         uint32 = 0x00000002
	KeyCreateSubKey     uint32 = 0x00000004
	KeyEnumerateSubKeys uint32 = 0x00000008
	KeyNotify           uint32 = 0x00000010
	KeyCreateLink       uint32 = 0x00000020
	KeyRead             uint32 = StandardReadControl | KeyQueryValue | KeyEnumerateSubKeys | KeyNotify
	KeyWrite            uint32 = StandardReadControl | KeySetValue | KeyCreateSubKey
	KeyExecute          uint32 = KeyRead
	KeyAllAccess        uint32 = StandardRightsRequired | 0x0000003F

	// Windows Service Control Manager (SCM) service access rights.
	ServiceQueryConfig         uint32 = 0x00000001
	ServiceChangeConfig        uint32 = 0x00000002
	ServiceQueryStatus         uint32 = 0x00000004
	ServiceEnumerateDependents uint32 = 0x00000008
	ServiceStart               uint32 = 0x00000010
	ServiceStop                uint32 = 0x00000020
	ServicePauseContinue       uint32 = 0x00000040
	ServiceInterrogate         uint32 = 0x00000080
	ServiceUserDefinedControl  uint32 = 0x00000100
	ServiceGenericRead         uint32 = StandardReadControl | ServiceQueryConfig | ServiceQueryStatus | ServiceInterrogate | ServiceEnumerateDependents
	ServiceGenericWrite        uint32 = StandardReadControl | ServiceChangeConfig
	ServiceGenericExecute      uint32 = StandardReadControl | ServiceStart | ServiceStop | ServicePauseContinue | ServiceUserDefinedControl
	ServiceAllAccess           uint32 = StandardRightsRequired | 0x000001FF
)

// ACEType classifies a Windows Access Control Entry.
type ACEType string

const (
	ACEAllow          ACEType = "allow"
	ACEDeny           ACEType = "deny"
	ACECallbackAllow  ACEType = "callback_allow"
	ACECallbackDeny   ACEType = "callback_deny"
	ACEObjectAllow    ACEType = "object_allow"
	ACEObjectDeny     ACEType = "object_deny"
	ACEMandatoryLabel ACEType = "mandatory_label"
)

// Windows ACE header inheritance flags (winnt.h).
const (
	ACEFlagObjectInherit      uint8 = 0x01 // OI
	ACEFlagContainerInherit   uint8 = 0x02 // CI
	ACEFlagNoPropagateInherit uint8 = 0x04 // NP
	ACEFlagInheritOnly        uint8 = 0x08 // IO
	ACEFlagInherited          uint8 = 0x10 // ID
)

// ACE represents a single Access Control Entry in a DACL or SACL.
type ACE struct {
	Type        ACEType
	Flags       uint8
	Mask        uint32
	SID         string
	Inherited   bool
	InheritOnly bool
	Condition   string
}

// SecurityDescriptor models a parsed Windows SECURITY_DESCRIPTOR.
type SecurityDescriptor struct {
	OwnerSID       string
	GroupSID       string
	DACLPresent    bool
	DACLProtected  bool
	DACL           []ACE
	MandatoryLabel *MandatoryLabel
}

// Decision captures the full explainable result of Evaluate.
type Decision struct {
	Outcome          Outcome
	RequestedMask    uint32
	GrantedMask      uint32
	DeniedMask       uint32
	Reason           string
	MatchedACEs      []string
	ViaPrivilege     string
	MandatoryBlocked bool
	NullDACL         bool
}
