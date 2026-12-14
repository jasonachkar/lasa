package remediation

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
)

// Resource identity / resolution classifications for Linux filesystem resources.
const (
	ResourceFound                 = "found"
	ResourceMissing               = "missing"
	ResourceInaccessible          = "inaccessible"
	ResourceReplaced              = "replaced"
	ResourceMoved                 = "moved"
	ResourceAmbiguous             = "ambiguous"
	ResourceScopeIncompatible     = "scope_incompatible"
	ResourceMetadataContradictory = "metadata_contradictory"
	ResourceEvidenceIncomplete    = "evidence_incomplete"
	ResourceIdentityUnsupported   = "identity_unsupported"
	ResourceLegacyLimitedIdentity = "legacy_limited_identity"
)

// Postcondition classifications distinguishing exact planned state from
// unrelated posture improvement, regression, replacement, and incomplete evidence.
const (
	PostconditionExactMatch        = "exact_planned_state_achieved"
	PostconditionImprovedDifferent = "posture_improved_different_state"
	PostconditionPartial           = "planned_state_partially_achieved"
	PostconditionUnchanged         = "planned_state_unchanged"
	PostconditionRegressed         = "security_posture_regressed"
	PostconditionResourceReplaced  = "resource_replaced"
	PostconditionResourceMissing   = "resource_no_longer_visible"
	PostconditionIncomparable      = "state_incomparable"
	PostconditionUnknown           = "state_unknown"
)

// LinuxFileIdentity is the collected evidence-backed identity of one Linux
// filesystem resource. Missing fields are explicit (Has* flags); zero values
// never substitute for unavailable evidence.
type LinuxFileIdentity struct {
	HostID         string    `json:"host_id,omitempty"`
	Platform       string    `json:"platform,omitempty"`
	BootID         string    `json:"boot_id,omitempty"`
	MountNamespace string    `json:"mount_namespace,omitempty"`
	UserNamespace  string    `json:"user_namespace,omitempty"`
	Path           string    `json:"path,omitempty"`
	ResourceType   string    `json:"resource_type,omitempty"` // file, directory
	HasDevice      bool      `json:"has_device,omitempty"`
	Device         uint64    `json:"device,omitempty"`
	HasInode       bool      `json:"has_inode,omitempty"`
	Inode          uint64    `json:"inode,omitempty"`
	HasMountID     bool      `json:"has_mount_id,omitempty"`
	MountID        uint64    `json:"mount_id,omitempty"`
	HasFSType      bool      `json:"has_fs_type,omitempty"`
	FSType         int64     `json:"fs_type,omitempty"`
	HasUID         bool      `json:"has_uid,omitempty"`
	UID            uint32    `json:"uid,omitempty"`
	HasGID         bool      `json:"has_gid,omitempty"`
	GID            uint32    `json:"gid,omitempty"`
	HasMode        bool      `json:"has_mode,omitempty"`
	Mode           uint32    `json:"mode,omitempty"` // permission bits only (0o7777)
	ACLState       string    `json:"acl_state,omitempty"`
	Capabilities   string    `json:"capabilities,omitempty"`
	FileID         string    `json:"file_id,omitempty"`
	ResourceID     string    `json:"resource_id,omitempty"`
	ObservedAt     time.Time `json:"observed_at,omitempty"`
	HasObservedAt  bool      `json:"has_observed_at,omitempty"`
	Limitations    []string  `json:"limitations,omitempty"`
}

// ResourceResolution is the typed result of resolving an Action against a Snapshot.
type ResourceResolution struct {
	Status      string              `json:"status"`
	Identity    LinuxFileIdentity   `json:"identity,omitempty"`
	File        *domain.File        `json:"-"`
	Observation *domain.Observation `json:"-"`
	Detail      string              `json:"detail,omitempty"`
	Limitations []string            `json:"limitations,omitempty"`
}

// ResourceStateCheck captures before/after resource-state verification for one action.
type ResourceStateCheck struct {
	BeforeResolution        ResourceResolution `json:"before_resolution"`
	AfterResolution         ResourceResolution `json:"after_resolution"`
	BeforeStateOK           bool               `json:"before_state_ok"`
	PostconditionStatus     string             `json:"postcondition_status"`
	ExactPostconditionMatch bool               `json:"exact_postcondition_match"`
	SecurityPostureImproved bool               `json:"security_posture_improved,omitempty"`
	UnintendedChanges       []string           `json:"unintended_changes,omitempty"`
	BeforeState             string             `json:"before_state,omitempty"`
	ExpectedAfterState      string             `json:"expected_after_state,omitempty"`
	ActualAfterState        string             `json:"actual_after_state,omitempty"`
	Detail                  string             `json:"detail,omitempty"`
	Limitations             []string           `json:"limitations,omitempty"`
}

// ResolveTargetResource locates the unique normalized filesystem record in snap
// that matches act's planned resource identity. First-match is never accepted
// when multiple candidates exist.
func ResolveTargetResource(snap *domain.Snapshot, act Action, requireCompleteIdentity bool) ResourceResolution {
	res := ResourceResolution{Status: ResourceMissing}
	if snap == nil {
		res.Status = ResourceEvidenceIncomplete
		res.Detail = "snapshot unavailable"
		return res
	}
	if strings.TrimSpace(act.TargetResource) == "" || !filepath.IsAbs(act.TargetResource) || filepath.Clean(act.TargetResource) != act.TargetResource {
		res.Status = ResourceScopeIncompatible
		res.Detail = fmt.Sprintf("action target_resource %q is not a canonical absolute path", act.TargetResource)
		return res
	}
	wantType := act.ResourceType
	if wantType != "file" && wantType != "directory" {
		res.Status = ResourceIdentityUnsupported
		res.Detail = fmt.Sprintf("unsupported resource_type %q for filesystem identity resolution", wantType)
		return res
	}
	if requireCompleteIdentity {
		if !act.HasExpectedDevice || act.ExpectedDevice == 0 || !act.HasExpectedInode || act.ExpectedInode == 0 {
			res.Status = ResourceEvidenceIncomplete
			res.Detail = "action missing mandatory device/inode identity for resource resolution"
			return res
		}
		if !act.HasExpectedMountID || act.ExpectedMountID == 0 {
			res.Status = ResourceEvidenceIncomplete
			res.Detail = "action missing mandatory mount_id identity for resource resolution"
			return res
		}
		if act.TargetNamespace == "" {
			res.Status = ResourceEvidenceIncomplete
			res.Detail = "action missing mandatory target_namespace for resource resolution"
			return res
		}
	}
	if !collectorComplete(snap, "filesystem") {
		res.Status = ResourceEvidenceIncomplete
		res.Detail = "filesystem collector coverage missing or incomplete; cannot establish resource identity"
		res.Limitations = append(res.Limitations, "incomplete_filesystem_inventory")
		return res
	}

	var matched []int
	pathHits := 0
	for i := range snap.Files {
		f := &snap.Files[i]
		if filepath.Clean(f.Path) != act.TargetResource {
			continue
		}
		pathHits++
		if act.TargetNamespace != "" && f.MountNamespace != "" && f.MountNamespace != act.TargetNamespace {
			continue
		}
		if act.TargetNamespace != "" && f.MountNamespace == "" {
			// Namespace required by action but absent on record -> incomplete evidence, not a match.
			continue
		}
		if act.HasExpectedDevice && act.ExpectedDevice != 0 && f.Device != act.ExpectedDevice {
			continue
		}
		if act.HasExpectedInode && act.ExpectedInode != 0 && f.Inode != act.ExpectedInode {
			continue
		}
		if act.HasExpectedMountID && act.ExpectedMountID != 0 {
			if f.MountID == 0 {
				continue
			}
			if f.MountID != act.ExpectedMountID {
				continue
			}
		}
		if act.HasExpectedFSType && act.ExpectedFSType != 0 {
			if f.FSType == 0 || f.FSType != act.ExpectedFSType {
				continue
			}
		}
		ft := f.Mode & posixFileTypeMask
		if wantType == "directory" {
			if ft != posixFileTypeDir {
				continue
			}
		} else { // file
			if ft != posixFileTypeReg {
				continue
			}
		}
		// Semantic Kind must not override contradictory kernel file-type bits.
		if wantType == "directory" && f.Kind != "" && f.Kind != "directory" {
			continue
		}
		if wantType == "file" && f.Kind == "directory" {
			continue
		}
		matched = append(matched, i)
	}

	// Detect contradictory records at the same path/namespace before accepting a match.
	if pathHits > 1 && len(matched) <= 1 {
		var sameScope []domain.File
		for i := range snap.Files {
			f := snap.Files[i]
			if filepath.Clean(f.Path) != act.TargetResource {
				continue
			}
			if act.TargetNamespace != "" && f.MountNamespace != "" && f.MountNamespace != act.TargetNamespace {
				continue
			}
			sameScope = append(sameScope, f)
		}
		if len(sameScope) > 1 {
			first := sameScope[0]
			for _, oth := range sameScope[1:] {
				if oth.Device != first.Device || oth.Inode != first.Inode || oth.MountID != first.MountID || (oth.Mode&0o7777) != (first.Mode&0o7777) {
					res.Status = ResourceMetadataContradictory
					res.Detail = fmt.Sprintf("contradictory filesystem records for %s in the same namespace scope", act.TargetResource)
					return res
				}
			}
			if len(matched) == 0 {
				res.Status = ResourceAmbiguous
				res.Detail = fmt.Sprintf("duplicate filesystem records for %s without unique identity match", act.TargetResource)
				return res
			}
		}
	}

	if len(matched) > 1 {
		res.Status = ResourceAmbiguous
		res.Detail = fmt.Sprintf("ambiguous resource identity: %d filesystem records match action %s at %s", len(matched), act.ID, act.TargetResource)
		return res
	}
	if len(matched) == 0 {
		// Distinguish replacement (same path, different device/inode) from missing.
		if pathHits > 0 && act.HasExpectedDevice && act.HasExpectedInode {
			for i := range snap.Files {
				f := &snap.Files[i]
				if filepath.Clean(f.Path) != act.TargetResource {
					continue
				}
				if act.TargetNamespace != "" && f.MountNamespace != "" && f.MountNamespace != act.TargetNamespace {
					continue
				}
				if f.Device != act.ExpectedDevice || f.Inode != act.ExpectedInode {
					res.Status = ResourceReplaced
					res.Detail = fmt.Sprintf("resource at %s replaced (expected dev=%d ino=%d, found dev=%d ino=%d)", act.TargetResource, act.ExpectedDevice, act.ExpectedInode, f.Device, f.Inode)
					id := identityFromFile(snap, f, wantType)
					res.Identity = id
					res.File = f
					return res
				}
			}
		}
		res.Status = ResourceMissing
		res.Detail = fmt.Sprintf("no filesystem record matches action %s at %s with required identity", act.ID, act.TargetResource)
		return res
	}

	f := &snap.Files[matched[0]]
	id := identityFromFile(snap, f, wantType)
	obs, obsOK, obsConflict, obsLegacy, obsReason := lookupFileMetadata(snap, f)
	if obsConflict {
		res.Status = ResourceMetadataContradictory
		res.Detail = "conflicting file.metadata observations for resolved resource"
		res.Identity = id
		res.File = f
		return res
	}
	if !obsOK {
		if obsLegacy {
			res.Status = ResourceLegacyLimitedIdentity
			res.Detail = obsReason
			res.Limitations = append(res.Limitations, obsReason)
			res.Identity = id
			res.File = f
			if obs != nil {
				res.Observation = obs
			}
			return res
		}
		res.Status = ResourceEvidenceIncomplete
		res.Detail = obsReason
		res.Identity = id
		res.File = f
		return res
	}
	if obs != nil && !obs.At.IsZero() {
		id.ObservedAt = obs.At.UTC()
		id.HasObservedAt = true
	}
	// Positive ACL / capability observation binding: normalized File fields alone
	// are insufficient for strict verification without matching filesystem facts.
	if err := requireACLCapabilityObservations(snap, f); err != nil {
		res.Status = ResourceEvidenceIncomplete
		res.Detail = err.Error()
		res.Identity = id
		res.File = f
		res.Observation = obs
		return res
	}
	res.Status = ResourceFound
	res.Identity = id
	res.File = f
	res.Observation = obs
	res.Detail = fmt.Sprintf("resolved %s %s (dev=%d ino=%d mount_id=%d)", wantType, act.TargetResource, f.Device, f.Inode, f.MountID)
	return res
}

// requireACLCapabilityObservations requires unique positively observed
// file.acl_present and file.capability facts that agree with normalized File fields.
func requireACLCapabilityObservations(snap *domain.Snapshot, f *domain.File) error {
	aclObs, err := requireObservedFilesystemFact(snap, f, "file.acl_present")
	if err != nil {
		return fmt.Errorf("file.acl_present binding: %w", err)
	}
	wantACLPresent := f.ACL == domain.Observed
	gotACLPresent := strings.EqualFold(strings.TrimSpace(aclObs.Value), "true")
	if wantACLPresent != gotACLPresent {
		return fmt.Errorf("file.acl_present observation %q disagrees with normalized ACL state %q", aclObs.Value, f.ACL)
	}
	if aclObs.State == domain.Unknown {
		return fmt.Errorf("file.acl_present observation state is unknown")
	}
	capObs, err := requireObservedFilesystemFact(snap, f, "file.capability")
	if err != nil {
		return fmt.Errorf("file.capability binding: %w", err)
	}
	capEnabled := strings.TrimSpace(f.Capabilities) != ""
	gotCap := strings.EqualFold(strings.TrimSpace(capObs.Value), "true")
	if capEnabled != gotCap {
		return fmt.Errorf("file.capability observation %q disagrees with normalized capabilities %q", capObs.Value, f.Capabilities)
	}
	return nil
}

func identityFromFile(snap *domain.Snapshot, f *domain.File, resourceType string) LinuxFileIdentity {
	id := LinuxFileIdentity{
		Path:         filepath.Clean(f.Path),
		ResourceType: resourceType,
		FileID:       f.ID,
		ACLState:     string(f.ACL),
		Capabilities: f.Capabilities,
	}
	if snap != nil {
		id.HostID = snap.Host.ID
		id.Platform = snap.Host.OS
		id.BootID = snap.Host.BootID
		id.UserNamespace = snap.Host.UserNamespace
	}
	if f.MountNamespace != "" {
		id.MountNamespace = f.MountNamespace
	} else if snap != nil {
		id.MountNamespace = snap.Host.MountNamespace
	}
	if f.Device != 0 {
		id.HasDevice = true
		id.Device = f.Device
	}
	if f.Inode != 0 {
		id.HasInode = true
		id.Inode = f.Inode
	}
	if f.MountID != 0 {
		id.HasMountID = true
		id.MountID = f.MountID
	}
	if f.FSType != 0 {
		id.HasFSType = true
		id.FSType = f.FSType
	}
	id.HasUID = true
	id.UID = f.UID
	id.HasGID = true
	id.GID = f.GID
	id.HasMode = true
	id.Mode = f.Mode & 0o7777
	if id.HostID != "" && id.MountNamespace != "" && id.HasDevice && id.HasInode {
		id.ResourceID = domain.Hash(id.HostID, "file", id.MountNamespace, fmt.Sprintf("%d:%d", id.Device, id.Inode), id.Path)
	}
	if f.MountID == 0 || f.FSType == 0 {
		id.Limitations = append(id.Limitations, "device/inode equality alone does not prove uninterrupted resource lifetime across reboots, overlays, or inode reuse")
	}
	return id
}

// POSIX file-type bits (platform-independent constants matching Linux/unix.S_IF*).
const (
	posixFileTypeMask = 0o170000
	posixFileTypeReg  = 0o100000
	posixFileTypeDir  = 0o040000
	posixFileTypeLnk  = 0o120000
	posixFileTypeFifo = 0o010000
	posixFileTypeSock = 0o140000
	posixFileTypeBlk  = 0o060000
	posixFileTypeChr  = 0o020000
)

func lookupFileMetadata(snap *domain.Snapshot, f *domain.File) (obs *domain.Observation, ok bool, conflict bool, legacy bool, reason string) {
	chosen, err := requireObservedFilesystemFact(snap, f, "file.metadata")
	if err != nil {
		if strings.Contains(err.Error(), "conflicting") {
			return nil, false, true, false, err.Error()
		}
		return nil, false, false, false, err.Error()
	}
	valid, isLegacy, why := assessment.ValidateFileMetadataObservation(chosen, *f)
	if isLegacy {
		return &chosen, false, false, true, why
	}
	if !valid {
		return &chosen, false, false, false, why
	}
	return &chosen, true, false, false, ""
}

// requireObservedFilesystemFact locates the unique positively observed filesystem
// collector fact for the exact resource and key. Empty collectors, simulation
// collectors, duplicates, and contradictions never establish strict verification.
func requireObservedFilesystemFact(snap *domain.Snapshot, f *domain.File, key string) (domain.Observation, error) {
	if snap == nil || f == nil {
		return domain.Observation{}, fmt.Errorf("snapshot or file unavailable")
	}
	var matches []domain.Observation
	for i := range snap.Observations {
		o := snap.Observations[i]
		if o.Key != key {
			continue
		}
		if o.Subject != f.ID && !(o.ResourceID != "" && o.ResourceID == f.ID) {
			continue
		}
		matches = append(matches, o)
	}
	if len(matches) == 0 {
		return domain.Observation{}, fmt.Errorf("positive %s observation is missing for resolved resource", key)
	}
	// Detect conflicts before filtering; do not drop inconvenient unknowns first.
	first := matches[0]
	for _, m := range matches[1:] {
		if m.Value != first.Value || m.State != first.State || m.Collector != first.Collector {
			return domain.Observation{}, fmt.Errorf("conflicting %s observations for resolved resource", key)
		}
	}
	if len(matches) > 1 {
		return domain.Observation{}, fmt.Errorf("duplicate %s observations for resolved resource", key)
	}
	chosen := matches[0]
	if chosen.State != domain.Observed && chosen.State != domain.NotApplicable {
		return domain.Observation{}, fmt.Errorf("%s observation state %q is not positively observed", key, chosen.State)
	}
	if strings.TrimSpace(chosen.Collector) == "" {
		return domain.Observation{}, fmt.Errorf("%s observation collector identity is empty", key)
	}
	if chosen.Collector == "counterfactual-sim" {
		return domain.Observation{}, fmt.Errorf("%s observation collector %q cannot establish actual observed verification", key, chosen.Collector)
	}
	if chosen.Collector != "filesystem" {
		return domain.Observation{}, fmt.Errorf("%s observation collector %q is not the filesystem collector", key, chosen.Collector)
	}
	return chosen, nil
}

// VerifyPlannedResourceState resolves and validates the actual before and after
// filesystem records against the planned action's expected before-state and
// exact proposed postcondition.
func VerifyPlannedResourceState(before, after *domain.Snapshot, act Action) ResourceStateCheck {
	check := ResourceStateCheck{
		PostconditionStatus: PostconditionUnknown,
		ExpectedAfterState:  fmt.Sprintf("mode=%04o", act.ProposedMode),
	}
	if act.ResourceType != "file" && act.ResourceType != "directory" {
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = "action is not a filesystem resource-targeted operation"
		return check
	}

	check.BeforeResolution = ResolveTargetResource(before, act, true)
	switch check.BeforeResolution.Status {
	case ResourceFound:
		// continue
	case ResourceReplaced:
		check.PostconditionStatus = PostconditionResourceReplaced
		check.Detail = "before snapshot shows a replaced resource; original planned before-state cannot be established: " + check.BeforeResolution.Detail
		return check
	case ResourceAmbiguous:
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = check.BeforeResolution.Detail
		return check
	case ResourceLegacyLimitedIdentity:
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = "legacy before-state evidence is insufficient for strict planned-operation verification: " + check.BeforeResolution.Detail
		check.Limitations = append(check.Limitations, check.BeforeResolution.Limitations...)
		return check
	default:
		check.PostconditionStatus = PostconditionUnknown
		check.Detail = "cannot establish original before-state: " + check.BeforeResolution.Detail
		return check
	}

	bf := check.BeforeResolution.File
	check.BeforeState = formatResourceState(bf)
	if mismatch := validateBeforeState(act, bf); mismatch != "" {
		check.BeforeStateOK = false
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = "planned before-state is not established by before snapshot: " + mismatch
		return check
	}
	check.BeforeStateOK = true

	check.AfterResolution = ResolveTargetResource(after, act, true)
	switch check.AfterResolution.Status {
	case ResourceFound:
		// continue
	case ResourceReplaced:
		check.PostconditionStatus = PostconditionResourceReplaced
		check.ExactPostconditionMatch = false
		check.Detail = check.AfterResolution.Detail
		if check.AfterResolution.File != nil {
			check.ActualAfterState = formatResourceState(check.AfterResolution.File)
		}
		return check
	case ResourceMissing:
		check.PostconditionStatus = PostconditionResourceMissing
		check.Detail = check.AfterResolution.Detail
		return check
	case ResourceAmbiguous:
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = check.AfterResolution.Detail
		return check
	case ResourceLegacyLimitedIdentity:
		check.PostconditionStatus = PostconditionUnknown
		check.Detail = "legacy after-state evidence is insufficient for exact postcondition verification: " + check.AfterResolution.Detail
		check.Limitations = append(check.Limitations, check.AfterResolution.Limitations...)
		return check
	default:
		check.PostconditionStatus = PostconditionUnknown
		check.Detail = "cannot establish after-state: " + check.AfterResolution.Detail
		return check
	}

	af := check.AfterResolution.File
	check.ActualAfterState = formatResourceState(af)

	// Detect unintended identity / ownership / ACL / capability / special-bit changes.
	check.UnintendedChanges = detectUnintendedChanges(act, bf, af)
	afterMode := af.Mode & 0o7777
	beforeMode := bf.Mode & 0o7777
	proposed := act.ProposedMode & 0o7777

	if len(check.UnintendedChanges) > 0 {
		check.ExactPostconditionMatch = false
		// Still classify mode relationship honestly.
		if afterMode == proposed {
			check.PostconditionStatus = PostconditionIncomparable
			check.Detail = fmt.Sprintf("after mode matches proposed %04o but unintended state changes occurred: %s", proposed, strings.Join(check.UnintendedChanges, "; "))
			return check
		}
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = fmt.Sprintf("unintended state changes prevent exact operation verification: %s", strings.Join(check.UnintendedChanges, "; "))
		return check
	}

	added := afterMode &^ beforeMode
	removed := beforeMode &^ afterMode
	intendedRemoval := beforeMode &^ proposed
	unexpectedRemoval := removed &^ intendedRemoval
	remainingIntended := intendedRemoval & afterMode

	switch {
	case added != 0:
		check.PostconditionStatus = PostconditionRegressed
		check.Detail = fmt.Sprintf("permission bits were added (%04o -> %04o); proposed was %04o", beforeMode, afterMode, proposed)
	case afterMode == proposed:
		check.ExactPostconditionMatch = true
		check.PostconditionStatus = PostconditionExactMatch
		check.SecurityPostureImproved = afterMode != beforeMode && bitsOnlyRemovedWrite(beforeMode, afterMode)
		check.Detail = fmt.Sprintf("exact planned postcondition established (%04o -> %04o) on resolved resource identity", beforeMode, afterMode)
	case afterMode == beforeMode:
		check.PostconditionStatus = PostconditionUnchanged
		check.Detail = fmt.Sprintf("resource mode unchanged at %04o (proposed %04o)", afterMode, proposed)
	case remainingIntended != 0 && unexpectedRemoval == 0:
		check.PostconditionStatus = PostconditionPartial
		check.Detail = fmt.Sprintf("partial intended permission removal (%04o -> %04o); proposed was %04o", beforeMode, afterMode, proposed)
	case unexpectedRemoval != 0:
		// Additional unapproved removal (e.g. 0777→0700 when 0755 proposed).
		check.PostconditionStatus = PostconditionImprovedDifferent
		check.Detail = fmt.Sprintf("after mode %04o removes additional unapproved permission bits beyond proposed %04o (can introduce operational regressions)", afterMode, proposed)
	default:
		check.PostconditionStatus = PostconditionIncomparable
		check.Detail = fmt.Sprintf("after mode %04o does not match proposed %04o (before %04o)", afterMode, proposed, beforeMode)
	}
	return check
}

func validateBeforeState(act Action, f *domain.File) string {
	if f == nil {
		return "before filesystem record missing"
	}
	if act.HasExpectedDevice && f.Device != act.ExpectedDevice {
		return fmt.Sprintf("device mismatch (plan=%d record=%d)", act.ExpectedDevice, f.Device)
	}
	if act.HasExpectedInode && f.Inode != act.ExpectedInode {
		return fmt.Sprintf("inode mismatch (plan=%d record=%d)", act.ExpectedInode, f.Inode)
	}
	if act.HasExpectedMountID && f.MountID != act.ExpectedMountID {
		return fmt.Sprintf("mount_id mismatch (plan=%d record=%d)", act.ExpectedMountID, f.MountID)
	}
	if act.TargetNamespace != "" && f.MountNamespace != "" && f.MountNamespace != act.TargetNamespace {
		return fmt.Sprintf("mount_namespace mismatch (plan=%q record=%q)", act.TargetNamespace, f.MountNamespace)
	}
	if act.HasExpectedFSType && act.ExpectedFSType != 0 && f.FSType != act.ExpectedFSType {
		return fmt.Sprintf("fs_type mismatch (plan=0x%x record=0x%x)", act.ExpectedFSType, f.FSType)
	}
	isDir := f.Kind == "directory" || (f.Mode&0o170000 == 0o040000)
	if act.ResourceType == "directory" && !isDir {
		return "resource type is not directory"
	}
	if act.ResourceType == "file" && isDir {
		return "resource type is not file"
	}
	if act.HasExpectedUID && f.UID != act.ExpectedUID {
		return fmt.Sprintf("uid mismatch (plan=%d record=%d)", act.ExpectedUID, f.UID)
	}
	if act.HasExpectedGID && f.GID != act.ExpectedGID {
		return fmt.Sprintf("gid mismatch (plan=%d record=%d)", act.ExpectedGID, f.GID)
	}
	if !act.HasExpectedMode {
		return "action missing HasExpectedMode for before-state verification"
	}
	if (f.Mode & 0o7777) != (act.ExpectedBeforeMode & 0o7777) {
		return fmt.Sprintf("mode mismatch (plan=%04o record=%04o)", act.ExpectedBeforeMode&0o7777, f.Mode&0o7777)
	}
	ft := f.Mode & posixFileTypeMask
	switch act.ResourceType {
	case "directory":
		if ft != posixFileTypeDir {
			return fmt.Sprintf("kernel file type is not directory (mode_type=%04o)", ft)
		}
	case "file":
		if ft != posixFileTypeReg {
			return fmt.Sprintf("kernel file type is not regular file (mode_type=%04o)", ft)
		}
	}
	// Positive ACL prerequisite: unknown/inaccessible is not confirmed absence.
	if f.ACL == domain.Unknown || f.ACL == "" {
		return "before ACL state is unknown; cannot establish chmod prerequisite"
	}
	if f.ACL == domain.Observed || len(f.ACLEntries) > 0 {
		return "before resource carries observed extended ACL state; planned chmod before-state is not established for automated permission remediation"
	}
	if f.ACL != domain.NotObserved {
		return fmt.Sprintf("before ACL state %q is unsupported for automated chmod verification", f.ACL)
	}
	if strings.TrimSpace(f.Capabilities) != "" {
		return "before resource carries file capabilities; planned chmod before-state is not established for automated permission remediation"
	}
	return ""
}

func detectUnintendedChanges(act Action, before, after *domain.File) []string {
	var out []string
	if before == nil || after == nil {
		return out
	}
	if before.Device != after.Device || before.Inode != after.Inode {
		out = append(out, fmt.Sprintf("resource identity changed (dev/ino %d/%d -> %d/%d)", before.Device, before.Inode, after.Device, after.Inode))
	}
	if before.MountID != 0 && after.MountID != 0 && before.MountID != after.MountID {
		out = append(out, fmt.Sprintf("mount_id changed (%d -> %d)", before.MountID, after.MountID))
	}
	if before.FSType != 0 && after.FSType != 0 && before.FSType != after.FSType {
		out = append(out, fmt.Sprintf("filesystem type changed (0x%x -> 0x%x)", before.FSType, after.FSType))
	}
	if before.MountNamespace != "" && after.MountNamespace != "" && before.MountNamespace != after.MountNamespace {
		out = append(out, fmt.Sprintf("mount_namespace changed (%s -> %s)", before.MountNamespace, after.MountNamespace))
	}
	beforeIsDir := before.Kind == "directory" || (before.Mode&0o170000 == 0o040000)
	afterIsDir := after.Kind == "directory" || (after.Mode&0o170000 == 0o040000)
	if beforeIsDir != afterIsDir {
		out = append(out, "resource type changed between directory and file")
	}
	if before.UID != after.UID {
		out = append(out, fmt.Sprintf("uid changed (%d -> %d)", before.UID, after.UID))
	}
	if before.GID != after.GID {
		out = append(out, fmt.Sprintf("gid changed (%d -> %d)", before.GID, after.GID))
	}
	if before.ACL != after.ACL {
		out = append(out, fmt.Sprintf("acl state changed (%s -> %s)", before.ACL, after.ACL))
	}
	if before.Capabilities != after.Capabilities {
		out = append(out, "file capabilities changed")
	}
	bSpecial := before.Mode & 0o7000
	aSpecial := after.Mode & 0o7000
	if bSpecial != aSpecial {
		out = append(out, fmt.Sprintf("special permission bits changed (%04o -> %04o)", bSpecial, aSpecial))
	}
	bPerm := before.Mode & 0o7777
	aPerm := after.Mode & 0o7777
	if (aPerm &^ bPerm) != 0 {
		out = append(out, fmt.Sprintf("permission bits were added (%04o -> %04o)", bPerm, aPerm))
	}
	// Extra bits removed beyond the approved transition are classified by the
	// mode switch as PostconditionImprovedDifferent / PostconditionPartial —
	// not as hard identity/security invariant failures.
	return out
}

func formatResourceState(f *domain.File) string {
	if f == nil {
		return ""
	}
	return fmt.Sprintf("mode=%04o uid=%d gid=%d inode=%d device=%d mount_id=%d fs_type=0x%x acl=%s caps=%q",
		f.Mode&0o7777, f.UID, f.GID, f.Inode, f.Device, f.MountID, f.FSType, f.ACL, f.Capabilities)
}

func bitsOnlyRemovedWrite(before, after uint32) bool {
	if (after &^ before) != 0 {
		return false
	}
	removed := before &^ after
	return removed != 0 && removed&^0o022 == 0
}

// observationAfterExecution reports whether the resolved after observation was
// collected after the given execution timestamp (when timestamps are available).
func observationAfterExecution(res ResourceResolution, execAt time.Time) error {
	if execAt.IsZero() {
		return fmt.Errorf("execution timestamp is required to establish post-execution observation chronology")
	}
	if !res.Identity.HasObservedAt || res.Identity.ObservedAt.IsZero() {
		return fmt.Errorf("after resource observation timestamp is missing; snapshot completion alone cannot establish post-execution resource state")
	}
	if !res.Identity.ObservedAt.After(execAt) {
		return fmt.Errorf("after resource observation at %s is not strictly after execution at %s", res.Identity.ObservedAt.UTC().Format(time.RFC3339), execAt.UTC().Format(time.RFC3339))
	}
	return nil
}
