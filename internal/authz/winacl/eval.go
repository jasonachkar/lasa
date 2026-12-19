package winacl

import (
	"fmt"
	"strings"
)

// MapGenericRights translates Windows generic access bits (GR/GW/GX/GA) into
// their object-type-specific equivalents and clears the generic bits.
func MapGenericRights(objType ObjectType, mask uint32) uint32 {
	if mask&genericMask == 0 {
		return mask
	}
	var readMap, writeMap, execMap, allMap uint32
	switch objType {
	case ObjectFile, ObjectDirectory, ObjectNamedPipe, ObjectScheduledTask:
		readMap = FileGenericRead
		writeMap = FileGenericWrite
		execMap = FileGenericExecute
		allMap = FileAllAccess
	case ObjectRegistryKey:
		readMap = KeyRead
		writeMap = KeyWrite
		execMap = KeyExecute
		allMap = KeyAllAccess
	case ObjectService:
		readMap = ServiceGenericRead
		writeMap = ServiceGenericWrite
		execMap = ServiceGenericExecute
		allMap = ServiceAllAccess
	default:
		return mask
	}

	out := mask &^ genericMask
	if mask&GenericRead != 0 {
		out |= readMap
	}
	if mask&GenericWrite != 0 {
		out |= writeMap
	}
	if mask&GenericExecute != 0 {
		out |= execMap
	}
	if mask&GenericAll != 0 {
		out |= allMap
	}
	return out
}

func isKnownObjectType(objType ObjectType) bool {
	switch objType {
	case ObjectFile, ObjectDirectory, ObjectRegistryKey, ObjectService, ObjectScheduledTask, ObjectNamedPipe:
		return true
	default:
		return false
	}
}

// Evaluate performs a conservative Windows access check for tok against sd for
// the given objType and desiredMask.
func Evaluate(tok Token, sd SecurityDescriptor, objType ObjectType, desiredMask uint32) Decision {
	if desiredMask == 0 {
		return Decision{
			Outcome: Unknown,
			Reason:  "desired access mask is zero",
		}
	}
	if !isKnownObjectType(objType) {
		return Decision{
			Outcome:       Unknown,
			RequestedMask: desiredMask,
			Reason:        fmt.Sprintf("unknown object type %q", objType),
		}
	}
	if strings.TrimSpace(tok.UserSID) == "" {
		return Decision{
			Outcome:       Unknown,
			RequestedMask: desiredMask,
			Reason:        "token user SID is empty",
		}
	}
	if desiredMask&MaximumAllowed != 0 {
		return Decision{
			Outcome:       Unknown,
			RequestedMask: desiredMask,
			Reason:        "MAXIMUM_ALLOWED requires explicit access bits",
		}
	}

	reqMask := MapGenericRights(objType, desiredMask)

	// 1. Evaluate Mandatory Integrity Control (MIC) first.
	if sd.MandatoryLabel != nil && tok.Integrity < sd.MandatoryLabel.Level {
		micBlocked := micBlockedMask(objType, sd.MandatoryLabel.Policy)
		if blocked := reqMask & micBlocked; blocked != 0 {
			return Decision{
				Outcome:          Deny,
				RequestedMask:    reqMask,
				DeniedMask:       blocked,
				MandatoryBlocked: true,
				Reason: fmt.Sprintf("mandatory integrity control blocked access (token=%s < object=%s)",
					tok.Integrity.String(), sd.MandatoryLabel.Level.String()),
			}
		}
	}

	// 2. Distinguish NULL DACL (!DACLPresent) from Empty DACL (DACLPresent && len(DACL) == 0).
	if !sd.DACLPresent {
		if reqMask&AccessSystemSecurity != 0 {
			if hasEnabledPrivilege(tok, PrivSeSecurity) {
				return Decision{
					Outcome:       Allow,
					RequestedMask: reqMask,
					GrantedMask:   reqMask,
					NullDACL:      true,
					ViaPrivilege:  PrivSeSecurity,
					Reason:        "null DACL grants object access and SeSecurityPrivilege grants ACCESS_SYSTEM_SECURITY",
				}
			}
			return Decision{
				Outcome:       Deny,
				RequestedMask: reqMask,
				GrantedMask:   reqMask &^ AccessSystemSecurity,
				DeniedMask:    AccessSystemSecurity,
				NullDACL:      true,
				Reason:        "ACCESS_SYSTEM_SECURITY requires SeSecurityPrivilege even with null DACL",
			}
		}
		return Decision{
			Outcome:       Allow,
			RequestedMask: reqMask,
			GrantedMask:   reqMask,
			NullDACL:      true,
			Reason:        "null DACL grants full access",
		}
	}

	// 3. Evaluate DACL against normal token SIDs.
	hasOwnerRights := daclHasOwnerRightsACE(sd.DACL)
	primaryOwner := isTokenOwner(tok, sd.OwnerSID)
	primaryPass := evalDACLPass(
		sd.DACL,
		objType,
		reqMask,
		func(sid string) bool { return tokenMatchesAllow(tok, sid) },
		func(sid string) bool { return tokenMatchesDeny(tok, sid) },
		primaryOwner,
		hasOwnerRights,
	)

	finalPass := primaryPass

	// 4. For restricted tokens, enforce dual-check against RestrictedSIDs.
	if len(tok.RestrictedSIDs) > 0 {
		restrictedOwner := sidInList(sd.OwnerSID, tok.RestrictedSIDs)
		restrictedPass := evalDACLPass(
			sd.DACL,
			objType,
			reqMask,
			func(sid string) bool { return sidInList(sid, tok.RestrictedSIDs) },
			func(sid string) bool { return sidInList(sid, tok.RestrictedSIDs) },
			restrictedOwner,
			hasOwnerRights,
		)
		finalPass = combinePasses(primaryPass, restrictedPass)
	}

	if finalPass.outcome == Allow {
		return Decision{
			Outcome:       Allow,
			RequestedMask: reqMask,
			GrantedMask:   finalPass.granted,
			MatchedACEs:   finalPass.matched,
			Reason:        finalPass.reason,
		}
	}

	// 5. Account for enabled privileges explicitly via ViaPrivilege without
	// conflating them with ordinary DACL grants.
	privMask, usedPrivs := privilegeGrantedMask(tok, objType, reqMask, finalPass.unconditionalGranted)
	if len(usedPrivs) > 0 && (reqMask&^(finalPass.unconditionalGranted|privMask)) == 0 {
		via := strings.Join(usedPrivs, ",")
		return Decision{
			Outcome:       Allow,
			RequestedMask: reqMask,
			GrantedMask:   reqMask,
			MatchedACEs:   finalPass.matched,
			ViaPrivilege:  via,
			Reason:        fmt.Sprintf("access granted via enabled privilege %s", via),
		}
	}

	return Decision{
		Outcome:       finalPass.outcome,
		RequestedMask: reqMask,
		GrantedMask:   finalPass.granted,
		DeniedMask:    finalPass.denied,
		MatchedACEs:   finalPass.matched,
		Reason:        finalPass.reason,
	}
}

type daclPassResult struct {
	outcome              Outcome
	granted              uint32
	unconditionalGranted uint32
	denied               uint32
	matched              []string
	reason               string
}

func evalDACLPass(
	dacl []ACE,
	objType ObjectType,
	reqMask uint32,
	matchAllow func(string) bool,
	matchDeny func(string) bool,
	isOwner bool,
	hasOwnerRights bool,
) daclPassResult {
	remaining := reqMask
	var granted uint32
	var denied uint32
	var condAllowBits uint32
	var condDenyBits uint32
	var matched []string

	for idx, ace := range dacl {
		if ace.InheritOnly || ace.Flags&ACEFlagInheritOnly != 0 {
			continue
		}
		if ace.Type == ACEMandatoryLabel {
			continue
		}

		aceMask := MapGenericRights(objType, ace.Mask) &^ AccessSystemSecurity
		if aceMask == 0 {
			continue
		}

		isOwnerRightsACE := strings.EqualFold(ace.SID, OwnerRightsSID)

		switch ace.Type {
		case ACEDeny, ACEObjectDeny:
			if (isOwnerRightsACE && isOwner) || (!isOwnerRightsACE && matchDeny(ace.SID)) {
				hit := remaining & aceMask
				if hit != 0 {
					denied |= hit
					remaining &^= hit
					matched = append(matched, fmt.Sprintf("ace[%d]:%s:%s:0x%08x", idx, ace.Type, ace.SID, hit))
				}
			}

		case ACEAllow, ACEObjectAllow:
			if (isOwnerRightsACE && isOwner) || (!isOwnerRightsACE && matchAllow(ace.SID)) {
				hit := remaining & aceMask
				if hit != 0 {
					granted |= hit
					remaining &^= hit
					matched = append(matched, fmt.Sprintf("ace[%d]:%s:%s:0x%08x", idx, ace.Type, ace.SID, hit))
				}
			}

		case ACECallbackDeny:
			if (isOwnerRightsACE && isOwner) || (!isOwnerRightsACE && matchDeny(ace.SID)) {
				hit := remaining & aceMask
				if hit != 0 {
					condDenyBits |= hit
					matched = append(matched, fmt.Sprintf("ace[%d]:%s:%s:0x%08x", idx, ace.Type, ace.SID, hit))
				}
			}

		case ACECallbackAllow:
			if (isOwnerRightsACE && isOwner) || (!isOwnerRightsACE && matchAllow(ace.SID)) {
				hit := remaining & aceMask
				if hit != 0 {
					condAllowBits |= hit
					matched = append(matched, fmt.Sprintf("ace[%d]:%s:%s:0x%08x", idx, ace.Type, ace.SID, hit))
				}
			}
		}

		if remaining == 0 && condDenyBits == 0 {
			break
		}
	}

	// Default owner implicit READ_CONTROL | WRITE_DAC applies only when no
	// OWNER_RIGHTS (S-1-3-4) ACE is present in the DACL.
	if isOwner && !hasOwnerRights {
		implicit := reqMask & (StandardReadControl | StandardWriteDAC)
		if implicit != 0 {
			granted |= implicit
			remaining &^= implicit
			denied &^= implicit
			condDenyBits &^= implicit
			matched = append(matched, fmt.Sprintf("owner-implicit:0x%08x", implicit))
		}
	}

	unconditionalGranted := granted &^ condDenyBits

	if denied != 0 {
		if (denied &^ condAllowBits) == 0 {
			return daclPassResult{
				outcome:              Conditional,
				granted:              granted,
				unconditionalGranted: unconditionalGranted,
				denied:               denied,
				matched:              matched,
				reason:               "conditional allow ACE precedes matching deny ACE",
			}
		}
		return daclPassResult{
			outcome:              Deny,
			granted:              granted,
			unconditionalGranted: unconditionalGranted,
			denied:               denied,
			matched:              matched,
			reason:               "explicit deny ACE blocked requested access",
		}
	}

	if remaining == 0 {
		if condDenyBits&granted != 0 {
			return daclPassResult{
				outcome:              Conditional,
				granted:              granted,
				unconditionalGranted: unconditionalGranted,
				matched:              matched,
				reason:               "conditional deny ACE may block granted access",
			}
		}
		return daclPassResult{
			outcome:              Allow,
			granted:              granted,
			unconditionalGranted: unconditionalGranted,
			matched:              matched,
			reason:               "all requested access bits granted by DACL",
		}
	}

	if (remaining &^ condAllowBits) == 0 {
		return daclPassResult{
			outcome:              Conditional,
			granted:              granted,
			unconditionalGranted: unconditionalGranted,
			matched:              matched,
			reason:               "requested access depends on conditional allow ACE",
		}
	}

	reason := "DACL does not grant all requested access bits"
	if len(dacl) == 0 {
		reason = "empty DACL denies access"
	}
	return daclPassResult{
		outcome:              Deny,
		granted:              granted,
		unconditionalGranted: unconditionalGranted,
		denied:               remaining,
		matched:              matched,
		reason:               reason,
	}
}

func combinePasses(primary, restricted daclPassResult) daclPassResult {
	combinedMatched := make([]string, 0, len(primary.matched)+len(restricted.matched))
	combinedMatched = append(combinedMatched, primary.matched...)
	for _, m := range restricted.matched {
		combinedMatched = append(combinedMatched, "restricted:"+m)
	}

	uncond := primary.unconditionalGranted & restricted.unconditionalGranted
	granted := primary.granted & restricted.granted

	if primary.outcome == Deny {
		return daclPassResult{
			outcome:              Deny,
			granted:              granted,
			unconditionalGranted: uncond,
			denied:               primary.denied,
			matched:              combinedMatched,
			reason:               primary.reason,
		}
	}
	if restricted.outcome == Deny {
		return daclPassResult{
			outcome:              Deny,
			granted:              granted,
			unconditionalGranted: uncond,
			denied:               restricted.denied,
			matched:              combinedMatched,
			reason:               "restricted token SIDs denied access: " + restricted.reason,
		}
	}
	if primary.outcome == Conditional || restricted.outcome == Conditional {
		return daclPassResult{
			outcome:              Conditional,
			granted:              granted,
			unconditionalGranted: uncond,
			matched:              combinedMatched,
			reason:               "access depends on conditional ACE in restricted token evaluation",
		}
	}
	return daclPassResult{
		outcome:              Allow,
		granted:              granted,
		unconditionalGranted: uncond,
		matched:              combinedMatched,
		reason:               "all requested access bits granted to both primary and restricted SIDs",
	}
}

func micBlockedMask(objType ObjectType, policy uint32) uint32 {
	var writeBits, readBits, execBits uint32
	switch objType {
	case ObjectFile, ObjectDirectory, ObjectNamedPipe, ObjectScheduledTask:
		writeBits = StandardWriteDAC | StandardWriteOwner | StandardDelete | AccessSystemSecurity |
			FileWriteData | FileAppendData | FileWriteEA | FileWriteAttributes | FileDeleteChild
		readBits = StandardReadControl | FileReadData | FileReadEA | FileReadAttributes
		execBits = FileExecute
	case ObjectRegistryKey:
		writeBits = StandardWriteDAC | StandardWriteOwner | StandardDelete | AccessSystemSecurity |
			KeySetValue | KeyCreateSubKey | KeyCreateLink
		readBits = StandardReadControl | KeyQueryValue | KeyEnumerateSubKeys | KeyNotify
		execBits = KeyExecute
	case ObjectService:
		writeBits = StandardWriteDAC | StandardWriteOwner | StandardDelete | AccessSystemSecurity |
			ServiceChangeConfig | ServiceStart | ServiceStop | ServicePauseContinue | ServiceUserDefinedControl
		readBits = StandardReadControl | ServiceQueryConfig | ServiceQueryStatus | ServiceEnumerateDependents | ServiceInterrogate
		execBits = ServiceStart | ServiceStop | ServicePauseContinue | ServiceUserDefinedControl
	}

	var blocked uint32
	if policy&MandatoryNoWriteUp != 0 {
		blocked |= writeBits
	}
	if policy&MandatoryNoReadUp != 0 {
		blocked |= readBits
	}
	if policy&MandatoryNoExecuteUp != 0 {
		blocked |= execBits
	}
	return blocked
}

func daclHasOwnerRightsACE(dacl []ACE) bool {
	for _, ace := range dacl {
		if ace.InheritOnly || ace.Flags&ACEFlagInheritOnly != 0 {
			continue
		}
		if strings.EqualFold(ace.SID, OwnerRightsSID) {
			return true
		}
	}
	return false
}

func isTokenOwner(tok Token, ownerSID string) bool {
	if ownerSID == "" {
		return false
	}
	if strings.EqualFold(tok.UserSID, ownerSID) || strings.EqualFold(tok.OwnerSID, ownerSID) {
		return true
	}
	for _, g := range tok.Groups {
		if g.Owner && g.Enabled && !g.DenyOnly && strings.EqualFold(g.SID, ownerSID) {
			return true
		}
	}
	return false
}

func tokenMatchesAllow(tok Token, sid string) bool {
	if strings.EqualFold(tok.UserSID, sid) {
		return true
	}
	for _, g := range tok.Groups {
		if g.Enabled && !g.DenyOnly && strings.EqualFold(g.SID, sid) {
			return true
		}
	}
	if tok.AppContainer {
		if strings.EqualFold(sid, AllAppPackagesSID) {
			return true
		}
		if sidInList(sid, tok.Capabilities) {
			return true
		}
	}
	return false
}

func tokenMatchesDeny(tok Token, sid string) bool {
	if strings.EqualFold(tok.UserSID, sid) {
		return true
	}
	for _, g := range tok.Groups {
		if (g.Enabled || g.DenyOnly) && strings.EqualFold(g.SID, sid) {
			return true
		}
	}
	if tok.AppContainer {
		if strings.EqualFold(sid, AllAppPackagesSID) {
			return true
		}
		if sidInList(sid, tok.Capabilities) {
			return true
		}
	}
	return false
}

func sidInList(sid string, list []string) bool {
	if sid == "" {
		return false
	}
	for _, item := range list {
		if strings.EqualFold(item, sid) {
			return true
		}
	}
	return false
}

func hasEnabledPrivilege(tok Token, name string) bool {
	for _, p := range tok.Privileges {
		if p.Enabled && strings.EqualFold(p.Name, name) {
			return true
		}
	}
	return false
}

func privilegeGrantedMask(tok Token, objType ObjectType, reqMask, alreadyGranted uint32) (uint32, []string) {
	needed := reqMask &^ alreadyGranted
	if needed == 0 {
		return 0, nil
	}
	var granted uint32
	var used []string

	if needed&AccessSystemSecurity != 0 && hasEnabledPrivilege(tok, PrivSeSecurity) {
		granted |= AccessSystemSecurity
		used = append(used, PrivSeSecurity)
	}
	if needed&StandardWriteOwner != 0 && hasEnabledPrivilege(tok, PrivSeTakeOwnership) {
		granted |= StandardWriteOwner
		used = append(used, PrivSeTakeOwnership)
	}

	isFSOrReg := objType == ObjectFile || objType == ObjectDirectory || objType == ObjectRegistryKey
	if isFSOrReg && hasEnabledPrivilege(tok, PrivSeBackup) {
		var backupBits uint32
		if objType == ObjectRegistryKey {
			backupBits = KeyRead
		} else {
			backupBits = FileGenericRead
		}
		if (needed &^ granted & backupBits) != 0 {
			granted |= backupBits
			used = append(used, PrivSeBackup)
		}
	}
	if isFSOrReg && hasEnabledPrivilege(tok, PrivSeRestore) {
		var restoreBits uint32
		if objType == ObjectRegistryKey {
			restoreBits = KeyWrite | StandardDelete | StandardWriteDAC | StandardWriteOwner | KeyCreateLink
		} else {
			restoreBits = FileGenericWrite | StandardDelete | StandardWriteDAC | StandardWriteOwner | FileDeleteChild
		}
		if (needed &^ granted & restoreBits) != 0 {
			granted |= restoreBits
			used = append(used, PrivSeRestore)
		}
	}

	return granted, used
}

// StandardUserToken returns a representative non-administrative authenticated
// interactive user token running at Medium integrity (typical unprivileged user).
func StandardUserToken() Token {
	return Token{
		UserSID:         "S-1-5-21-0-0-0-1001",
		OwnerSID:        "S-1-5-21-0-0-0-1001",
		PrimaryGroupSID: UsersSID,
		Groups: []GroupEntry{
			{SID: UsersSID, Enabled: true},
			{SID: AuthenticatedUsersSID, Enabled: true},
			{SID: WorldSID, Enabled: true},
			{SID: InteractiveSID, Enabled: true},
		},
		Integrity: Medium,
		Elevated:  false,
	}
}

func modifyMasksForObject(objType ObjectType) []uint32 {
	switch objType {
	case ObjectFile, ObjectNamedPipe, ObjectScheduledTask:
		return []uint32{FileWriteData, FileAppendData, StandardWriteDAC, StandardWriteOwner, StandardDelete}
	case ObjectDirectory:
		return []uint32{FileWriteData, FileAppendData, FileDeleteChild, StandardWriteDAC, StandardWriteOwner, StandardDelete}
	case ObjectRegistryKey:
		return []uint32{KeySetValue, KeyCreateSubKey, StandardWriteDAC, StandardWriteOwner, StandardDelete}
	case ObjectService:
		return []uint32{ServiceChangeConfig, StandardWriteDAC, StandardWriteOwner, StandardDelete}
	default:
		return nil
	}
}

// NonAdminCanModify checks whether a standard non-administrative user can
// modify or take control of an object with the given SecurityDescriptor.
// Each modification right is checked individually so partial write grants
// (e.g. FILE_WRITE_DATA without WRITE_DAC) are never missed.
func NonAdminCanModify(sd SecurityDescriptor, objType ObjectType) Decision {
	masks := modifyMasksForObject(objType)
	if len(masks) == 0 {
		return Decision{
			Outcome: Unknown,
			Reason:  fmt.Sprintf("unknown object type %q", objType),
		}
	}

	tok := StandardUserToken()
	var totalReq uint32
	var allowedMask uint32
	var matched []string
	var firstAllow Decision
	var firstConditional *Decision
	var firstUnknown *Decision
	var lastDeny Decision

	for _, m := range masks {
		totalReq |= m
		dec := Evaluate(tok, sd, objType, m)
		switch dec.Outcome {
		case Allow:
			if firstAllow.Outcome == "" {
				firstAllow = dec
			}
			allowedMask |= dec.GrantedMask
			matched = append(matched, dec.MatchedACEs...)
		case Conditional:
			if firstConditional == nil {
				c := dec
				firstConditional = &c
			}
			matched = append(matched, dec.MatchedACEs...)
		case Unknown:
			if firstUnknown == nil {
				u := dec
				firstUnknown = &u
			}
		case Deny:
			lastDeny = dec
		}
	}

	if firstAllow.Outcome == Allow {
		firstAllow.RequestedMask = totalReq
		firstAllow.GrantedMask = allowedMask
		firstAllow.MatchedACEs = dedupStrings(matched)
		return firstAllow
	}
	if firstConditional != nil {
		firstConditional.RequestedMask = totalReq
		firstConditional.MatchedACEs = dedupStrings(matched)
		return *firstConditional
	}
	if firstUnknown != nil {
		firstUnknown.RequestedMask = totalReq
		return *firstUnknown
	}
	lastDeny.RequestedMask = totalReq
	return lastDeny
}

// NonAdminCanModifyPath evaluates whether a standard non-administrative user
// can modify the target file/directory directly OR replace/hijack it via a
// writable ancestor directory.
func NonAdminCanModifyPath(ancestors []SecurityDescriptor, target SecurityDescriptor, isDir bool) Decision {
	targetType := ObjectFile
	if isDir {
		targetType = ObjectDirectory
	}
	targetDec := NonAdminCanModify(target, targetType)
	if targetDec.Outcome == Allow {
		return targetDec
	}

	tok := StandardUserToken()
	ancestorMasks := []uint32{FileWriteData, FileDeleteChild, StandardWriteDAC, StandardWriteOwner}
	var condDec *Decision

	for idx, anc := range ancestors {
		for _, m := range ancestorMasks {
			dec := Evaluate(tok, anc, ObjectDirectory, m)
			if dec.Outcome == Allow {
				dec.Reason = fmt.Sprintf("non-admin can modify ancestor directory[%d] (mask=0x%08x)", idx, m)
				return dec
			}
			if dec.Outcome == Conditional && condDec == nil {
				c := dec
				c.Reason = fmt.Sprintf("non-admin modification of ancestor directory[%d] is conditional", idx)
				condDec = &c
			}
		}
	}

	if targetDec.Outcome == Conditional {
		return targetDec
	}
	if condDec != nil {
		return *condDec
	}
	return targetDec
}

// NonAdminCanModifyService checks whether a standard non-administrative user
// can modify a Windows service configuration or security descriptor.
func NonAdminCanModifyService(sd SecurityDescriptor) Decision {
	return NonAdminCanModify(sd, ObjectService)
}

func dedupStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
