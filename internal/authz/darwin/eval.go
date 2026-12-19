package darwin

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// MaxACLTextBytes bounds ACL text input parsed by ParseDarwinACLText.
	MaxACLTextBytes = 64 << 10
	// MaxACECount bounds the maximum number of ACE entries parsed from text.
	MaxACECount = 128
	// MaxPermsPerACE bounds the maximum number of comma-separated tokens per ACE.
	MaxPermsPerACE = 64
)

// ParseDarwinACLText parses a bounded textual representation of Darwin extended
// ACL entries (such as output from `ls -le` or canonical `chmod` ACE syntax).
//
// Each non-empty, non-comment line has the form:
//
//	[index:] <principal> <allow|deny> <perm[,perm|flag...]>
//
// Supported principal forms include `uid:<n>`, `gid:<n>`, `uuid:<UUID>`,
// `user:<name|uid|uuid>`, `group:<name|gid|uuid>`, `everyone`, or a bare UUID.
// Unresolved symbolic user/group names set ACE.UnknownQualifier = true.
func ParseDarwinACLText(text string) ([]ACE, error) {
	if len(text) > MaxACLTextBytes {
		return nil, fmt.Errorf("ACL text exceeds %d-byte limit", MaxACLTextBytes)
	}
	lines := strings.Split(text, "\n")
	var aces []ACE

	for lineIdx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(aces) >= MaxACECount {
			return nil, fmt.Errorf("ACL exceeds maximum of %d entries", MaxACECount)
		}

		// Strip optional leading numeric index prefix ("0: ...").
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			prefix := strings.TrimSpace(line[:colon])
			if isAllDigits(prefix) {
				line = strings.TrimSpace(line[colon+1:])
			}
		}

		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("ACL line %d: expected 3 fields (<principal> <allow|deny> <perms>), got %d", lineIdx+1, len(fields))
		}

		ace, err := parsePrincipalSpec(fields[0])
		if err != nil {
			return nil, fmt.Errorf("ACL line %d: %w", lineIdx+1, err)
		}

		switch strings.ToLower(fields[1]) {
		case "allow":
			ace.Allow = true
		case "deny":
			ace.Allow = false
		default:
			return nil, fmt.Errorf("ACL line %d: invalid action %q (want allow or deny)", lineIdx+1, fields[1])
		}

		permTokens := strings.Split(fields[2], ",")
		if len(permTokens) > MaxPermsPerACE {
			return nil, fmt.Errorf("ACL line %d: permission list exceeds %d items", lineIdx+1, MaxPermsPerACE)
		}
		seen := make(map[AccessOp]struct{}, len(permTokens))
		for _, rawTok := range permTokens {
			tok := strings.ToLower(strings.TrimSpace(rawTok))
			if tok == "" {
				return nil, fmt.Errorf("ACL line %d: empty permission token", lineIdx+1)
			}
			switch tok {
			case "inherited":
				ace.Inherited = true
			case "inherit_only", "only_inherit":
				ace.InheritOnly = true
			case "file_inherit", "directory_inherit", "limit_inherit":
				// Valid inheritance propagation flags; they do not change current object matching.
			default:
				op, ok := mapDarwinACLPerm(tok)
				if !ok {
					return nil, fmt.Errorf("ACL line %d: unknown permission %q", lineIdx+1, tok)
				}
				if _, dup := seen[op]; !dup {
					seen[op] = struct{}{}
					ace.Perms = append(ace.Perms, op)
				}
			}
		}
		if len(ace.Perms) == 0 {
			return nil, fmt.Errorf("ACL line %d: ACE contains no access permissions", lineIdx+1)
		}
		aces = append(aces, ace)
	}
	return aces, nil
}

func parsePrincipalSpec(spec string) (ACE, error) {
	var ace ACE
	lower := strings.ToLower(spec)
	if lower == "everyone" || lower == "group:everyone" || lower == "user:everyone" {
		ace.PrincipalUUID = EveryoneUUID
		return ace, nil
	}
	if isValidUUID(spec) {
		ace.PrincipalUUID = strings.ToUpper(spec)
		return ace, nil
	}

	kind, val, hasColon := strings.Cut(spec, ":")
	if !hasColon || val == "" {
		return ace, fmt.Errorf("invalid principal %q", spec)
	}
	switch strings.ToLower(kind) {
	case "uid":
		id, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return ace, fmt.Errorf("invalid uid %q: %w", val, err)
		}
		u := uint32(id)
		ace.PrincipalUID = &u
		return ace, nil
	case "gid":
		id, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return ace, fmt.Errorf("invalid gid %q: %w", val, err)
		}
		g := uint32(id)
		ace.PrincipalGID = &g
		return ace, nil
	case "uuid":
		if !isValidUUID(val) {
			return ace, fmt.Errorf("invalid uuid %q", val)
		}
		ace.PrincipalUUID = strings.ToUpper(val)
		return ace, nil
	case "user":
		if strings.EqualFold(val, "root") {
			u := uint32(0)
			ace.PrincipalUID = &u
			return ace, nil
		}
		if id, err := strconv.ParseUint(val, 10, 32); err == nil {
			u := uint32(id)
			ace.PrincipalUID = &u
			return ace, nil
		}
		if isValidUUID(val) {
			ace.PrincipalUUID = strings.ToUpper(val)
			return ace, nil
		}
		ace.UnknownQualifier = true
		return ace, nil
	case "group":
		switch strings.ToLower(val) {
		case "wheel":
			g := WheelGID
			ace.PrincipalGID = &g
			return ace, nil
		case "staff":
			g := StaffGID
			ace.PrincipalGID = &g
			return ace, nil
		case "admin":
			g := AdminGID
			ace.PrincipalGID = &g
			return ace, nil
		}
		if id, err := strconv.ParseUint(val, 10, 32); err == nil {
			g := uint32(id)
			ace.PrincipalGID = &g
			return ace, nil
		}
		if isValidUUID(val) {
			ace.PrincipalUUID = strings.ToUpper(val)
			return ace, nil
		}
		ace.UnknownQualifier = true
		return ace, nil
	default:
		return ace, fmt.Errorf("unsupported principal qualifier %q", kind)
	}
}

func mapDarwinACLPerm(tok string) (AccessOp, bool) {
	switch tok {
	case "read", "list", "readattr", "readextattr", "readsecurity":
		return OpRead, true
	case "write", "add_file", "add_subdirectory":
		return OpWrite, true
	case "execute", "search":
		return OpExecute, true
	case "append":
		return OpAppend, true
	case "delete":
		return OpDelete, true
	case "delete_child":
		return OpDeleteChild, true
	case "writeattr":
		return OpWriteAttr, true
	case "writeextattr":
		return OpWriteExtAttr, true
	case "writesecurity":
		return OpWriteSecurity, true
	case "chown":
		return OpChown, true
	default:
		return "", false
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasSIPEntitlement(p Principal) bool {
	if !p.CodeSigned {
		return false
	}
	for _, ent := range p.Entitlements {
		if ent == "com.apple.rootless.install" ||
			ent == "com.apple.rootless.install.heritable" ||
			strings.HasPrefix(ent, "com.apple.rootless.storage.") {
			return true
		}
	}
	return false
}

func hasTCCEntitlement(p Principal) bool {
	if !p.CodeSigned {
		return false
	}
	for _, ent := range p.Entitlements {
		if ent == "com.apple.private.tcc.allow" ||
			ent == "com.apple.private.tcc.allow.overridable" {
			return true
		}
	}
	return false
}

func aceCoversOp(ace ACE, op AccessOp) bool {
	for _, perm := range ace.Perms {
		if perm == op {
			return true
		}
	}
	return false
}

func aceMatchesPrincipal(ace ACE, p Principal) bool {
	if ace.PrincipalUUID != "" {
		if strings.EqualFold(ace.PrincipalUUID, EveryoneUUID) {
			return true
		}
		if p.UUID != "" && strings.EqualFold(ace.PrincipalUUID, p.UUID) {
			return true
		}
		if p.HasGroupUUID(ace.PrincipalUUID) {
			return true
		}
		return false
	}
	if ace.PrincipalUID != nil {
		return p.UID == *ace.PrincipalUID
	}
	if ace.PrincipalGID != nil {
		return p.InGroup(*ace.PrincipalGID)
	}
	return false
}

// Evaluate computes the conservative macOS authorization decision for principal
// p performing op on filesystem object f.
func Evaluate(p Principal, f FileMeta, op AccessOp) Decision {
	if !op.Valid() {
		return Decision{
			Outcome:   Unknown,
			BlockedBy: "invalid_op",
			Reason:    fmt.Sprintf("unrecognized access operation %q", op),
		}
	}

	// 1. Mount restrictions (enforced by VFS before flags/ACLs/POSIX).
	if (f.MountFlags&MntReadOnly) != 0 && op.IsMutation() {
		return Decision{
			Outcome:   Deny,
			BlockedBy: "mount_rdonly",
			Reason:    "read-only mount blocks mutation",
		}
	}
	if (f.MountFlags&MntNoExec) != 0 && op == OpExecute && !f.IsDir {
		return Decision{
			Outcome:   Deny,
			BlockedBy: "mount_noexec",
			Reason:    "noexec mount blocks file execution",
		}
	}

	// 2. BSD file flags (immutable, append-only, sf_nounlink).
	if (f.BSDFlags&(FlagSFImmutable|FlagUFImmutable)) != 0 && op.IsMutation() {
		return Decision{
			Outcome:          Deny,
			BlockedBy:        "immutable",
			ImmutableBlocked: true,
			Reason:           "BSD immutable flag blocks mutation",
		}
	}
	if (f.BSDFlags&(FlagSFAppend|FlagUFAppend)) != 0 && op.IsMutation() && op != OpAppend {
		return Decision{
			Outcome:          Deny,
			BlockedBy:        "append_only",
			ImmutableBlocked: true,
			Reason:           "BSD append-only flag blocks non-append mutation",
		}
	}
	if (f.BSDFlags&FlagSFNoUnlink) != 0 && op == OpDelete {
		return Decision{
			Outcome:          Deny,
			BlockedBy:        "sf_nounlink",
			ImmutableBlocked: true,
			Reason:           "BSD SF_NOUNLINK flag blocks file deletion",
		}
	}

	// 3. System Integrity Protection (SIP) / restricted flags block mutations even for root.
	sipFlagged := f.SIPProtected || (f.BSDFlags&(FlagSFRestricted|FlagUFRestricted)) != 0
	if sipFlagged && op.IsMutation() && !hasSIPEntitlement(p) {
		if f.SIPStateUnknown {
			return Decision{
				Outcome:       Conditional,
				BlockedBy:     "sip_unknown",
				SIPRestricted: true,
				Reason:        "SIP-flagged resource mutation depends on unknown runtime SIP enforcement state",
			}
		}
		return Decision{
			Outcome:       Deny,
			BlockedBy:     "sip",
			SIPRestricted: true,
			Reason:        "System Integrity Protection blocks unentitled mutation even for root",
		}
	}

	// 4. TCC protection: never return false Allow without verified entitlement.
	if f.TCCProtected && !hasTCCEntitlement(p) {
		return Decision{
			Outcome:   Conditional,
			BlockedBy: "tcc",
			Reason:    "TCC-protected resource requires verified entitlement or user consent",
		}
	}

	// 5. Extended ACL evaluation FIRST (matching XNU kauth_acl_evaluate).
	for _, ace := range f.ACL {
		if ace.InheritOnly {
			continue
		}
		if !aceCoversOp(ace, op) {
			continue
		}
		if ace.UnknownQualifier {
			return Decision{
				Outcome:    Unknown,
				MatchedACE: ace.String(),
				BlockedBy:  "acl_unknown_qualifier",
				Reason:     "extended ACL contains unresolved principal qualifier",
			}
		}
		if aceMatchesPrincipal(ace, p) {
			if ace.Allow {
				return Decision{
					Outcome:    Allow,
					MatchedACE: ace.String(),
					Reason:     "permitted by extended ACL",
				}
			}
			return Decision{
				Outcome:    Deny,
				MatchedACE: ace.String(),
				BlockedBy:  "acl_deny",
				Reason:     "denied by extended ACL",
			}
		}
	}

	// 6. POSIX fallback for operations not decided by extended ACLs.
	return evaluatePOSIX(p, f, op)
}

func evaluatePOSIX(p Principal, f FileMeta, op AccessOp) Decision {
	if p.IsRoot() {
		if op == OpExecute && !f.IsDir && (f.Mode&0o111) == 0 {
			return posixDenyOrUnknown(f, "posix_no_exec_bit", "root execution requires at least one execute bit on non-directory")
		}
		return Decision{
			Outcome: Allow,
			Reason:  "root permitted by POSIX fallback",
		}
	}

	switch op {
	case OpChown:
		return posixDenyOrUnknown(f, "posix_chown_restricted", "POSIX restricts chown to root")
	case OpWriteAttr, OpWriteSecurity:
		if p.UID == f.UID {
			return Decision{Outcome: Allow, Reason: "file owner permitted by POSIX metadata ownership"}
		}
		return posixDenyOrUnknown(f, "posix_not_owner", "POSIX metadata mutation restricted to owner")
	case OpDeleteChild:
		if !posixModePermits(p, f, 0o3) {
			return posixDenyOrUnknown(f, "posix_mode", "POSIX directory mode lacks write+search bits for delete_child")
		}
		if (f.Mode&0o1000) != 0 && p.UID != f.UID {
			if f.DeleteTargetUID != nil {
				if *f.DeleteTargetUID == p.UID {
					return Decision{Outcome: Allow, Reason: "sticky directory permits child owner to unlink child"}
				}
				return posixDenyOrUnknown(f, "sticky_bit", "sticky bit blocks unlinking another user's child")
			}
			if !f.ACLKnown {
				return Decision{
					Outcome:   Unknown,
					BlockedBy: "acl_unknown",
					Reason:    "sticky directory child owner and extended ACL state are unknown",
				}
			}
			return Decision{
				Outcome:   Conditional,
				BlockedBy: "sticky_bit",
				Reason:    "sticky bit restricts delete_child to directory owner or child owner",
			}
		}
		return Decision{Outcome: Allow, Reason: "permitted by POSIX directory mode"}
	case OpRead:
		if posixModePermits(p, f, 0o4) {
			return Decision{Outcome: Allow, Reason: "permitted by POSIX read bit"}
		}
		return posixDenyOrUnknown(f, "posix_mode", "denied by POSIX read bit")
	case OpExecute:
		if posixModePermits(p, f, 0o1) {
			return Decision{Outcome: Allow, Reason: "permitted by POSIX execute bit"}
		}
		return posixDenyOrUnknown(f, "posix_mode", "denied by POSIX execute bit")
	case OpWrite, OpAppend, OpDelete, OpWriteExtAttr:
		if posixModePermits(p, f, 0o2) {
			return Decision{Outcome: Allow, Reason: "permitted by POSIX write bit"}
		}
		return posixDenyOrUnknown(f, "posix_mode", "denied by POSIX write bit")
	default:
		return Decision{Outcome: Unknown, BlockedBy: "invalid_op", Reason: "unhandled access operation"}
	}
}

func posixDenyOrUnknown(f FileMeta, blockedBy, reason string) Decision {
	if !f.ACLKnown {
		return Decision{
			Outcome:   Unknown,
			BlockedBy: "acl_unknown",
			Reason:    reason + ", but extended ACL state is unknown",
		}
	}
	return Decision{
		Outcome:   Deny,
		BlockedBy: blockedBy,
		Reason:    reason,
	}
}

func posixModePermits(p Principal, f FileMeta, need uint32) bool {
	var bits uint32
	switch {
	case p.UID == f.UID:
		bits = (f.Mode >> 6) & 0o7
	case p.InGroup(f.GID):
		bits = (f.Mode >> 3) & 0o7
	default:
		bits = f.Mode & 0o7
	}
	return (bits & need) == need
}

// UnprivilegedUser constructs a standard non-root, non-admin macOS user principal.
func UnprivilegedUser(uid, gid uint32) Principal {
	return Principal{
		UID:         uid,
		GID:         gid,
		GroupUUIDs:  []string{EveryoneUUID},
		AdminMember: false,
		Sandboxed:   false,
		CodeSigned:  false,
	}
}

func nonAdminPrincipalAvoiding(ownerUID uint32) Principal {
	uid := uint32(502)
	if ownerUID == uid {
		uid = 503
	}
	return UnprivilegedUser(uid, StaffGID)
}

func outcomeSeverity(o Outcome) int {
	switch o {
	case Allow:
		return 4
	case Conditional:
		return 3
	case Unknown:
		return 2
	default:
		return 1
	}
}

func higherRiskDecision(a, b Decision) Decision {
	if outcomeSeverity(b.Outcome) > outcomeSeverity(a.Outcome) {
		return b
	}
	return a
}

// NonAdminCanModify reports whether an arbitrary unprivileged non-admin user
// (standard local user in group `staff`, not owner and not admin) can modify f.
func NonAdminCanModify(f FileMeta) Decision {
	p := nonAdminPrincipalAvoiding(f.UID)
	return nonAdminCanModifyWith(p, f)
}

func nonAdminCanModifyWith(p Principal, f FileMeta) Decision {
	best := Evaluate(p, f, OpWrite)
	if best.Outcome == Allow {
		return best
	}
	for _, op := range []AccessOp{OpAppend, OpWriteSecurity, OpChown} {
		d := Evaluate(p, f, op)
		best = higherRiskDecision(best, d)
		if best.Outcome == Allow {
			return best
		}
	}
	return best
}

// NonAdminCanModifyPath evaluates whether an unprivileged non-admin user can
// modify or replace target via any traversable ancestor directory.
//
// ancestors must be ordered from outermost ancestor (e.g., "/") to immediate
// parent directory of target.
func NonAdminCanModifyPath(ancestors []FileMeta, target FileMeta) Decision {
	p := nonAdminPrincipalAvoiding(target.UID)
	var traversalRisk *Decision

	for i, dir := range ancestors {
		execDec := Evaluate(p, dir, OpExecute)
		if execDec.Outcome == Deny {
			return Decision{
				Outcome:   Deny,
				BlockedBy: "parent_traversal",
				Reason:    fmt.Sprintf("ancestor %q denies traversal: %s", dir.Path, execDec.Reason),
			}
		}
		if execDec.Outcome != Allow {
			d := execDec
			traversalRisk = &d
		}

		// Determine child owned by the next path segment to evaluate replacement/unlink.
		child := target
		if i+1 < len(ancestors) {
			child = ancestors[i+1]
		}
		parentCheck := dir
		childUID := child.UID
		parentCheck.DeleteTargetUID = &childUID

		// Replacing a child requires deleting/renaming in parent AND the child itself
		// must not be protected by SIP, immutable, SF_NOUNLINK, or read-only mount.
		delChild := Evaluate(p, parentCheck, OpDeleteChild)
		if delChild.Outcome == Allow {
			childDel := Evaluate(p, child, OpDelete)
			if !childDel.SIPRestricted && !childDel.ImmutableBlocked && childDel.BlockedBy != "mount_rdonly" {
				if traversalRisk != nil {
					return *traversalRisk
				}
				return Decision{
					Outcome:    Allow,
					MatchedACE: delChild.MatchedACE,
					Reason:     fmt.Sprintf("non-admin can replace %q via writable ancestor %q", child.Path, dir.Path),
				}
			}
		}
	}

	direct := nonAdminCanModifyWith(p, target)
	if traversalRisk != nil && direct.Outcome == Allow {
		return *traversalRisk
	}
	return direct
}

// NonAdminCanModifyAppBundle evaluates whether an unprivileged non-admin user
// can tamper with a macOS .app bundle either by modifying the bundle root
// directory or by modifying/replacing its main executable.
func NonAdminCanModifyAppBundle(bundleRoot FileMeta, executable FileMeta) Decision {
	rootDec := NonAdminCanModify(bundleRoot)
	if rootDec.Outcome == Allow {
		return Decision{
			Outcome:    Allow,
			MatchedACE: rootDec.MatchedACE,
			Reason:     "non-admin can modify app bundle root directory",
		}
	}

	execDec := NonAdminCanModifyPath([]FileMeta{bundleRoot}, executable)
	if execDec.Outcome == Allow {
		return execDec
	}

	return higherRiskDecision(rootDec, execDec)
}
