package remediation

import (
	"fmt"
	"path/filepath"
	"strings"
)

// TrustedOperationPolicy enforces independently trusted remediation boundaries.
// An untrusted remediation plan NEVER defines its own authorization scope.
type TrustedOperationPolicy struct {
	// AllowedRoot restricts descriptor-relative openat2 resolution to an
	// independently authorized directory tree (defaults to "/" on production
	// hosts with explicit sensitive-path denylists and safe-prefix allowlists).
	AllowedRoot string
	// AllowTestSandbox permits executing low-risk chmod tests inside a
	// disposable temporary directory owned by the caller.
	AllowTestSandbox bool
}

// HighRiskDeniedPrefixes are paths that MUST NEVER be mutated automatically by
// low-risk chmod remediation because tightening permissions can cause lockout,
// break sudo/PAM/SSH authentication, or touch kernel pseudo-filesystems.
var HighRiskDeniedPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/boot",
	"/etc/shadow",
	"/etc/gshadow",
	"/etc/passwd",
	"/etc/group",
	"/etc/sudoers",
	"/etc/pam.d",
	"/etc/ssh",
	"/etc/systemd",
}

// AllowedProductionPrefixes defines the narrow reviewed prefixes eligible for
// experimental low-risk permission tightening on a Linux host.
var AllowedProductionPrefixes = []string{
	"/usr/bin",
	"/usr/sbin",
	"/usr/local/bin",
	"/usr/local/sbin",
	"/var/log",
	"/var/crash",
	"/opt",
}

// ValidateTargetPathPolicy independently enforces target path scope and
// permission transition safety before any filesystem operation.
func ValidateTargetPathPolicy(pol TrustedOperationPolicy, a Action) error {
	clean := filepath.Clean(a.TargetResource)
	if !filepath.IsAbs(clean) || clean == "/" || clean != a.TargetResource || strings.ContainsRune(a.TargetResource, 0) {
		return fmt.Errorf("action %s target path %q must be a clean canonical non-root absolute path", a.ID, a.TargetResource)
	}
	for _, denied := range HighRiskDeniedPrefixes {
		if clean == denied || strings.HasPrefix(clean, denied+"/") {
			return fmt.Errorf("action %s targets protected high-risk path %q; automated mutation prohibited (recommendation-only)", a.ID, clean)
		}
	}

	root := pol.AllowedRoot
	if root == "" {
		root = "/"
	}
	cleanRoot := filepath.Clean(root)
	if !filepath.IsAbs(cleanRoot) {
		return fmt.Errorf("trusted allowed root %q must be absolute", root)
	}
	if cleanRoot != "/" {
		if !strings.HasPrefix(clean, cleanRoot+"/") {
			return fmt.Errorf("action %s target %q escapes authorized root %q", a.ID, clean, cleanRoot)
		}
	} else if !pol.AllowTestSandbox {
		allowed := false
		for _, pref := range AllowedProductionPrefixes {
			if clean == pref || strings.HasPrefix(clean, pref+"/") {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("action %s target %q is outside independently allowed low-risk remediation prefixes", a.ID, clean)
		}
	}

	return ValidateModeTransition(a)
}

// ValidateModeTransition enforces strictly narrow low-risk permission
// transitions: ONLY removing excessive group/world write bits (0022).
// Never adds bits, never alters SUID/SGID/sticky, and never removes read,
// execute, search, or owner-write permissions.
func ValidateModeTransition(a Action) error {
	before := a.ExpectedBeforeMode
	after := a.ProposedMode
	if before == 0 || before > 0o7777 || after == 0 || after > 0o7777 {
		return fmt.Errorf("action %s has invalid mode bounds (before=%04o after=%04o)", a.ID, before, after)
	}
	if before&0o6000 != 0 || after&0o6000 != 0 {
		return fmt.Errorf("action %s involves SUID/SGID bits (before=%04o after=%04o); automated mutation prohibited", a.ID, before, after)
	}
	if (before & 0o1000) != (after & 0o1000) {
		return fmt.Errorf("action %s alters sticky bit (before=%04o after=%04o); prohibited", a.ID, before, after)
	}
	if (after &^ before) != 0 {
		return fmt.Errorf("action %s adds permission bits (%04o -> %04o); automated remediation may only remove group/world write bits", a.ID, before, after)
	}
	removed := before &^ after
	if removed == 0 {
		return fmt.Errorf("action %s is a no-op mode transition (%04o)", a.ID, before)
	}
	// Strictly permit removing ONLY group-write (0020) and/or world-write (0002).
	if removed&^0o022 != 0 {
		return fmt.Errorf("action %s removes non-write bits (%04o -> %04o, removed=%04o); automated remediation may only strip group/world write bits (0022)", a.ID, before, after, removed)
	}
	return nil
}
