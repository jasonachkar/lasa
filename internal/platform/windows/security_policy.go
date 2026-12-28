package windows

// SecurityPolicyProvider reads the effective local security and audit policy.
// It never opens the SAM or SECURITY hives.
type SecurityPolicyProvider interface {
	// SystemAccess uses the key names of a SecEdit [System Access] section.
	// A setting Windows does not expose through these APIs is left out.
	SystemAccess() (map[string]string, error)
	// PrivilegeRights maps each lower-cased right to "*SID,*SID"; a right
	// nobody holds maps to "".
	PrivilegeRights(rights []string) (map[string]string, error)
	// AuditSubcategories maps lower-cased subcategory names to 0 (none),
	// 1 (success), 2 (failure) or 3 (both).
	AuditSubcategories() (map[string]int, error)
}

// AuditSubcategoryGUIDs are the fixed identifiers of the subcategories LASA assesses.
var AuditSubcategoryGUIDs = map[string]string{
	"system integrity":                "{0CCE9212-69AE-11D9-BED3-505054503030}",
	"security state change":           "{0CCE9210-69AE-11D9-BED3-505054503030}",
	"logon":                           "{0CCE9215-69AE-11D9-BED3-505054503030}",
	"logoff":                          "{0CCE9216-69AE-11D9-BED3-505054503030}",
	"sam":                             "{0CCE9220-69AE-11D9-BED3-505054503030}",
	"file share":                      "{0CCE9224-69AE-11D9-BED3-505054503030}",
	"sensitive privilege use":         "{0CCE9228-69AE-11D9-BED3-505054503030}",
	"audit policy change":             "{0CCE922F-69AE-11D9-BED3-505054503030}",
	"authentication policy change":    "{0CCE9230-69AE-11D9-BED3-505054503030}",
	"user account management":         "{0CCE9235-69AE-11D9-BED3-505054503030}",
	"security group management":       "{0CCE9237-69AE-11D9-BED3-505054503030}",
	"credential validation":           "{0CCE923F-69AE-11D9-BED3-505054503030}",
	"kerberos authentication service": "{0CCE9242-69AE-11D9-BED3-505054503030}",
	"removable storage":               "{0CCE9245-69AE-11D9-BED3-505054503030}",
}
