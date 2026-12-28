package controlspec

// Default is the value the operating system or application uses when a setting
// is not configured, with the vendor document that states it. Only add an entry
// whose value you have read in that document and that holds for every supported
// version; without an entry an absent setting stays unknown.
type Default struct {
	Value  string
	Source string
	// MinBuild and MaxBuild limit a Windows default to the builds the document
	// covers. Zero means unbounded.
	MinBuild, MaxBuild int
}

// Defaults is keyed by control ID.
var Defaults = map[string]Default{
	"LASA-LNX-SSH-0314":  {Value: "no", Source: sshdManual},  // PermitUserEnvironment
	"LASA-LNX-SSH-0317":  {Value: "no", Source: sshdManual},  // HostbasedAuthentication
	"LASA-LNX-SSH-0326":  {Value: "yes", Source: sshdManual}, // PubkeyAuthentication
	"LASA-LNX-SSH-0327":  {Value: "no", Source: sshdManual},  // PermitEmptyPasswords
	"LASA-LNX-SSH-0339":  {Value: "yes", Source: sshdManual}, // PasswordAuthentication
	"LASA-LNX-CFG-0463":  {Value: "1", Source: "https://dnf.readthedocs.io/en/latest/conf_ref.html"},
	"LASA-LNX-CFG-0474":  {Value: "false", Source: "https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html"},
	"LASA-LNX-CFG-0475":  {Value: "demand", Source: "https://man7.org/linux/man-pages/man5/ldap.conf.5.html"},
	"LASA-LNX-SUDO-0672": {Value: "0", Source: "https://www.sudo.ws/docs/man/sudoers.man/"},
}

const sshdManual = "https://man.openbsd.org/sshd_config"

const (
	// NotConfiguredDefault explains a result that rests on a vendor default.
	NotConfiguredDefault = "not configured on this host; the documented default applies: "
	// NotConfiguredUnknown explains an absent setting with no verified default.
	NotConfiguredUnknown = "the setting is not configured and LASA has no verified vendor default for it"
)
