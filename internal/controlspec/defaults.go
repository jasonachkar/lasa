package controlspec

// Default is the value the operating system or application uses when a setting
// is not configured, with the vendor document that states it. Only add an entry
// whose value you have read in that document and that holds for every supported
// version; without an entry an absent setting stays unknown.
type Default struct {
	Value  string
	Source string
}

// Defaults is keyed by control ID.
var Defaults = map[string]Default{
	"LASA-LNX-SSH-0314":  {"no", sshdManual},  // PermitUserEnvironment
	"LASA-LNX-SSH-0317":  {"no", sshdManual},  // HostbasedAuthentication
	"LASA-LNX-SSH-0326":  {"yes", sshdManual}, // PubkeyAuthentication
	"LASA-LNX-SSH-0327":  {"no", sshdManual},  // PermitEmptyPasswords
	"LASA-LNX-SSH-0339":  {"yes", sshdManual}, // PasswordAuthentication
	"LASA-LNX-CFG-0463":  {"1", "https://dnf.readthedocs.io/en/latest/conf_ref.html"},
	"LASA-LNX-CFG-0474":  {"false", "https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html"},
	"LASA-LNX-CFG-0475":  {"demand", "https://man7.org/linux/man-pages/man5/ldap.conf.5.html"},
	"LASA-LNX-SUDO-0672": {"0", "https://www.sudo.ws/docs/man/sudoers.man/"},
}

const sshdManual = "https://man.openbsd.org/sshd_config"

const (
	// NotConfiguredDefault explains a result that rests on a vendor default.
	NotConfiguredDefault = "not configured on this host; the documented default applies: "
	// NotConfiguredUnknown explains an absent setting with no verified default.
	NotConfiguredUnknown = "the setting is not configured and LASA has no verified vendor default for it"
)
