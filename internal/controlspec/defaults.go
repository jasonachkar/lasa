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
	"LASA-LNX-SSH-0311":  {Value: "yes", Source: sshdManual}, // AllowTcpForwarding
	"LASA-LNX-SSH-0312":  {Value: "yes", Source: sshdManual}, // AllowStreamLocalForwarding
	"LASA-LNX-SSH-0313":  {Value: "no", Source: sshdManual},  // PermitTunnel
	"LASA-LNX-SSH-0314":  {Value: "no", Source: sshdManual},  // PermitUserEnvironment
	"LASA-LNX-SSH-0315":  {Value: "yes", Source: sshdManual}, // PermitUserRC
	"LASA-LNX-SSH-0316":  {Value: "no", Source: sshdManual},  // GatewayPorts
	"LASA-LNX-SSH-0317":  {Value: "no", Source: sshdManual},  // HostbasedAuthentication
	"LASA-LNX-SSH-0319":  {Value: "yes", Source: sshdManual}, // PrintLastLog
	"LASA-LNX-SSH-0320":  {Value: "yes", Source: sshdManual}, // TCPKeepAlive
	"LASA-LNX-SSH-0321":  {Value: "no", Source: sshdManual},  // UseDNS
	"LASA-LNX-SSH-0326":  {Value: "yes", Source: sshdManual}, // PubkeyAuthentication
	"LASA-LNX-SSH-0327":  {Value: "no", Source: sshdManual},  // PermitEmptyPasswords
	"LASA-LNX-SSH-0328":  {Value: "no", Source: sshdManual},  // IgnoreUserKnownHosts
	"LASA-LNX-SSH-0329":  {Value: "AUTH", Source: sshdManual},
	"LASA-LNX-SSH-0330":  {Value: "120", Source: sshdManual}, // LoginGraceTime
	"LASA-LNX-SSH-0331":  {Value: "6", Source: sshdManual},   // MaxAuthTries
	"LASA-LNX-SSH-0332":  {Value: "0", Source: sshdManual},   // ClientAliveInterval
	"LASA-LNX-SSH-0333":  {Value: "3", Source: sshdManual},   // ClientAliveCountMax
	"LASA-LNX-SSH-0334":  {Value: "10", Source: sshdManual},  // MaxSessions
	"LASA-LNX-SSH-0335":  {Value: "yes", Source: sshdManual}, // X11UseLocalhost
	"LASA-LNX-SSH-0336":  {Value: "10", Source: sshdManual},  // X11DisplayOffset
	"LASA-LNX-SSH-0337":  {Value: "any", Source: sshdManual}, // PermitOpen
	"LASA-LNX-SSH-0338":  {Value: "any", Source: sshdManual}, // PermitListen
	"LASA-LNX-SSH-0339":  {Value: "yes", Source: sshdManual}, // PasswordAuthentication
	"LASA-LNX-SSH-0340":  {Value: "yes", Source: sshdManual}, // GSSAPIStrictAcceptorCheck
	"LASA-LNX-SSH-0342":  {Value: "yes", Source: sshdManual}, // KerberosOrLocalPasswd
	"LASA-LNX-SSH-0343":  {Value: "yes", Source: sshdManual}, // KerberosTicketCleanup
	"LASA-LNX-SSH-0344":  {Value: "no", Source: sshdManual},  // ExposeAuthInfo
	"LASA-LNX-SSH-0345":  {Value: "no", Source: sshdManual},  // StreamLocalBindUnlink
	"LASA-LNX-CFG-0463":  {Value: "1", Source: "https://dnf.readthedocs.io/en/latest/conf_ref.html"},
	"LASA-LNX-CFG-0474":  {Value: "false", Source: "https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html"},
	"LASA-LNX-CFG-0475":  {Value: "demand", Source: "https://man7.org/linux/man-pages/man5/ldap.conf.5.html"},
	"LASA-LNX-CFG-0390":  {Value: "5", Source: loginDefsManual},
	"LASA-LNX-CFG-0391":  {Value: "60", Source: loginDefsManual},
	"LASA-LNX-CFG-0397":  {Value: "no", Source: loginDefsManual},
	"LASA-LNX-CFG-0398":  {Value: "no", Source: loginDefsManual},
	"LASA-LNX-CFG-0402":  {Value: "yes", Source: loginDefsManual},
	"LASA-LNX-CFG-0422":  {Value: "no", Source: journaldManual},
	"LASA-LNX-CFG-0423":  {Value: "yes", Source: journaldManual},
	"LASA-LNX-CFG-0424":  {Value: "1month", Source: journaldManual},
	"LASA-LNX-CFG-0425":  {Value: "30s", Source: journaldManual},
	"LASA-LNX-CFG-0426":  {Value: "10000", Source: journaldManual},
	"LASA-LNX-CFG-0427":  {Value: "yes", Source: journaldManual},
	"LASA-LNX-CFG-0432":  {Value: "yes", Source: coredumpManual},
	"LASA-LNX-SUDO-0659": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0661": {Value: "1", Source: sudoersManual},
	"LASA-LNX-SUDO-0662": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0663": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0664": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0665": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0667": {Value: "1", Source: sudoersManual},
	"LASA-LNX-SUDO-0671": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0672": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0673": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0675": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0676": {Value: "0", Source: sudoersManual},
	"LASA-LNX-SUDO-0677": {Value: "0", Source: sudoersManual},
}

const (
	sshdManual      = "https://man.openbsd.org/sshd_config"
	loginDefsManual = "https://man7.org/linux/man-pages/man5/login.defs.5.html"
	journaldManual  = "https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html"
	coredumpManual  = "https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html"
	sudoersManual   = "https://www.sudo.ws/docs/man/sudoers.man/"
)

const (
	// NotConfiguredDefault explains a result that rests on a vendor default.
	NotConfiguredDefault = "not configured on this host; the documented default applies: "
	// NotConfiguredUnknown explains an absent setting with no verified default.
	NotConfiguredUnknown = "the setting is not configured and LASA has no verified vendor default for it"
)
