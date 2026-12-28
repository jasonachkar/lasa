package explain

import "strings"

// A mechanism describes, for one class of protection, who would need what
// access, which protection is weakened and what LASA does not test. Wording is
// shared where the security concept is the same; every value, source and
// condition comes from the report.
type mechanism struct {
	name        string
	access      string
	weakened    string
	target      string
	consequence string
	unverified  string
	// noPath is set where the control reduces visibility or hygiene rather
	// than opening access, so no access path may be drawn.
	noPath string
}

const (
	accessLocalAccount = "A local account or code already running on this system."
	accessNetwork      = "Network connectivity to the service. LASA does not establish who has it."
	accessPhysical     = "Physical possession of the device, or control of its boot process."
	accessCredential   = "An attempt to authenticate, locally or over an exposed service."
	accessUserAction   = "A user opening content, visiting a page or running a program."
	accessNone         = "No access route follows from this setting alone."
)

var mechanisms = map[string]mechanism{
	"accounts":    {"account policy", accessCredential, "Limits on how accounts are created, unlocked and authenticated.", "Accounts on this system and what they can reach.", "A weaker account policy makes a guessed, shared or unattended account easier to use.", "LASA did not attempt any authentication or read password hashes.", ""},
	"auth":        {"authentication", accessCredential, "Requirements for proving identity before access is granted.", "Accounts and the privileges they hold.", "Weaker authentication makes another user's identity easier to assume.", "LASA did not attempt any authentication or read password hashes.", ""},
	"ssh":         {"SSH server access", "Network connectivity to the SSH service, then whatever authentication it still requires.", "Restrictions the SSH server places on remote sessions.", "Accounts reachable over SSH on this host.", "A permissive server setting widens which clients, accounts or features an SSH session can use.", "LASA did not connect to the SSH service or test which accounts can log in.", ""},
	"remote":      {"remote access", "Network connectivity to the remote access service, then its authentication.", "Restrictions on remote management sessions.", "Remote sessions and the accounts they act as.", "A permissive remote access setting widens who can start or keep a management session, or what it can do.", "LASA did not connect to any remote access service.", ""},
	"sudo":        {"privilege elevation", accessLocalAccount, "The checks applied before a user runs commands with elevated rights.", "Administrative control of this system.", "A weaker elevation rule lets an already-compromised account reach administrator rights with less effort.", "LASA did not run any elevated command or evaluate every user's effective sudo rights.", ""},
	"kernel":      {"kernel hardening", accessLocalAccount, "A kernel protection that limits what local code can read or change.", "The kernel and, through it, every process on this system.", "Without this protection, some local memory or namespace attacks have fewer obstacles. It is not itself a flaw that can be used.", "LASA did not test for or exploit any kernel vulnerability.", ""},
	"network":     {"network exposure", accessNetwork, "Filtering or protocol behavior on this host's network stack.", "Services and traffic on this host.", "Traffic the setting would have refused or protected may be accepted or left unprotected.", "LASA did not send traffic or observe upstream firewalls and routing.", ""},
	"firewall":    {"host firewall", accessNetwork, "The host's filter between the network and its listening services.", "Services listening on this host.", "Services can receive connections the firewall policy would otherwise refuse.", "LASA did not send traffic or observe network firewalls in front of this host.", ""},
	"sharing":     {"sharing services", accessNetwork, "Which sharing services this system offers and how they authenticate.", "Shared files, screens, devices and the accounts that reach them.", "An enabled or weakly protected sharing service adds a way to interact with this system over the network.", "LASA did not connect to the service or test its access list.", ""},
	"smb":         {"file sharing protocol", accessNetwork, "Signing, encryption and authentication of SMB sessions.", "Shared files and the credentials used to reach them.", "Weaker SMB protection leaves sessions easier to read, alter or relay on a shared network.", "LASA did not capture or send any SMB traffic.", ""},
	"crypto":      {"cryptography", "A position on the network path, or access to the protected data.", "The strength of encryption or certificate validation.", "Data in transit or stored under these settings.", "Weak algorithms or validation make interception or impersonation more feasible.", "LASA did not negotiate any connection.", ""},
	"certs":       {"certificate trust", "A position on the network path, or control of a certificate this system trusts.", "Which certificates this system accepts.", "Connections that rely on the system trust store.", "An unexpected or weak trust anchor can make an impostor appear genuine.", "LASA did not validate live connections against these certificates.", ""},
	"logging":     {"logging and audit", accessNone, "The record of activity used to detect and investigate events.", "Security events from this system.", "Activity is harder to notice or reconstruct afterwards. This does not open access by itself.", "LASA did not verify that events arrive at any collector.", "Logging settings affect detection and investigation. They do not open a route into the system."},
	"storage":     {"data at rest", accessPhysical, "Protection of stored data when the system is off, locked or removed.", "Data on this device's storage.", "Someone with the device may reach data or key material that the setting would have protected.", "LASA did not read protected data or test recovery from the device.", ""},
	"filesystem":  {"file permissions", accessLocalAccount, "Which local identities may read or change a protected path.", "The named files and the programs that trust them.", "A local account may read or change files that influence more privileged behavior.", "LASA read metadata only. It did not open protected content or try to write.", ""},
	"integrity":   {"system integrity", "Write access to protected system files, which normally requires elevation.", "Verification that system components are unchanged.", "Operating system components and what they run.", "A modified or unsigned component would not be caught or blocked by this protection.", "A failed verification is not proof of compromise. LASA did not analyze the files' behavior.", ""},
	"execution":   {"execution control", accessUserAction, "Checks applied before software runs or gains entitlements.", "The user's session and the data it can reach.", "Untrusted software has fewer checks to pass before it runs.", "LASA did not execute or analyze any application.", ""},
	"sandbox":     {"application confinement", accessLocalAccount, "Confinement that limits what a compromised process can touch.", "Data and resources outside the confined process.", "A compromised process could reach more of the system.", "LASA did not test the confinement profile's behavior.", ""},
	"persistence": {"startup and persistence", "Write access to a startup location, or an account that can create entries there.", "Control over what runs at boot, login or on a schedule.", "Sessions and services that start automatically.", "An unexpected or writable startup entry can run again after a restart.", "LASA did not execute startup items or judge their intent.", ""},
	"services":    {"service configuration", accessLocalAccount, "Restrictions on a background service's privileges or availability.", "The service, its data and the privileges it holds.", "A compromised or unneeded service has more reach than it needs.", "LASA did not interact with the service.", ""},
	"packages":    {"software maintenance", "Whatever access the affected software already exposes.", "Timely, authentic delivery of software updates.", "Installed software on this system.", "Known defects may stay installed longer, or updates may be accepted without the expected verification.", "LASA did not test whether any installed version is reachable or exploitable.", ""},
	"browser":     {"browser protection", accessUserAction, "A browser safeguard applied to web content and extensions.", "The user's browser session, credentials and downloads.", "Malicious web content or extensions meet fewer restrictions.", "LASA read policy values only. It did not inspect browsing history, cookies or saved passwords.", ""},
	"office":      {"document protection", accessUserAction, "Restrictions on macros and active content in documents.", "The user's session and data reachable from Office applications.", "A document could run active content with fewer prompts or blocks.", "LASA did not open any document.", ""},
	"privacy":     {"privacy controls", accessUserAction, "Which applications and services may use personal data or devices.", "Personal data, camera, microphone, screen and input.", "Software or a service can collect more than this policy intends.", "LASA did not read protected personal data.", ""},
	"defender":    {"endpoint protection", "Malicious content or activity reaching the device by any route.", "Detection and blocking by the endpoint protection product.", "Files, processes and network activity on this device.", "Malicious activity is less likely to be blocked or reported. This does not show that any is present.", "LASA read configuration and status only. It did not test detection.", ""},
	"platform":    {"platform and boot security", accessPhysical, "Protections that start before or beneath the operating system.", "Boot integrity and everything that depends on it.", "Someone able to influence startup meets fewer obstacles.", "LASA did not test firmware or alter the boot process.", ""},
	"management":  {"device management", "Depends on the governed setting. Management posture alone grants no access.", "Central enforcement and recovery of security settings.", "This device's configuration over time.", "Settings can drift or be changed locally without the organization restoring them.", "LASA did not contact the management server.", "Management enrollment affects enforcement over time. It does not by itself open a route into the system."},
	"workloads":   {"workload configuration", accessNetwork, "The workload's own authentication or restriction.", "The workload's data and the account it runs as.", "Clients that can reach the workload meet weaker checks.", "LASA did not connect to the workload or confirm which configuration the running process loaded.", ""},
	"container":   {"isolation boundaries", accessLocalAccount, "Separation between a container, virtual machine or subsystem and its host.", "The host and other isolated workloads.", "A compromise inside the isolated environment has fewer barriers to the host.", "LASA did not attempt to cross any boundary.", ""},
	"desktop":     {"session protection", "Physical or local access to an unattended or shared session.", "Locking and restrictions on the interactive session.", "The signed-in user's session and data.", "Someone at the keyboard, or sharing the desktop, can do more than intended.", "LASA did not interact with the session.", ""},
	"credentials": {"credential storage", accessLocalAccount, "Protection of stored secrets or secret-handling configuration.", "Credentials and the systems they unlock.", "A secret may be easier to recover or reuse.", "LASA records presence and metadata only. It never reads or prints a secret.", ""},

	"net-auth":              {"device administration login", "Network connectivity to the device's management interface.", "Authentication on the device's administrative interface.", "The device's configuration and the traffic it handles.", "Administration of the device could be taken over, affecting every network behind it.", "LASA did not attempt to log in to the device.", ""},
	"net-mgmt":              {"device management plane", "Network connectivity to the management interface from the exposed side.", "Separation and encryption of device administration.", "The device's configuration and the networks it serves.", "Management traffic or login is available to more of the network than intended.", "LASA did not probe the interface. Configuration does not prove end-to-end reachability.", ""},
	"net-firmware":          {"device firmware", "Whatever access the device already exposes.", "Availability of vendor security fixes.", "The device and traffic through it.", "Defects disclosed after support ends stay unfixed.", "LASA did not test the firmware for vulnerabilities.", ""},
	"net-segmentation":      {"network segmentation", "Membership of the less trusted segment.", "Filtering between network segments.", "Systems in the protected segment.", "A device on the less trusted side may connect to systems it should not reach.", "LASA did not send traffic between the segments.", ""},
	"net-policy":            {"perimeter filtering", accessNetwork, "The device's rules for which traffic may cross.", "Systems behind the filtering device.", "Connections the policy should refuse may be allowed through.", "LASA did not send traffic through the device.", ""},
	"net-logging":           {"device logging", accessNone, "Remote record of device activity.", "Administrative and traffic events.", "Changes and intrusions are harder to notice or reconstruct.", "LASA did not verify log delivery.", "Device logging affects detection. It does not open a route into the network."},
	"net-backup":            {"device recovery", accessNone, "Protected copies of the device configuration.", "The ability to restore the device.", "Recovery after failure or tampering is slower or unreliable.", "LASA did not test a restore.", "Backup configuration affects recovery. It does not open a route into the network."},
	"net-dns":               {"name service exposure", accessNetwork, "Restriction of recursive DNS to intended clients.", "The resolver and hosts that trust it.", "Untrusted clients could use or abuse the resolver.", "LASA did not send DNS queries.", ""},
	"net-ipv6":              {"IPv6 filtering", accessNetwork, "Equivalent filtering for IPv6 traffic.", "Systems reachable over IPv6.", "IPv6 could provide a path that IPv4 rules refuse.", "LASA did not send traffic.", ""},
	"net-vpn":               {"VPN cryptography", "A position on the path of VPN traffic.", "The strength of the tunnel.", "Traffic carried by the VPN.", "Weak tunnel cryptography makes interception more feasible.", "LASA did not negotiate a tunnel.", ""},
	"net-wireless":          {"wireless access", "Radio range of the wireless network.", "Wireless authentication and encryption.", "The wireless network and what it connects to.", "Someone nearby may join or observe the network more easily.", "LASA did not scan or join any wireless network.", ""},
	"net-nac":               {"port access control", "Physical access to a switch port.", "Admission control for wired devices.", "The network behind the switch.", "An unapproved device can be plugged in and used.", "LASA did not connect a device.", ""},
	"segmentation":          {"network segmentation", "Membership of the less trusted segment.", "Filtering between network segments.", "Assets in the protected segment.", "An asset on the less trusted side may connect to assets it should not reach.", "LASA did not send traffic between the assets.", ""},
	"cross-host-trust":      {"trust between systems", "Control of, or a network position next to, the connecting system.", "Encryption, authentication or authorization between two systems.", "The destination system and the data exchanged.", "A connection could be read, altered or used by a party it should not trust.", "LASA did not open or test the connection.", ""},
	"visibility":            {"inventory visibility", accessNone, "Knowledge of which devices exist and how current their evidence is.", "Decisions made from this inventory.", "An unaccounted or stale asset may carry problems that are not reported.", "LASA does not actively scan for devices.", "Inventory gaps limit what can be concluded. They are not an access route."},
	"identity-trust":        {"host identity", "Possession of a copied identity.", "The ability to tell one host from another.", "Enrollment, evidence attribution and fleet decisions.", "Evidence or trust could be attributed to the wrong machine.", "LASA did not authenticate the assets.", ""},
	"exposure":              {"cleartext protocols", "A position on the network path between the two systems.", "Encryption of data in transit.", "Credentials and data carried by the connection.", "Content of the connection could be read or altered in transit.", "LASA did not capture traffic.", ""},
	"ransomware-resilience": {"backup resilience", "Control of the host that writes its own backups.", "Isolation or immutability of backup copies.", "The ability to recover critical hosts.", "An incident on the host could also destroy its backups.", "LASA did not test a restore or try to alter a backup.", "Backup isolation affects recovery. It does not open a route into the system."},
}

// Catalog domains map onto mechanisms. An unmapped domain is a coverage gap,
// not a generic fallback.
var domainMechanisms = map[string]string{
	"apps": "execution", "cloud": "container", "exec": "execution", "gatekeeper": "execution",
	"launch": "persistence", "persist": "persistence", "startup": "persistence",
	"mac": "sandbox", "mdm": "management", "policy": "management",
	"audit": "logging", "boot": "platform", "virt": "container", "wsl": "container",
	"software": "packages", "updates": "packages", "tls": "crypto", "workstation": "desktop",
	"dev-auth": "net-auth", "dev-mgmt": "net-mgmt", "dev-firmware": "net-firmware",
	"dev-encryption": "crypto", "dev-segmentation": "net-segmentation", "dev-logging": "net-logging",
	"dev-exposure": "exposure", "dev-backup": "net-backup", "dev-storage": "storage",
	"dev-integrity": "integrity", "dev-network": "network",
	"net-exposure": "exposure", "dev-shares": "sharing", "dev-ransomware": "ransomware-resilience", "dev-isolation": "container",
}

func mechanismFor(domainName string) (mechanism, bool) {
	name := strings.TrimPrefix(strings.TrimPrefix(domainName, "macos-"), "win-")
	if alias, ok := domainMechanisms[name]; ok {
		name = alias
	}
	m, ok := mechanisms[name]
	return m, ok
}

// mitigations are observed protections worth naming beside a mechanism. A
// listed protection does not by itself break a step.
var mitigations = map[string][]mitigation{
	"ssh":       {{"firewall.active", "true", "A host firewall ruleset is loaded."}, {"ssh.installed", "false", "No OpenSSH server was found."}},
	"workloads": {{"firewall.active", "true", "A host firewall ruleset is loaded."}, {"macos.firewall.alf.enabled", "true", "The macOS application firewall is on."}},
	"network":   {{"firewall.active", "true", "A host firewall ruleset is loaded."}, {"macos.firewall.alf.enabled", "true", "The macOS application firewall is on."}},
	"sharing":   {{"macos.firewall.alf.enabled", "true", "The macOS application firewall is on."}},
	"smb":       {{"win.fw.domain_enabled", "true", "The Windows Firewall domain profile is on."}},
	"remote":    {{"win.fw.domain_enabled", "true", "The Windows Firewall domain profile is on."}},
	"storage": {
		{"macos.storage.filevault.enabled", "true", "FileVault is on."},
		{"win.stor.bitlocker_fixed_protected", "true", "BitLocker protects the fixed drives."},
	},
	"platform": {
		{"macos.platform.sip.enabled", "true", "System Integrity Protection is on."},
		{"win.boot.secure_boot_enabled", "true", "Secure Boot is on."},
	},
	"execution":  {{"macos.gatekeeper.enabled", "true", "Gatekeeper is on."}, {"win.def.realtime_protection", "true", "Defender real-time protection is on."}},
	"office":     {{"win.def.realtime_protection", "true", "Defender real-time protection is on."}},
	"browser":    {{"win.def.realtime_protection", "true", "Defender real-time protection is on."}},
	"kernel":     {{"mac.apparmor_enabled", "true", "AppArmor is enabled."}, {"mac.selinux_mode", "enforcing", "SELinux is enforcing."}},
	"filesystem": {{"macos.platform.sip.enabled", "true", "System Integrity Protection is on."}},
}

type mitigation struct{ key, value, text string }
