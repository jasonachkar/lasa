package assessment

import (
	"slices"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

// Collector plans are keyed by the registry, never by collector names supplied
// in an imported report. Ranges have explicit upper bounds so new families and
// extensions need a reviewed mapping. The platform source supplies the live
// environment, applicability and scope check on every refresh.
type collectorRange struct {
	first, last int
	source      string
}

const (
	winPlatform    = "win-platform-boot"
	winWorkloads   = "win-workloads-virt-accounts"
	winPolicy      = "win-workstation-policy-storage"
	winStorage     = "win-hardening-storage-services"
	winNetwork     = "win-network-remote-tls"
	winWritable    = "win-writable-resources"
	winAuth        = "win-auth-accounts"
	winExec        = "win-defender-exec-audit"
	winPersistence = "win-persistence-integrity-ssh"
	winExtended    = "win-extended-hardening"
	macPlatform    = "darwin-platform-boot"
	macAccounts    = "darwin-accounts-storage-privacy"
	macApps        = "darwin-persistence-fs-apps"
	macNetwork     = "darwin-network-sharing-ssh"
	macSoftware    = "darwin-certs-logs-mdm-software"
	macExtended    = "darwin-extended-hardening"
)

var collectorPlans = map[string][]collectorRange{
	"KRN":  {{1, 47, "kernel"}, {48, 61, "hardening"}},
	"NET":  {{1, 2, "firewall"}, {3, 16, "kernel"}, {17, 18, "firewall"}, {19, 44, "kernel"}},
	"AUTH": {{1, 16, "auth"}, {17, 32, "hardening"}},
	"SSH":  {{1, 21, "ssh"}, {22, 33, "hardening"}},
	"SUDO": {{1, 12, "sudo"}, {13, 15, "hardening"}},
	"FS":   {{1, 6, "filesystem"}, {7, 12, "hardening"}},
	"MNT":  {{1, 8, "storage"}, {9, 14, "hardening"}},
	"PKG":  {{1, 6, "packages"}, {7, 8, "hardening"}},
	"SVC":  {{1, 18, "services"}, {19, 32, "hardening"}},
	"PER":  {{1, 7, "services"}},
	"MAC":  {{1, 8, "mac"}},
	"LOG":  {{1, 10, "logging"}, {11, 22, "hardening"}},
	"BOOT": {{1, 7, "storage"}},
	"CTR":  {{1, 3, "process"}, {4, 4, "filesystem"}},
	"INT":  {{1, 4, "integrity"}},
	"WSL":  {{1, 6, "platform"}, {7, 7, "firewall"}},
	"ELF":  {{1, 3, "process"}, {4, 4, "packages"}},
	"CRED": {{1, 3, "credentials"}},
	"TLS":  {{1, 3, "workloads"}, {4, 6, "hardening"}},
	"WKL":  {{1, 44, "workloads"}},
	"CLD":  {{1, 4, "cloud"}},
	"DSK":  {{1, 6, "desktop"}},
	"ANOM": {{1, 2, "anomalies"}},

	"WIN-ACCT": {{1, 12, winWorkloads}, {13, 19, winAuth}, {20, 22, winWorkloads}, {23, 34, winExtended}},
	"WIN-AUD":  {{1, 1, winExec}, {2, 5, winWorkloads}, {6, 6, winExec}, {7, 9, winWorkloads}, {10, 16, winExec}, {17, 24, winExtended}},
	"WIN-AUTH": {{1, 18, winAuth}, {19, 32, winExtended}},
	"WIN-BOOT": {{1, 16, winPlatform}},
	"WIN-DEF":  {{1, 18, winExec}, {19, 36, winExtended}},
	"WIN-DSK":  {{1, 7, winPolicy}, {8, 10, winStorage}},
	"WIN-EXEC": {{1, 4, winExec}, {5, 5, winPolicy}, {6, 7, winExec}, {8, 8, winPolicy}, {9, 9, winExec}, {10, 10, winPolicy}, {11, 18, winExtended}},
	"WIN-FS":   {{1, 4, winWritable}, {5, 5, winStorage}, {6, 6, winPolicy}, {7, 7, winStorage}, {8, 8, winPolicy}, {9, 9, winStorage}, {10, 10, winPolicy}},
	"WIN-FW":   {{1, 10, winNetwork}, {11, 11, winWorkloads}, {12, 16, winNetwork}, {17, 34, winExtended}},
	"WIN-INT":  {{1, 6, winPersistence}},
	"WIN-PERS": {{1, 2, winWritable}, {3, 3, winPersistence}, {4, 4, winStorage}, {5, 5, winPersistence}, {6, 8, winStorage}, {9, 12, winPersistence}},
	"WIN-PKG":  {{1, 1, winPolicy}, {2, 3, "win-vulnerability"}, {4, 4, winStorage}, {5, 7, winPolicy}, {8, 8, winStorage}, {9, 9, winPolicy}, {10, 10, winStorage}, {11, 11, winPolicy}},
	"WIN-POL":  {{1, 2, winPolicy}, {3, 6, winStorage}, {7, 7, winPolicy}, {8, 9, winStorage}, {10, 19, winExtended}},
	"WIN-REM":  {{1, 8, winNetwork}, {9, 9, winPersistence}, {10, 12, winNetwork}, {13, 16, winPersistence}, {17, 30, winExtended}},
	"WIN-SMB":  {{1, 8, winNetwork}, {9, 9, winWorkloads}, {10, 10, winNetwork}, {11, 20, winExtended}},
	"WIN-STOR": {{1, 4, winPolicy}, {5, 6, winStorage}, {7, 8, winPolicy}, {9, 9, winStorage}, {10, 10, winPolicy}, {11, 20, winExtended}},
	"WIN-SVC":  {{1, 4, winWritable}, {5, 6, winWorkloads}, {7, 10, winStorage}},
	"WIN-TLS":  {{1, 8, winNetwork}, {9, 10, winPolicy}, {11, 16, winExtended}},
	"WIN-VIRT": {{1, 4, winWorkloads}, {5, 5, winStorage}, {6, 8, winWorkloads}},
	"WIN-WKL":  {{1, 11, winWorkloads}, {12, 12, winPersistence}, {13, 14, winWorkloads}},

	"MACOS-ACCT": {{1, 18, macAccounts}, {19, 32, macExtended}},
	"MACOS-APP":  {{1, 14, macApps}, {15, 24, macExtended}},
	"MACOS-BOOT": {{1, 18, macPlatform}, {19, 36, macExtended}},
	"MACOS-BRW":  {{1, 10, macSoftware}},
	"MACOS-CERT": {{1, 10, macSoftware}},
	"MACOS-FS":   {{1, 14, macApps}, {15, 28, macExtended}},
	"MACOS-FW":   {{1, 14, macNetwork}, {15, 30, macExtended}},
	"MACOS-GK":   {{1, 8, macPlatform}, {9, 11, macApps}, {12, 12, macPlatform}},
	"MACOS-INT":  {{1, 2, macSoftware}, {3, 3, macApps}, {4, 7, macSoftware}, {8, 8, macPlatform}, {9, 12, macSoftware}},
	"MACOS-LNCH": {{1, 12, macApps}},
	"MACOS-LOG":  {{1, 12, macSoftware}, {13, 20, macExtended}},
	"MACOS-MDM":  {{1, 10, macSoftware}},
	"MACOS-PKG":  {{1, 2, "darwin-vulnerability"}, {3, 12, macSoftware}, {13, 20, macExtended}},
	"MACOS-PRIV": {{1, 12, macAccounts}},
	"MACOS-SBX":  {{1, 10, macApps}},
	"MACOS-SHR":  {{1, 14, macNetwork}, {15, 22, macExtended}},
	"MACOS-SSH":  {{1, 14, macNetwork}, {15, 28, macExtended}},
	"MACOS-STOR": {{1, 12, macAccounts}, {13, 22, macExtended}},
	"MACOS-STRT": {{1, 10, macApps}},
	"MACOS-WKL":  {{1, 12, macSoftware}, {13, 20, macExtended}},
}

// Collectors returns the selector's complete stage dependencies in lexical order.
// Callers must resolve IDs against CatalogForOS before selecting collectors.
func (s ControlSpec) Collectors() []string {
	id := strings.TrimPrefix(s.ID, "LASA-")
	switch {
	case strings.HasPrefix(id, "LNX-"):
		plan := []string{"hardening-v4", "platform"}
		plan = append(plan, linuxV4PresenceCollectors(s.ID)...)
		slices.Sort(plan)
		return slices.Compact(plan)
	case strings.HasPrefix(id, "MACOS-V4-"):
		return []string{"darwin-hardening-v4", macPlatform}
	case strings.HasPrefix(id, "WIN-V4-"):
		return []string{winPlatform, "windows-hardening-v4"}
	}
	i := strings.LastIndexByte(id, '-')
	if i < 1 {
		return nil
	}
	n, err := strconv.Atoi(id[i+1:])
	if err != nil {
		return nil
	}
	var name string
	for _, r := range collectorPlans[id[:i]] {
		if r.first <= n && n <= r.last {
			name = r.source
			break
		}
	}
	if name == "" {
		return nil
	}
	plan := []string{name}
	switch {
	case strings.HasPrefix(id, "WIN-"):
		plan = append(plan, winPlatform)
		switch id {
		case "WIN-AUTH-010":
			plan = append(plan, winWorkloads)
		case "WIN-VIRT-004", "WIN-VIRT-006":
			plan = append(plan, winStorage)
		}
	case strings.HasPrefix(id, "MACOS-"):
		plan = append(plan, macPlatform)
	default:
		plan = append(plan, "platform")
		// These collectors consume the preceding stage's process and socket
		// inventories. Running them alone can turn missing visibility into zero.
		switch name {
		case "workloads":
			plan = append(plan, "network", "packages", "process", "services")
		case "firewall", "mac":
			plan = append(plan, "network", "process")
		case "ssh", "logging", "desktop", "anomalies":
			plan = append(plan, "process")
		}
		if strings.HasPrefix(id, "AUTH-") && n >= 17 && n <= 25 {
			plan = append(plan, "auth")
		}
	}
	slices.Sort(plan)
	return slices.Compact(plan)
}

func linuxV4PresenceCollectors(id string) []string {
	for _, it := range controlspec.LinuxV4 {
		if it.ID != id {
			continue
		}
		switch it.Path {
		case "etc/ssh/sshd_config":
			return []string{"process", "ssh"}
		case "etc/sudoers":
			return []string{"sudo"}
		case "etc/default/grub":
			return []string{"storage"}
		case "etc/nginx/nginx.conf", "etc/redis/redis.conf", "etc/samba/smb.conf", "etc/postfix/main.cf", "etc/mysql/my.cnf":
			return []string{"network", "packages", "process", "services", "workloads"}
		case "etc/gdm3/custom.conf":
			return []string{"desktop", "process"}
		case "etc/cloud/cloud.cfg":
			return []string{"cloud"}
		case "etc/dnf/dnf.conf", "etc/yum.conf", "etc/zypp/zypp.conf":
			return []string{"packages"}
		case "etc/audit/auditd.conf", "var/log/audit", "etc/systemd/journald.conf":
			return []string{"logging"}
		case "etc/sssd/sssd.conf", "etc/krb5.conf", "etc/ldap/ldap.conf", "etc/security/pwquality.conf", "etc/security/faillock.conf":
			return []string{"auth"}
		case "etc/chrony/chrony.conf":
			return []string{"logging", "process"}
		case "etc/docker/daemon.json", "etc/containerd/config.toml":
			return []string{"packages", "process", "services", "workloads"}
		default:
			return nil
		}
	}
	return nil
}
