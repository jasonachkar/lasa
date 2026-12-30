package windows

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// WorkloadsVirtAccountsCollector collects read-only Windows firewall broad-allow
// rules, SMB share ACLs, LocalSystem service paths & recovery commands, audit
// subcategory policy (audit.csv), SecEdit account/lockout/user-rights policy
// (GptTmpl.inf without ever touching SAM/SECURITY), virtualization (Hyper-V,
// Sandbox, WSL, Container Host), and server workloads (AD DC, ADCS, IIS, SQL,
// DNS, DHCP, Docker, Nginx/Apache, PostgreSQL/Redis).
type WorkloadsVirtAccountsCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c WorkloadsVirtAccountsCollector) ID() string { return "win-workloads-virt-accounts" }

func (c WorkloadsVirtAccountsCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       c.ID(),
		Version:  "1",
		Features: []string{"win-workloads", "win-virtualization", "win-accounts-policy", "win-audit-subcategories", "win-shares", "win-firewall-rules"},
	}
}

func (c WorkloadsVirtAccountsCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c WorkloadsVirtAccountsCollector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin(c.ID(), "Windows workloads, virtualization, accounts, audit, and shares")
	defer collector.Finish(&b)

	if c.Provider == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	now := c.now()
	host := c.HostID
	if host == "" {
		host = "windows-host"
	}
	sysRoot := `C:\Windows`
	if info, err := c.Provider.GetOSInfo(); err == nil && strings.TrimSpace(info.SystemRoot) != "" {
		sysRoot = winplat.CleanWinPath(info.SystemRoot)
	}

	svcs, svcErr := c.Provider.ListServices()
	svcByName := map[string]winplat.ServiceInfo{}
	if svcErr == nil {
		for _, s := range svcs {
			svcByName[strings.ToLower(strings.TrimSpace(s.Name))] = s
		}
	}

	c.collectFirewallBroadAllow(ctx, &b, host, now)
	c.collectSMBShareACLs(ctx, &b, host, now)
	c.collectServicePathsAndRecovery(ctx, &b, host, sysRoot, svcs, svcErr, now)
	c.collectAuditSubcategories(&b, host, sysRoot, now)
	c.collectAccountsAndUserRights(&b, host, sysRoot, now)
	c.collectWorkloads(ctx, &b, host, sysRoot, svcByName, svcErr, now)
	c.collectVirtualization(&b, host, sysRoot, svcByName, svcErr, now)
	return b
}

// dockerConfigExposesUnauthTCP reports whether a Docker daemon.json configures
// an unauthenticated TCP listener on port 2375 bound beyond loopback.
func dockerConfigExposesUnauthTCP(raw []byte) bool {
	var cfg struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return strings.Contains(strings.ToLower(string(raw)), ":2375")
	}
	for _, entry := range cfg.Hosts {
		h := strings.ToLower(strings.TrimSpace(entry))
		if strings.HasPrefix(h, "tcp://") {
			h = strings.TrimPrefix(h, "tcp://")
		} else if strings.Contains(h, "://") {
			continue
		}
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			if strings.HasSuffix(h, ":2375") {
				return true
			}
			continue
		}
		if port == "2375" && (host == "" || (!isLoopbackAddr(host) && !strings.EqualFold(host, "localhost"))) {
			return true
		}
	}
	return false
}

// dockerConfigUsesHyperVIsolation reports whether daemon.json configures
// Hyper-V container isolation inside its exec-opts array rather than matching
// arbitrary substrings in unrelated fields.
func dockerConfigUsesHyperVIsolation(raw []byte) bool {
	var cfg struct {
		ExecOpts []string `json:"exec-opts"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false
	}
	for _, opt := range cfg.ExecOpts {
		k, v, ok := strings.Cut(opt, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "isolation") && strings.EqualFold(strings.TrimSpace(v), "hyperv") {
			return true
		}
	}
	return false
}

func (c WorkloadsVirtAccountsCollector) collectFirewallBroadAllow(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	const fwRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
	vals, err := c.Provider.EnumValues(winplat.HKLM, fwRulesKey)
	src := regSource(winplat.HKLM, fwRulesKey, "")
	if err != nil {
		recordObs(b, obsUnknown(host, "win.fw.broad_inbound_allow_count", src, c.ID(), "Windows Firewall rules registry key unreadable", err, now))
		return
	}
	limit := len(vals)
	if limit > MaxFirewallRules {
		limit = MaxFirewallRules
	}
	broad := 0
	for _, v := range vals[:limit] {
		if cancelled(ctx) {
			break
		}
		if isBroadInboundFirewallRule(v.StringVal) {
			broad++
		}
	}
	recordObs(b, obsInt(host, "win.fw.broad_inbound_allow_count", broad, src, c.ID(), now))
}

func isBroadInboundFirewallRule(raw string) bool {
	if raw == "" {
		return false
	}
	active, inbound, allow := false, false, false
	hasPort, hasRemoteAddr, hasApp := false, false, false
	for _, part := range strings.Split(raw, "|") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		switch k {
		case "active":
			active = v == "true"
		case "dir":
			inbound = v == "in"
		case "action":
			allow = v == "allow"
		case "lport":
			if v != "" && v != "*" && v != "any" && v != "0-65535" && v != "1-65535" {
				hasPort = true
			}
		case "ra4", "ra6":
			if v != "" && v != "*" && v != "any" && v != "0.0.0.0/0" && v != "::/0" {
				hasRemoteAddr = true
			}
		case "app":
			if v != "" && v != "*" && v != "any" {
				hasApp = true
			}
		}
	}
	return active && inbound && allow && !hasPort && !hasRemoteAddr && !hasApp
}

func (c WorkloadsVirtAccountsCollector) collectSMBShareACLs(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	const sharesKey = `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`
	const shareSecKey = `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares\Security`
	shares, err := c.Provider.EnumValues(winplat.HKLM, sharesKey)
	src := regSource(winplat.HKLM, sharesKey, "")
	if err != nil {
		recordObs(b, obsUnknown(host, "win.smb.insecure_writable_shares_count", src, c.ID(), "LanmanServer Shares key unreadable", err, now))
		return
	}
	insecure := 0
	var denied refusals
	for _, sh := range shares {
		if cancelled(ctx) {
			break
		}
		name := strings.TrimSpace(sh.Name)
		if name == "" || strings.HasSuffix(name, "$") {
			continue // administrative/hidden default shares (ADMIN$, IPC$, C$)
		}
		secVal, serr := c.Provider.ReadValue(winplat.HKLM, shareSecKey, name)
		denied.note(serr)
		if serr != nil || len(secVal.Bytes) == 0 {
			continue
		}
		sd, perr := winacl.ParseBinarySD(secVal.Bytes)
		if perr != nil {
			continue
		}
		if winacl.NonAdminCanModify(sd, winacl.ObjectDirectory).Outcome == winacl.Allow {
			insecure++
		}
	}
	recordObs(b, denied.count(host, "win.smb.insecure_writable_shares_count", insecure, src, c.ID(), now))
}

func (c WorkloadsVirtAccountsCollector) collectServicePathsAndRecovery(ctx context.Context, b *domain.Batch, host, sysRoot string, svcs []winplat.ServiceInfo, svcErr error, now time.Time) {
	if svcErr != nil {
		recordObs(b, obsUnknown(host, "win.svc.system_nonstandard_paths_count", `SCM`, c.ID(), "SCM service list unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.svc.suspicious_recovery_cmds_count", `SCM\FailureCommand`, c.ID(), "SCM service list unavailable", svcErr, now))
		return
	}
	limit := len(svcs)
	if limit > MaxServicesInspect {
		limit = MaxServicesInspect
	}
	nonStandard := 0
	suspRecovery := 0
	var denied refusals
	for _, svc := range svcs[:limit] {
		if cancelled(ctx) {
			break
		}
		if isLocalSystemAccount(svc.Account) && strings.TrimSpace(svc.BinaryPath) != "" {
			exe := expandWindowsEnv(winplat.ExtractServiceBinaryPath(svc.BinaryPath), sysRoot)
			if exe != "" && !isStandardWindowsBinaryDir(exe) {
				nonStandard++
			}
		}
		fcmd, _, ferr := readRegString(c.Provider, [][3]string{
			{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\` + svc.Name, "FailureCommand"},
		})
		denied.note(ferr)
		if ferr == nil && strings.TrimSpace(fcmd) != "" {
			exe := expandWindowsEnv(winplat.ExtractServiceBinaryPath(fcmd), sysRoot)
			if isSuspiciousCommandLine(fcmd) || (exe != "" && !isStandardWindowsBinaryDir(exe)) {
				suspRecovery++
			} else if exe != "" {
				if direct, anc, ok := evalPathNonAdminModify(c.Provider, exe, false); ok && (direct || anc) {
					suspRecovery++
				}
			}
		}
	}
	recordObs(b, obsInt(host, "win.svc.system_nonstandard_paths_count", nonStandard, `SCM`, c.ID(), now))
	recordObs(b, denied.count(host, "win.svc.suspicious_recovery_cmds_count", suspRecovery, `HKLM\SYSTEM\CurrentControlSet\Services\*\FailureCommand`, c.ID(), now))
}

func (c WorkloadsVirtAccountsCollector) collectAuditSubcategories(b *domain.Batch, host, sysRoot string, now time.Time) {
	keys := []string{
		"win.aud.logon_logoff_audited",
		"win.aud.account_logon_audited",
		"win.aud.account_mgmt_audited",
		"win.aud.privilege_use_audited",
		"win.aud.object_access_audited",
		"win.aud.policy_change_audited",
		"win.aud.system_integrity_audited",
	}
	// Prefer the effective policy; the GPO file only reflects what Group Policy wrote.
	var subcats map[string]int
	src := "AuditQuerySystemPolicy"
	if native, ok := c.Provider.(winplat.SecurityPolicyProvider); ok {
		if got, err := native.AuditSubcategories(); err == nil {
			subcats = got
		}
	}
	if subcats == nil {
		candidates := []string{
			sysRoot + `\System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv`,
			sysRoot + `\security\audit\audit.csv`,
		}
		var raw []byte
		var err error
		for _, p := range candidates {
			raw, err = c.Provider.ReadFileBounded(p, MaxConfigFileBytes)
			if err == nil {
				src = p
				break
			}
		}
		if err != nil {
			for _, k := range keys {
				recordObs(b, obsUnknown(host, k, candidates[0], c.ID(), "effective audit policy unavailable and no GPO audit.csv", err, now))
			}
			return
		}
		subcats = parseAuditCSV(string(raw))
	}

	hasSF := func(name string) bool { return subcats[strings.ToLower(name)] == 3 }
	hasAny := func(name string) bool { return subcats[strings.ToLower(name)] > 0 }

	recordObs(b, obsBool(host, "win.aud.logon_logoff_audited", hasSF("logon") && hasAny("logoff"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.account_logon_audited", hasAny("credential validation") && hasAny("kerberos authentication service"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.account_mgmt_audited", hasAny("user account management") && hasAny("security group management"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.privilege_use_audited", hasSF("sensitive privilege use"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.object_access_audited", hasAny("removable storage") || hasAny("file share") || hasAny("sam"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.policy_change_audited", hasAny("audit policy change") && hasAny("authentication policy change"), src, c.ID(), now))
	recordObs(b, obsBool(host, "win.aud.system_integrity_audited", hasSF("system integrity") && hasAny("security state change"), src, c.ID(), now))
}

// parseAuditCSV parses Windows GPO audit.csv rows into subcategory -> Setting Value (0..3).
func parseAuditCSV(content string) map[string]int {
	content = strings.TrimPrefix(content, "\ufeff")
	out := map[string]int{}
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 && strings.Contains(strings.ToLower(line), "subcategory") {
			continue
		}
		cols := strings.Split(line, ",")
		if len(cols) < 5 {
			continue
		}
		sub := strings.ToLower(strings.Trim(strings.TrimSpace(cols[2]), `"`))
		if sub == "" {
			continue
		}
		val := 0
		if len(cols) >= 7 {
			if n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(cols[6]), `"`)); err == nil {
				val = n
			}
		}
		if val == 0 {
			inc := strings.ToLower(strings.Trim(strings.TrimSpace(cols[4]), `"`))
			switch {
			case strings.Contains(inc, "success") && strings.Contains(inc, "failure"):
				val = 3
			case strings.Contains(inc, "failure"):
				val = 2
			case strings.Contains(inc, "success"):
				val = 1
			}
		}
		out[sub] = val
	}
	return out
}

func (c WorkloadsVirtAccountsCollector) collectAccountsAndUserRights(b *domain.Batch, host, sysRoot string, now time.Time) {
	// Strictly read-only GPO SecEdit policy parsing (NEVER touches SAM/SECURITY hives).
	gptPath := sysRoot + `\System32\GroupPolicy\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`
	raw, err := c.Provider.ReadFileBounded(gptPath, MaxConfigFileBytes)

	// Use native NetLocalGroupGetMembers for effective local Administrators membership when available.
	if ext, ok := c.Provider.(winplat.ExtendedNativeProvider); ok {
		if members, gerr := ext.ListLocalGroupMembers("Administrators"); gerr == nil {
			recordObs(b, obsInt(host, "win.acct.local_admin_count", len(members), `NetLocalGroupGetMembers/Administrators`, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.acct.local_admin_count", `NetLocalGroupGetMembers/Administrators`, c.ID(),
				"Effective local Administrators group membership unavailable", gerr, now))
		}
	} else {
		recordObs(b, obsUnknown(host, "win.acct.local_admin_count", `NetLocalGroupGetMembers/Administrators`, c.ID(),
			"Effective local Administrators group membership requires native NetLocalGroupGetMembers API binding", nil, now))
	}

	sysAccess, privRights := map[string]string{}, map[string]string{}
	accessSrc, rightsSrc := gptPath, gptPath
	if err == nil {
		sysAccess, privRights = parseSecEditINF(decodePossibleUTF16LE(raw))
	}
	// The effective values override the GPO file; settings the APIs do not
	// expose (password complexity) still come from the file.
	if native, ok := c.Provider.(winplat.SecurityPolicyProvider); ok {
		if got, gerr := native.SystemAccess(); gerr == nil {
			for k, v := range got {
				sysAccess[k] = v
			}
			accessSrc = "NetUserModalsGet/NetUserEnum"
		}
		if got, gerr := native.PrivilegeRights(assessedRights); gerr == nil {
			privRights = got
			rightsSrc = "LsaEnumerateAccountsWithUserRight"
		}
	}
	missing := "not available from the account policy APIs or GptTmpl.inf"

	if name, ok := sysAccess["newadministratorname"]; ok && strings.Trim(name, `" `) != "" {
		recordObs(b, obsObserved(host, "win.acct.builtin_admin_name", strings.Trim(name, `" `), accessSrc, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.acct.builtin_admin_name", accessSrc, c.ID(), "NewAdministratorName "+missing, nil, now))
	}

	emitSecBool := func(infKey, obsKey string, invert bool) {
		if v, ok := sysAccess[infKey]; ok {
			n, perr := strconv.Atoi(strings.TrimSpace(v))
			if perr == nil {
				val := n != 0
				if invert {
					val = n == 0
				}
				recordObs(b, obsBool(host, obsKey, val, accessSrc, c.ID(), now))
				return
			}
		}
		recordObs(b, obsUnknown(host, obsKey, accessSrc, c.ID(), infKey+" "+missing, nil, now))
	}
	emitSecInt := func(infKey, obsKey string) {
		if v, ok := sysAccess[infKey]; ok {
			if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil {
				recordObs(b, obsInt(host, obsKey, n, accessSrc, c.ID(), now))
				return
			}
		}
		recordObs(b, obsUnknown(host, obsKey, accessSrc, c.ID(), infKey+" "+missing, nil, now))
	}

	emitSecBool("enableadminaccount", "win.acct.builtin_admin_disabled", true)
	emitSecBool("enableguestaccount", "win.acct.guest_disabled", true)
	emitSecBool("passwordcomplexity", "win.acct.password_complexity", false)
	emitSecInt("minimumpasswordlength", "win.acct.min_password_length")
	emitSecInt("maximumpasswordage", "win.acct.max_password_age_days")
	emitSecInt("minimumpasswordage", "win.acct.min_password_age_days")
	emitSecInt("passwordhistorysize", "win.acct.password_history_size")
	emitSecInt("lockoutbadcount", "win.acct.lockout_threshold")
	emitSecInt("lockoutduration", "win.acct.lockout_duration_mins")
	emitSecInt("resetlockoutcount", "win.acct.lockout_window_mins")

	// User rights assignments from [Privilege Rights].
	countExcessive := func(rights []string, allowed map[string]struct{}) (int, bool) {
		seenAny := false
		excess := 0
		for _, r := range rights {
			val, ok := privRights[strings.ToLower(r)]
			if !ok {
				continue
			}
			seenAny = true
			for _, p := range strings.Split(val, ",") {
				sid := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p), "*")))
				if sid == "" {
					continue
				}
				if _, ok := allowed[sid]; !ok {
					excess++
				}
			}
		}
		return excess, seenAny
	}

	adminAllow := map[string]struct{}{
		"S-1-5-32-544": {}, "ADMINISTRATORS": {},
	}
	impersonateAllow := map[string]struct{}{
		"S-1-5-32-544": {}, "ADMINISTRATORS": {},
		"S-1-5-19": {}, "LOCAL SERVICE": {},
		"S-1-5-20": {}, "NETWORK SERVICE": {},
		"S-1-5-6": {}, "SERVICE": {},
	}

	if n, ok := countExcessive([]string{"SeDebugPrivilege", "SeTcbPrivilege"}, adminAllow); ok {
		recordObs(b, obsInt(host, "win.acct.excessive_debug_tcb_principals", n, rightsSrc, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.acct.excessive_debug_tcb_principals", rightsSrc, c.ID(), "SeDebugPrivilege/SeTcbPrivilege not present in GptTmpl.inf", nil, now))
	}
	if n, ok := countExcessive([]string{"SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege"}, impersonateAllow); ok {
		recordObs(b, obsInt(host, "win.acct.excessive_impersonate_principals", n, rightsSrc, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.acct.excessive_impersonate_principals", rightsSrc, c.ID(), "SeImpersonatePrivilege not present in GptTmpl.inf", nil, now))
	}
	if n, ok := countExcessive([]string{"SeLoadDriverPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"}, adminAllow); ok {
		recordObs(b, obsInt(host, "win.acct.excessive_privileged_rights_count", n, rightsSrc, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.acct.excessive_privileged_rights_count", rightsSrc, c.ID(), "privileged rights not present in GptTmpl.inf", nil, now))
	}
}

var assessedRights = []string{
	"SeDebugPrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
	"SeLoadDriverPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
}

func decodePossibleUTF16LE(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		raw = raw[2:]
		u16 := make([]uint16, len(raw)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func parseSecEditINF(content string) (sysAccess, privRights map[string]string) {
	sysAccess = map[string]string{}
	privRights = map[string]string{}
	section := ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch section {
		case "system access":
			sysAccess[k] = v
		case "privilege rights":
			privRights[k] = v
		}
	}
	return sysAccess, privRights
}

func (c WorkloadsVirtAccountsCollector) collectWorkloads(ctx context.Context, b *domain.Batch, host, sysRoot string, svcByName map[string]winplat.ServiceInfo, svcErr error, now time.Time) {
	hasSvc := func(names ...string) (winplat.ServiceInfo, bool) {
		for _, n := range names {
			if s, ok := svcByName[strings.ToLower(n)]; ok {
				return s, true
			}
		}
		return winplat.ServiceInfo{}, false
	}

	// 1. Active Directory Domain Controller (authoritative ProductType == LanmanNT).
	prodType, ptSrc, ptErr := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType"},
	})
	if ptErr == nil {
		isDC := strings.EqualFold(prodType, "LanmanNT")
		recordObs(b, obsBool(host, "win.wkl.ad.is_dc", isDC, ptSrc, c.ID(), now))
		if !isDC {
			for _, k := range []string{"win.wkl.ad.dc_signing_binding", "win.wkl.ad.ntds_sysvol_acls_hardened", "win.wkl.ad.dc_spooler_webclient_disabled"} {
				recordObs(b, obsNA(host, k, "not_dc", ptSrc, c.ID(), now))
			}
		} else {
			ldapSig, lSrc, lErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`, "LDAPServerIntegrity"}})
			ldapCB, _, cbErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`, "LdapEnforceChannelBinding"}})
			smbSig, _, sErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature"}})
			if lErr == nil && cbErr == nil && sErr == nil {
				recordObs(b, obsBool(host, "win.wkl.ad.dc_signing_binding", ldapSig == 2 && ldapCB >= 1 && smbSig == 1, lSrc, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.ad.dc_signing_binding", lSrc, c.ID(), "DC LDAP/SMB signing policy incomplete", lErr, now))
			}

			ntdsPath, _, nerr := readRegString(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`, "DSA Database file"}})
			if nerr != nil || ntdsPath == "" {
				ntdsPath = sysRoot + `\NTDS\ntds.dit`
			}
			sysvolPath, _, verr := readRegString(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`, "SysVol"}})
			if verr != nil || sysvolPath == "" {
				sysvolPath = sysRoot + `\SYSVOL\sysvol`
			}
			nDir, nAnc, nOK := evalPathNonAdminModify(c.Provider, ntdsPath, false)
			sDir, sAnc, sOK := evalPathNonAdminModify(c.Provider, sysvolPath, true)
			if nOK && sOK {
				recordObs(b, obsBool(host, "win.wkl.ad.ntds_sysvol_acls_hardened", !nDir && !nAnc && !sDir && !sAnc, ntdsPath, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.ad.ntds_sysvol_acls_hardened", ntdsPath, c.ID(), "NTDS.dit or SYSVOL ACL unreadable", nil, now))
			}

			if svcErr == nil {
				sp, hasSp := hasSvc("spooler")
				wc, hasWc := hasSvc("webclient")
				ok := (!hasSp || sp.StartType == winplat.ServiceDisabled) && (!hasWc || wc.StartType == winplat.ServiceDisabled)
				recordObs(b, obsBool(host, "win.wkl.ad.dc_spooler_webclient_disabled", ok, `SCM\Spooler;WebClient`, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.ad.dc_spooler_webclient_disabled", `SCM`, c.ID(), "SCM unavailable", svcErr, now))
			}
		}
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.ad.is_dc", ptSrc, c.ID(), "ProductType registry value unreadable", ptErr, now))
		for _, k := range []string{"win.wkl.ad.dc_signing_binding", "win.wkl.ad.ntds_sysvol_acls_hardened", "win.wkl.ad.dc_spooler_webclient_disabled"} {
			recordObs(b, obsUnknown(host, k, ptSrc, c.ID(), "DC role unknown", ptErr, now))
		}
	}

	// 2. ADCS (CertSvc).
	if _, ok := hasSvc("certsvc"); ok {
		recordObs(b, obsBool(host, "win.wkl.adcs.present", true, `SCM\CertSvc`, c.ID(), now))
		const certCfg = `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`
		if cas, err := c.Provider.EnumSubkeys(winplat.HKLM, certCfg); err == nil && len(cas) > 0 {
			escCount := 0
			for _, ca := range cas {
				if cancelled(ctx) {
					break
				}
				if ef, _, eerr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, certCfg + `\` + ca + `\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy`, "EditFlags"}}); eerr == nil {
					if ef&0x00040000 != 0 { // EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6)
						escCount++
					}
				}
			}
			recordObs(b, obsInt(host, "win.wkl.adcs.esc_indicators_count", escCount, regSource(winplat.HKLM, certCfg, ""), c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.adcs.esc_indicators_count", regSource(winplat.HKLM, certCfg, ""), c.ID(), "CertSvc CA configuration unreadable", err, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.adcs.present", false, `SCM\CertSvc`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.adcs.esc_indicators_count", "adcs_absent", `SCM\CertSvc`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.adcs.present", `SCM\CertSvc`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.adcs.esc_indicators_count", `SCM\CertSvc`, c.ID(), "ADCS presence unknown", svcErr, now))
	}

	// 3. IIS (W3SVC).
	if _, ok := hasSvc("w3svc"); ok {
		recordObs(b, obsBool(host, "win.wkl.iis.present", true, `SCM\W3SVC`, c.ID(), now))
		appHost := sysRoot + `\System32\inetsrv\config\applicationHost.config`
		if raw, err := c.Provider.ReadFileBounded(appHost, MaxConfigFileBytes); err == nil {
			txt := strings.ToLower(string(raw))
			dirBrowseOn := strings.Contains(txt, `directorybrowse enabled="true"`)
			hasHTTPS := strings.Contains(txt, `protocol="https"`)
			recordObs(b, obsBool(host, "win.wkl.iis.tls_and_no_dir_browse", hasHTTPS && !dirBrowseOn, appHost, c.ID(), now))
			reqFilter := strings.Contains(txt, "<requestfiltering")
			detailedErrs := strings.Contains(txt, `errormode="detailed"`)
			recordObs(b, obsBool(host, "win.wkl.iis.request_filtering_hardened", reqFilter && !detailedErrs, appHost, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.iis.tls_and_no_dir_browse", appHost, c.ID(), "IIS applicationHost.config unreadable", err, now))
			recordObs(b, obsUnknown(host, "win.wkl.iis.request_filtering_hardened", appHost, c.ID(), "IIS applicationHost.config unreadable", err, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.iis.present", false, `SCM\W3SVC`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.iis.tls_and_no_dir_browse", "iis_absent", `SCM\W3SVC`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.iis.request_filtering_hardened", "iis_absent", `SCM\W3SVC`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.iis.present", `SCM\W3SVC`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.iis.tls_and_no_dir_browse", `SCM\W3SVC`, c.ID(), "IIS presence unknown", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.iis.request_filtering_hardened", `SCM\W3SVC`, c.ID(), "IIS presence unknown", svcErr, now))
	}

	// 4. SQL Server.
	sqlInsts, sqlErr := c.Provider.EnumValues(winplat.HKLM, `SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`)
	_, hasSQLSvc := hasSvc("mssqlserver")
	sqlPresent := hasSQLSvc || (sqlErr == nil && len(sqlInsts) > 0)
	if sqlPresent {
		recordObs(b, obsBool(host, "win.wkl.sql.present", true, `HKLM\SOFTWARE\Microsoft\Microsoft SQL Server`, c.ID(), now))
		if len(sqlInsts) > 0 {
			instKey := `SOFTWARE\Microsoft\Microsoft SQL Server\` + sqlInsts[0].StringVal + `\MSSQLServer`
			if lm, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, instKey, "LoginMode"}}); err == nil {
				recordObs(b, obsBool(host, "win.wkl.sql.auth_sa_hardened", lm == 1, src, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.sql.auth_sa_hardened", src, c.ID(), "SQL Server LoginMode unreadable", err, now))
			}
			if fe, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, instKey + `\SuperSocketNetLib`, "ForceEncryption"}}); err == nil {
				recordObs(b, obsBool(host, "win.wkl.sql.xpcmdshell_off_tls_on", fe == 1, src, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.sql.xpcmdshell_off_tls_on", src, c.ID(), "SQL Server ForceEncryption unreadable", err, now))
			}
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.sql.auth_sa_hardened", `MSSQLServer`, c.ID(), "SQL instance registry path unavailable", sqlErr, now))
			recordObs(b, obsUnknown(host, "win.wkl.sql.xpcmdshell_off_tls_on", `MSSQLServer`, c.ID(), "SQL instance registry path unavailable", sqlErr, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.sql.present", false, `SCM\MSSQLSERVER`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.sql.auth_sa_hardened", "sql_absent", `SCM\MSSQLSERVER`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.sql.xpcmdshell_off_tls_on", "sql_absent", `SCM\MSSQLSERVER`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.sql.present", `SCM\MSSQLSERVER`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.sql.auth_sa_hardened", `SCM\MSSQLSERVER`, c.ID(), "SQL presence unknown", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.sql.xpcmdshell_off_tls_on", `SCM\MSSQLSERVER`, c.ID(), "SQL presence unknown", svcErr, now))
	}

	// 5. Windows DNS Server.
	if _, ok := hasSvc("dns"); ok {
		recordObs(b, obsBool(host, "win.wkl.dns.present", true, `SCM\DNS`, c.ID(), now))
		const dnsKey = `SYSTEM\CurrentControlSet\Services\DNS\Parameters`
		noRec, src, err1 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, dnsKey, "NoRecursion"}})
		secResp, _, err2 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, dnsKey, "SecureResponses"}})
		if err1 == nil || err2 == nil {
			recordObs(b, obsBool(host, "win.wkl.dns.hardened", (err1 == nil && noRec == 1) || (err2 == nil && secResp == 1), src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.dns.hardened", src, c.ID(), "DNS Server Parameters unreadable", err1, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.dns.present", false, `SCM\DNS`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.dns.hardened", "dns_absent", `SCM\DNS`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.dns.present", `SCM\DNS`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.dns.hardened", `SCM\DNS`, c.ID(), "DNS presence unknown", svcErr, now))
	}

	// 6. Windows DHCP Server.
	if _, ok := hasSvc("dhcpserver"); ok {
		recordObs(b, obsBool(host, "win.wkl.dhcp.present", true, `SCM\DHCPServer`, c.ID(), now))
		if v, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters`, "ActivityLogFlag"}}); err == nil {
			recordObs(b, obsBool(host, "win.wkl.dhcp.hardened", v == 1, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.dhcp.hardened", src, c.ID(), "DHCPServer ActivityLogFlag unreadable", err, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.dhcp.present", false, `SCM\DHCPServer`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.dhcp.hardened", "dhcp_absent", `SCM\DHCPServer`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.dhcp.present", `SCM\DHCPServer`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.dhcp.hardened", `SCM\DHCPServer`, c.ID(), "DHCP presence unknown", svcErr, now))
	}

	// 7. Docker Desktop / Engine.
	_, hasDockerSvc := hasSvc("com.docker.service", "docker")
	const dockerCfgPath = `C:\ProgramData\docker\config\daemon.json`
	dockerCfgRaw, dockerCfgErr := c.Provider.ReadFileBounded(dockerCfgPath, MaxConfigFileBytes)
	if hasDockerSvc || dockerCfgErr == nil {
		recordObs(b, obsBool(host, "win.wkl.docker.present", true, `SCM\docker`, c.ID(), now))
		socks, sockErr := c.Provider.ListSockets()
		exposed := false
		if sockErr == nil {
			for _, s := range socks {
				if s.LocalPort == 2375 && !isLoopbackAddr(s.LocalAddr) {
					exposed = true
					break
				}
			}
		}
		if dockerCfgErr == nil && dockerConfigExposesUnauthTCP(dockerCfgRaw) {
			exposed = true
		}
		if sockErr == nil || dockerCfgErr == nil {
			recordObs(b, obsBool(host, "win.wkl.docker.unauth_tcp_exposed", exposed, `IPHelper/docker:2375`, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.docker.unauth_tcp_exposed", dockerCfgPath, c.ID(), "Docker socket and daemon.json unavailable", sockErr, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.docker.present", false, `SCM\docker`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.docker.unauth_tcp_exposed", "docker_absent", `SCM\docker`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.docker.present", `SCM\docker`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.docker.unauth_tcp_exposed", `SCM\docker`, c.ID(), "Docker presence unknown", svcErr, now))
	}

	// 8. Alternative HTTP servers (Nginx / Apache) & databases (PostgreSQL / Redis).
	if _, ok := hasSvc("nginx", "apache2.4", "httpd"); ok {
		recordObs(b, obsBool(host, "win.wkl.http_alt.present", true, `SCM\http_alt`, c.ID(), now))
		recordObs(b, obsUnknown(host, "win.wkl.http_alt.hardened", `SCM\http_alt`, c.ID(), "Alternative HTTP server config path not explicitly configured", nil, now))
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.http_alt.present", false, `SCM\http_alt`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.http_alt.hardened", "http_alt_absent", `SCM\http_alt`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.http_alt.present", `SCM\http_alt`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.http_alt.hardened", `SCM\http_alt`, c.ID(), "HTTP alt presence unknown", svcErr, now))
	}

	if _, ok := hasSvc("postgresql-x64-16", "postgresql-x64-15", "postgresql", "redis"); ok {
		recordObs(b, obsBool(host, "win.wkl.db_alt.present", true, `SCM\db_alt`, c.ID(), now))
		if socks, serr := c.Provider.ListSockets(); serr == nil {
			exposed := false
			for _, s := range socks {
				if (s.LocalPort == 5432 || s.LocalPort == 6379) && !isLoopbackAddr(s.LocalAddr) {
					exposed = true
					break
				}
			}
			if exposed {
				recordObs(b, obsBool(host, "win.wkl.db_alt.hardened", false, `IPHelper`, c.ID(), now))
			} else {
				recordObs(b, obsUnknown(host, "win.wkl.db_alt.hardened", `IPHelper`, c.ID(), "PostgreSQL/Redis authentication config not directly readable", nil, now))
			}
		} else {
			recordObs(b, obsUnknown(host, "win.wkl.db_alt.hardened", `IPHelper`, c.ID(), "socket inventory unavailable", serr, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.wkl.db_alt.present", false, `SCM\db_alt`, c.ID(), now))
		recordObs(b, obsNA(host, "win.wkl.db_alt.hardened", "db_alt_absent", `SCM\db_alt`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.db_alt.present", `SCM\db_alt`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.wkl.db_alt.hardened", `SCM\db_alt`, c.ID(), "DB alt presence unknown", svcErr, now))
	}
}

func (c WorkloadsVirtAccountsCollector) collectVirtualization(b *domain.Batch, host, sysRoot string, svcByName map[string]winplat.ServiceInfo, svcErr error, now time.Time) {
	// 1. Hyper-V.
	_, hasVMMS := svcByName["vmms"]
	if hasVMMS {
		recordObs(b, obsBool(host, "win.virt.hyperv_present", true, `SCM\vmms`, c.ID(), now))
		const hvKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization`
		if v, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, hvKey, "DisableExternalManagementAccess"}}); err == nil {
			recordObs(b, obsBool(host, "win.virt.hyperv_host_isolated", v == 1, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.virt.hyperv_host_isolated", src, c.ID(), "Hyper-V management OS isolation policy not observed", err, now))
		}
		if v, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, hvKey, "EnforceShieldedVMs"}}); err == nil {
			recordObs(b, obsBool(host, "win.virt.hyperv_vtpm_enforced", v == 1, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.virt.hyperv_vtpm_enforced", src, c.ID(), "Hyper-V Gen2 vTPM/Secure Boot enforcement policy not observed", err, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.virt.hyperv_present", false, `SCM\vmms`, c.ID(), now))
		recordObs(b, obsNA(host, "win.virt.hyperv_host_isolated", "hyperv_absent", `SCM\vmms`, c.ID(), now))
		recordObs(b, obsNA(host, "win.virt.hyperv_vtpm_enforced", "hyperv_absent", `SCM\vmms`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.virt.hyperv_present", `SCM\vmms`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.virt.hyperv_host_isolated", `SCM\vmms`, c.ID(), "Hyper-V presence unknown", svcErr, now))
		recordObs(b, obsUnknown(host, "win.virt.hyperv_vtpm_enforced", `SCM\vmms`, c.ID(), "Hyper-V presence unknown", svcErr, now))
	}

	// 2. Windows Sandbox.
	sbExe := sysRoot + `\System32\WindowsSandbox.exe`
	if _, serr := c.Provider.StatFile(sbExe); serr == nil {
		recordObs(b, obsBool(host, "win.virt.sandbox_present", true, sbExe, c.ID(), now))
		const sbPol = `SOFTWARE\Policies\Microsoft\Windows\Sandbox`
		clip, src, err1 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, sbPol, "AllowClipboardRedirection"}})
		mapped, _, err2 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, sbPol, "AllowMappedFolders"}})
		if err1 == nil && err2 == nil {
			recordObs(b, obsBool(host, "win.virt.sandbox_policy_hardened", clip == 0 && mapped == 0, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.virt.sandbox_policy_hardened", src, c.ID(), "Windows Sandbox hardening policies not set", err1, now))
		}
	} else if errors.Is(serr, fs.ErrPermission) {
		recordObs(b, obsUnknown(host, "win.virt.sandbox_present", sbExe, c.ID(), "access to the Windows Sandbox binary was denied", serr, now))
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.virt.sandbox_present", false, sbExe, c.ID(), now))
		recordObs(b, obsNA(host, "win.virt.sandbox_policy_hardened", "sandbox_absent", sbExe, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.virt.sandbox_present", sbExe, c.ID(), "Windows Sandbox presence unknown", serr, now))
		recordObs(b, obsUnknown(host, "win.virt.sandbox_policy_hardened", sbExe, c.ID(), "Windows Sandbox presence unknown", serr, now))
	}

	// 3. WSL interop and network hardening.
	const wslPol = `SOFTWARE\Policies\Microsoft\Windows\SubsystemForLinux`
	if interop, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, wslPol, "AllowWSLInterop"}}); err == nil {
		recordObs(b, obsBool(host, "win.virt.wsl_interop_hardened", interop == 0, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.virt.wsl_interop_hardened", src, c.ID(), "WSL interop policy not set", err, now))
	}
	if fw, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, wslPol, "EnableFirewall"}}); err == nil {
		recordObs(b, obsBool(host, "win.virt.wsl_network_hardened", fw == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.virt.wsl_network_hardened", src, c.ID(), "WSL Hyper-V firewall policy not set", err, now))
	}

	// 4. Windows Container Host.
	_, hasCExec := svcByName["cexecsvc"]
	_, hasDocker := svcByName["docker"]
	if hasCExec || hasDocker {
		recordObs(b, obsBool(host, "win.virt.container_host_present", true, `SCM\cexecsvc`, c.ID(), now))
		const dockerCfg = `C:\ProgramData\docker\config\daemon.json`
		if raw, err := c.Provider.ReadFileBounded(dockerCfg, MaxConfigFileBytes); err == nil {
			recordObs(b, obsBool(host, "win.virt.container_hyperv_isolation", dockerConfigUsesHyperVIsolation(raw), dockerCfg, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.virt.container_hyperv_isolation", dockerCfg, c.ID(), "container daemon.json unreadable", err, now))
		}
		if direct, anc, ok := evalPathNonAdminModify(c.Provider, dockerCfg, false); ok {
			recordObs(b, obsBool(host, "win.virt.container_host_acls_hardened", !direct && !anc, dockerCfg, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.virt.container_host_acls_hardened", dockerCfg, c.ID(), "container host config ACL unreadable", nil, now))
		}
	} else if svcErr == nil {
		recordObs(b, obsBool(host, "win.virt.container_host_present", false, `SCM\cexecsvc`, c.ID(), now))
		recordObs(b, obsNA(host, "win.virt.container_hyperv_isolation", "container_host_absent", `SCM\cexecsvc`, c.ID(), now))
		recordObs(b, obsNA(host, "win.virt.container_host_acls_hardened", "container_host_absent", `SCM\cexecsvc`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.virt.container_host_present", `SCM\cexecsvc`, c.ID(), "SCM unavailable", svcErr, now))
		recordObs(b, obsUnknown(host, "win.virt.container_hyperv_isolation", `SCM\cexecsvc`, c.ID(), "container host presence unknown", svcErr, now))
		recordObs(b, obsUnknown(host, "win.virt.container_host_acls_hardened", `SCM\cexecsvc`, c.ID(), "container host presence unknown", svcErr, now))
	}
}
