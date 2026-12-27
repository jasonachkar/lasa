package deviceprovider

import (
	"context"

	"fmt"

	"net/http"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func (p MikroTik) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	if t.UsernameEnv == "" {
		return Result{}, fmt.Errorf("RouterOS requires an authorized read-only user")
	}
	header, err := vendorAuthHeader(t)
	if err != nil {
		return Result{}, err
	}
	raw, err := getJSON(ctx, t, "/rest/system/resource?.proplist=version", header)
	if err != nil {
		return Result{}, err
	}
	if observeInventory(raw)["version"] == "" {
		return Result{}, fmt.Errorf("unsupported RouterOS version response")
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: observeInventory(raw),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"Reachability and inventory fields do not by themselves establish firmware support or configuration integrity."},
	}

	if services, err := getJSON(ctx, t, "/rest/ip/service?.proplist=name,disabled", header); err != nil {
		res.Limitations = append(res.Limitations, "RouterOS service inventory was unavailable; encrypted management remains unknown.")
	} else if encrypted, ok := mikrotikEncryptedOnly(services); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", encrypted, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "RouterOS service inventory was malformed; encrypted management remains unknown.")
	}

	// Query the agent status before any security properties. Community
	// names, authentication secrets and privacy passphrases are never requested.
	configured, known := false, false
	if snmpRaw, err := getJSON(ctx, t, "/rest/snmp?.proplist=enabled", header); err == nil {
		if enabled, ok := jsonBoolField(snmpRaw, "enabled"); ok {
			if !enabled {
				configured, known = true, true
			} else if data, err := getJSON(ctx, t, "/rest/snmp/community?.proplist=security,read-access,write-access", header); err == nil {
				configured, known = mikrotikLegacySNMPDisabled(data)
			}
		}
	}
	if known {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.snmp.legacy_disabled", configured, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "RouterOS did not return complete SNMP policy metadata.")
	}
	if dnsRaw, err := getJSON(ctx, t, "/rest/ip/dns?.proplist=allow-remote-requests", header); err != nil {
		res.Limitations = append(res.Limitations, "RouterOS DNS settings were unavailable; open-resolver posture remains unknown.")
	} else if disabled, ok := jsonBoolField(dnsRaw, "allow-remote-requests"); ok && !disabled {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.dns.open_resolver_disabled", true, now, domain.SourceIntegration))
	} else if ok && disabled {
		res.Limitations = append(res.Limitations, "RouterOS allows remote DNS requests; interface exposure was not independently verified.")
	}

	if actions, err := getJSON(ctx, t, "/rest/system/logging/action?.proplist=name,target,remote", header); err == nil {
		if rules, err := getJSON(ctx, t, "/rest/system/logging?.proplist=action,topics,disabled", header); err == nil {
			if remote, ok := mikrotikRemoteLogging(actions, rules); ok {
				res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.logging.remote_enabled", remote, now, domain.SourceIntegration))
			}
		}
	}
	return finishRead(ctx, res)
}

func (p OPNsense) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	user, err := credentialFromEnv(t.UsernameEnv)
	if err != nil {
		return Result{}, err
	}
	secret, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("Authorization", basicAuthHeader(user, secret))

	now := time.Now().UTC()
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Observations: map[string]string{}}
	info, infoErr := getJSON(ctx, t, "/api/core/firmware/info", header)
	if infoErr != nil {
		running, runErr := getJSON(ctx, t, "/api/core/firmware/running", header)
		if runErr != nil || singleObject(running) == nil {
			return Result{}, infoErr
		}
		res.Observations = observeInventory(running)
		res.Limitations = append(res.Limitations, "OPNsense firmware inventory was incomplete; vendor support remains unknown.")
	} else {
		if singleObject(info) == nil {
			return Result{}, fmt.Errorf("invalid firmware inventory")
		}
		res.Observations = observeInventory(info)
	}
	res.Limitations = append(res.Limitations, "Firmware version and update status do not establish vendor support without lifecycle evidence.")
	res.Limitations = append(res.Limitations, "HTTPS API reachability does not prove that plaintext management protocols are disabled.")

	if syslogRaw, err := getJSON(ctx, t, "/api/syslog/settings/get", header); err != nil {
		res.Limitations = append(res.Limitations, "OPNsense syslog settings were unavailable; remote logging remains unknown.")
	} else if remote, ok := opnsenseRemoteLogging(syslogRaw); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.logging.remote_enabled", remote, now, domain.SourceIntegration))
	}
	if unboundRaw, err := getJSON(ctx, t, "/api/unbound/settings/get", header); err != nil {
		res.Limitations = append(res.Limitations, "OPNsense Unbound settings were unavailable; open-resolver posture remains unknown.")
	} else if disabled, ok := opnsenseResolverRestricted(unboundRaw); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.dns.open_resolver_disabled", disabled, now, domain.SourceIntegration))
	}
	return finishRead(ctx, res)
}

func (p Proxmox) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("Authorization", "PVEAPIToken="+token)
	raw, err := getJSON(ctx, t, "/api2/json/version", header)
	if err != nil {
		return Result{}, err
	}
	if observeInventory(raw)["version"] == "" {
		return Result{}, fmt.Errorf("missing supported version inventory")
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: observeInventory(raw),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"Proxmox version inventory does not establish vendor support or guest isolation.", "HTTPS API reachability does not prove that plaintext management protocols are disabled."},
	}
	if fwRaw, err := getJSON(ctx, t, "/api2/json/cluster/firewall/options", header); err != nil {
		res.Limitations = append(res.Limitations, "Proxmox cluster firewall options were unavailable.")
	} else {
		if enabled, ok := proxmoxFirewallEnabled(fwRaw); ok {
			res.Observations["cluster_firewall_enabled"] = fmt.Sprintf("%t", enabled)
		}
		if policy := proxmoxFirewallPolicy(fwRaw); policy != "" {
			res.Observations["cluster_firewall_policy_in"] = policy
		}
	}
	return finishRead(ctx, res)
}

func (p PrinterHTTPS) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := authorizeTarget(t, p.SupportedClasses(), time.Now().UTC()); err != nil {
		return Result{}, err
	}
	header, err := vendorAuthHeader(t)
	if err != nil {
		return Result{}, err
	}
	raw, err := getJSON(ctx, t, "/DevMgmt/ProductConfigDyn.xml", header)
	if err != nil {
		raw, err = getJSON(ctx, t, "/DevMgmt/ProductStatusDyn.xml", header)
		if err != nil {
			return Result{}, err
		}
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: map[string]string{"response_bytes": fmt.Sprintf("%d", len(raw))},
		Evidence:     []domain.EvidenceRecord{},
		Limitations:  []string{"Printer management reachability does not establish firmware support or storage encryption.", "HTTPS API reachability does not prove that plaintext management protocols are disabled."},
	}
	if disabled, ok := printerLegacyDisabled(raw); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.printer.legacy_protocols_disabled", disabled, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "Printer protocol configuration was not present in the management document.")
	}
	return finishRead(ctx, res)
}

func (p VSphere) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("vmware-api-session-id", token)
	raw, err := getJSON(ctx, t, "/api/appliance/system/version", header)
	if err != nil {
		return Result{}, err
	}
	if observeInventory(raw)["version"] == "" {
		return Result{}, fmt.Errorf("missing supported version inventory")
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: observeInventory(raw),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"vSphere appliance inventory does not establish vendor support, MFA, or management-plane isolation.", "HTTPS API reachability does not prove that plaintext management protocols are disabled."},
	}
	if sshRaw, err := getJSON(ctx, t, "/api/appliance/access/ssh", header); err != nil {
		res.Limitations = append(res.Limitations, "vSphere SSH access state was unavailable.")
	} else if enabled, ok := vsphereAccessEnabled(sshRaw); ok {
		res.Observations["ssh_enabled"] = fmt.Sprintf("%t", enabled)
	} else {
		res.Limitations = append(res.Limitations, "vSphere SSH access response was empty or malformed; SSH state remains unknown.")
	}
	if shellRaw, err := getJSON(ctx, t, "/api/appliance/access/shell", header); err != nil {
		res.Limitations = append(res.Limitations, "vSphere shell access state was unavailable.")
	} else if enabled, ok := vsphereAccessEnabled(shellRaw); ok {
		res.Observations["shell_enabled"] = fmt.Sprintf("%t", enabled)
	} else {
		res.Limitations = append(res.Limitations, "vSphere shell access response was empty or malformed; shell state remains unknown.")
	}
	if ntpRaw, err := getJSON(ctx, t, "/api/appliance/ntp", header); err != nil {
		res.Limitations = append(res.Limitations, "vSphere NTP configuration was unavailable.")
	} else if count, ok := vsphereNTPCount(ntpRaw); ok {
		res.Observations["ntp_server_count"] = fmt.Sprintf("%d", count)
	} else {
		res.Limitations = append(res.Limitations, "vSphere NTP response was malformed; time-source count remains unknown.")
	}
	return finishRead(ctx, res)
}

func vendorAuthHeader(t Target) (http.Header, error) {
	user := ""
	if t.UsernameEnv != "" {
		var err error
		user, err = credentialFromEnv(t.UsernameEnv)
		if err != nil {
			return nil, err
		}
	}
	secret, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	if user != "" {
		header.Set("Authorization", basicAuthHeader(user, secret))
	} else {
		header.Set("Authorization", "Bearer "+secret)
	}
	return header, nil
}
