package deviceprovider

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func (p MikroTik) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	header, err := vendorAuthHeader(t)
	if err != nil {
		return Result{}, err
	}
	raw, err := getJSON(ctx, t, "/rest/system/resource", header)
	if err != nil {
		return Result{}, err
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

	if services, err := getJSON(ctx, t, "/rest/ip/service", header); err != nil {
		res.Limitations = append(res.Limitations, "RouterOS service inventory was unavailable; encrypted management remains unknown.")
	} else if encrypted, ok := mikrotikEncryptedOnly(services); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", encrypted, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "RouterOS service inventory was malformed; encrypted management remains unknown.")
	}

	communities, commErr := getJSON(ctx, t, "/rest/snmp/community", header)
	if commErr != nil {
		res.Limitations = append(res.Limitations, "RouterOS SNMP community inventory was unavailable; legacy SNMP remains unknown.")
	} else if disabled, ok := mikrotikLegacySNMPDisabled(communities); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.snmp.legacy_disabled", disabled, now, domain.SourceIntegration))
	}
	if snmpRaw, err := getJSON(ctx, t, "/rest/snmp", header); err == nil {
		_ = snmpRaw // never retain community strings from SNMP settings
	}

	if dnsRaw, err := getJSON(ctx, t, "/rest/ip/dns", header); err != nil {
		res.Limitations = append(res.Limitations, "RouterOS DNS settings were unavailable; open-resolver posture remains unknown.")
	} else if disabled, ok := jsonBoolField(dnsRaw, "allow-remote-requests"); ok && !disabled {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.dns.open_resolver_disabled", true, now, domain.SourceIntegration))
	} else if ok && disabled {
		res.Limitations = append(res.Limitations, "RouterOS allows remote DNS requests; interface exposure was not independently verified.")
	}

	if logRaw, err := getJSON(ctx, t, "/rest/system/logging/action", header); err != nil {
		res.Limitations = append(res.Limitations, "RouterOS logging actions were unavailable; remote logging remains unknown.")
	} else if remote, ok := mikrotikRemoteLogging(logRaw); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.logging.remote_enabled", remote, now, domain.SourceIntegration))
	}
	return res, nil
}

func (p OPNsense) Collect(ctx context.Context, t Target) (Result, error) {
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
		statusRaw, statusErr := getJSON(ctx, t, "/api/core/firmware/status", header)
		if statusErr != nil {
			running, runErr := getJSON(ctx, t, "/api/core/firmware/running", header)
			if runErr != nil {
				return Result{}, infoErr
			}
			res.Observations = observeInventory(running)
		} else {
			res.Observations = observeInventory(statusRaw)
		}
		res.Limitations = append(res.Limitations, "OPNsense firmware inventory was incomplete; vendor support remains unknown.")
	} else {
		res.Observations = observeOPNsenseFirmware(info)
	}
	res.Limitations = append(res.Limitations, "Firmware version and update status do not establish vendor support without lifecycle evidence.")
	res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", strings.HasPrefix(t.Origin, "https://"), now, domain.SourceIntegration))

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
	return res, nil
}

func (p Proxmox) Collect(ctx context.Context, t Target) (Result, error) {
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
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: observeInventory(raw),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", true, now, domain.SourceIntegration),
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"Proxmox version inventory does not establish vendor support or guest isolation."},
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
	return res, nil
}

func (p PrinterHTTPS) Collect(ctx context.Context, t Target) (Result, error) {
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
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", strings.HasPrefix(t.Origin, "https://"), now, domain.SourceIntegration),
		},
		Limitations: []string{"Printer management reachability does not establish firmware support or storage encryption."},
	}
	if disabled, ok := printerLegacyDisabled(raw); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.printer.legacy_protocols_disabled", disabled, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "Printer protocol configuration was not present in the management document.")
	}
	return res, nil
}

func (p UniFi) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("X-API-KEY", token)

	prefix, sitesRaw, err := unifiGET(ctx, t, header, "/sites")
	if err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: map[string]string{},
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", true, now, domain.SourceIntegration),
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"UniFi inventory remains unverified until an independent receipt is checked. Firmware version strings do not establish vendor support."},
	}

	sites := unifiDataObjects(sitesRaw)
	if len(sites) == 0 {
		res.Limitations = append(res.Limitations, "UniFi site inventory contained no readable sites; wireless and guest isolation remain unknown.")
		return res, nil
	}
	if len(sites) > maxUniFiSites {
		sites = sites[:maxUniFiSites]
		res.Limitations = append(res.Limitations, "UniFi site inventory was truncated to the provider budget.")
	}
	res.Observations["site_count"] = fmt.Sprintf("%d", len(sites))

	var broadcasts []map[string]any
	networkIsolation := map[string]bool{}
	networkIsolationKnown := map[string]bool{}
	deviceCount := 0
	for _, site := range sites {
		siteID := strings.TrimSpace(fmt.Sprint(site["id"]))
		if !unifiUUID(siteID) {
			res.Limitations = append(res.Limitations, "A UniFi site identifier was malformed and was skipped.")
			continue
		}
		if raw, err := getJSON(ctx, t, prefix+"/sites/"+siteID+"/wifi/broadcasts?limit=32", header); err != nil {
			res.Limitations = append(res.Limitations, "UniFi WiFi broadcast inventory was unavailable; wireless posture remains unknown.")
		} else {
			items := unifiDataObjects(raw)
			if len(items) > maxUniFiItems {
				items = items[:maxUniFiItems]
				res.Limitations = append(res.Limitations, "UniFi WiFi broadcast inventory was truncated to the provider budget.")
			}
			for _, item := range items {
				id := strings.TrimSpace(fmt.Sprint(item["id"]))
				if unifiUUID(id) {
					if detail, err := getJSON(ctx, t, prefix+"/sites/"+siteID+"/wifi/broadcasts/"+id, header); err == nil {
						if obj := unifiObject(detail); obj != nil {
							item = mergeUniFiBroadcast(item, obj)
						}
					}
				}
				broadcasts = append(broadcasts, item)
			}
		}
		if raw, err := getJSON(ctx, t, prefix+"/sites/"+siteID+"/networks?limit=32", header); err != nil {
			res.Limitations = append(res.Limitations, "UniFi network inventory was unavailable; guest LAN isolation remains unknown.")
		} else {
			items := unifiDataObjects(raw)
			if len(items) > maxUniFiItems {
				items = items[:maxUniFiItems]
			}
			for _, item := range items {
				id := strings.TrimSpace(fmt.Sprint(item["id"]))
				if !unifiUUID(id) {
					continue
				}
				if isolated, ok := anyBool(item["isolationEnabled"]); ok {
					networkIsolation[id] = isolated
					networkIsolationKnown[id] = true
					continue
				}
				detail, err := getJSON(ctx, t, prefix+"/sites/"+siteID+"/networks/"+id, header)
				if err != nil {
					continue
				}
				if obj := unifiObject(detail); obj != nil {
					if isolated, ok := anyBool(obj["isolationEnabled"]); ok {
						networkIsolation[id] = isolated
						networkIsolationKnown[id] = true
					}
				}
			}
		}
		if raw, err := getJSON(ctx, t, prefix+"/sites/"+siteID+"/devices?limit=32", header); err == nil {
			deviceCount += len(unifiDataObjects(raw))
		}
	}
	if deviceCount > 0 {
		res.Observations["device_count"] = fmt.Sprintf("%d", deviceCount)
	}
	res.Observations["broadcast_count"] = fmt.Sprintf("%d", len(broadcasts))

	if strong, ok := unifiStrongWireless(broadcasts); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.wifi.strong_security", strong, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "UniFi WiFi security configuration was incomplete; wireless strength remains unknown.")
	}
	if isolated, ok := unifiGuestIsolated(broadcasts, networkIsolation, networkIsolationKnown); ok {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.guest.isolated", isolated, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "UniFi guest isolation evidence was incomplete; guest isolation remains unknown.")
	}
	return res, nil
}

func (p VSphere) Collect(ctx context.Context, t Target) (Result, error) {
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
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: observeInventory(raw),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", true, now, domain.SourceIntegration),
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
		Limitations: []string{"vSphere appliance inventory does not establish vendor support, MFA, or management-plane isolation."},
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
	return res, nil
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

func mikrotikEncryptedOnly(raw []byte) (bool, bool) {
	var services []map[string]any
	if json.Unmarshal(raw, &services) != nil || len(services) == 0 {
		return false, false
	}
	plaintext := map[string]bool{"telnet": true, "ftp": true, "www": true, "api": true}
	saw := false
	for _, svc := range services {
		name := strings.ToLower(strings.TrimSpace(fmt.Sprint(svc["name"])))
		if name == "" || name == "<nil>" {
			continue
		}
		saw = true
		if !plaintext[name] {
			continue
		}
		disabled, ok := anyBool(svc["disabled"])
		if !ok || !disabled {
			return false, true
		}
	}
	return saw, saw
}

func mikrotikLegacySNMPDisabled(raw []byte) (bool, bool) {
	var communities []map[string]any
	if json.Unmarshal(raw, &communities) != nil {
		return false, false
	}
	return len(communities) == 0, true
}

func mikrotikRemoteLogging(raw []byte) (bool, bool) {
	var actions []map[string]any
	if json.Unmarshal(raw, &actions) != nil {
		return false, false
	}
	for _, action := range actions {
		target := strings.ToLower(strings.TrimSpace(fmt.Sprint(action["target"])))
		if target == "remote" {
			return true, true
		}
	}
	return false, true
}

func jsonBoolField(raw []byte, key string) (bool, bool) {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return false, false
	}
	return anyBool(obj[key])
}

func anyBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "yes", "1":
			return true, true
		case "false", "no", "0":
			return false, true
		}
	case float64:
		return x != 0, true
	}
	return false, false
}

func observeOPNsenseFirmware(raw []byte) map[string]string {
	out := observeInventory(raw)
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return out
	}
	if product, ok := payload["product"].(map[string]any); ok {
		if v, ok := product["product_version"]; ok {
			out["product_version"] = fmt.Sprint(v)
		}
	}
	return out
}

func opnsenseRemoteLogging(raw []byte) (bool, bool) {
	var payload any
	if json.Unmarshal(raw, &payload) != nil {
		return false, false
	}
	found, enabled := false, false
	walkJSON(payload, func(m map[string]any) {
		host := strings.TrimSpace(fmt.Sprint(firstPresent(m, "hostname", "host", "server")))
		if host == "" || host == "<nil>" {
			return
		}
		found = true
		if en, ok := anyBool(firstPresent(m, "enabled", "enable")); !ok || en {
			enabled = true
		}
	})
	if !found {
		return false, true
	}
	return enabled, true
}

func opnsenseResolverRestricted(raw []byte) (bool, bool) {
	var payload any
	if json.Unmarshal(raw, &payload) != nil {
		return false, false
	}
	restricted := false
	open := false
	walkJSON(payload, func(m map[string]any) {
		networks := strings.TrimSpace(fmt.Sprint(firstPresent(m, "networks", "network")))
		if networks == "" || networks == "<nil>" {
			return
		}
		action := strings.ToLower(strings.TrimSpace(fmt.Sprint(m["action"])))
		if action != "" && action != "allow" && action != "<nil>" {
			return
		}
		for _, part := range strings.Split(networks, ",") {
			part = strings.TrimSpace(part)
			if part == "0.0.0.0/0" || part == "::/0" {
				open = true
				continue
			}
			if part != "" {
				restricted = true
			}
		}
	})
	if open {
		return false, true
	}
	if restricted {
		return true, true
	}
	return false, false
}

func proxmoxFirewallEnabled(raw []byte) (bool, bool) {
	data := proxmoxData(raw)
	if data == nil {
		return false, false
	}
	return anyBool(data["enable"])
}

func proxmoxFirewallPolicy(raw []byte) string {
	data := proxmoxData(raw)
	if data == nil {
		return ""
	}
	v := strings.TrimSpace(fmt.Sprint(data["policy_in"]))
	if v == "<nil>" {
		return ""
	}
	return v
}

func proxmoxData(raw []byte) map[string]any {
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return nil
	}
	if data, ok := payload["data"].(map[string]any); ok {
		return data
	}
	return payload
}

func printerLegacyDisabled(raw []byte) (bool, bool) {
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	seen := map[string]bool{}
	enabled := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, false
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		name := strings.ToLower(start.Name.Local)
		switch name {
		case "telnet", "ftp", "http", "snmp", "snmpv1", "snmpv2":
			seen[name] = true
			for _, attr := range start.Attr {
				if strings.EqualFold(attr.Name.Local, "enabled") {
					if on, ok := anyBool(attr.Value); ok && on {
						enabled = true
					}
				}
			}
		}
	}
	if len(seen) == 0 {
		return false, false
	}
	return !enabled, true
}

const (
	maxUniFiSites = 8
	maxUniFiItems = 32
)

func unifiGET(ctx context.Context, t Target, header http.Header, suffix string) (string, []byte, error) {
	var firstErr error
	for _, prefix := range []string{"/proxy/network/integration/v1", "/v1"} {
		raw, err := getJSON(ctx, t, prefix+suffix, header)
		if err == nil {
			return prefix, raw, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", nil, firstErr
}

func unifiDataObjects(raw []byte) []map[string]any {
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return nil
	}
	data, ok := payload["data"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(data))
	for _, item := range data {
		if obj, ok := item.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

func unifiObject(raw []byte) map[string]any {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return obj
}

func mergeUniFiBroadcast(overview, detail map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range overview {
		out[k] = v
	}
	for k, v := range detail {
		out[k] = v
	}
	return out
}

func unifiUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

func unifiSecurityType(item map[string]any) string {
	sec, _ := item["securityConfiguration"].(map[string]any)
	if sec == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(fmt.Sprint(sec["type"])))
}

func unifiStrongWireless(broadcasts []map[string]any) (bool, bool) {
	saw := false
	unknown := false
	for _, item := range broadcasts {
		enabled, ok := anyBool(item["enabled"])
		if ok && !enabled {
			continue
		}
		saw = true
		switch unifiSecurityType(item) {
		case "WPA3_PERSONAL", "WPA3_ENTERPRISE", "WPA2_ENTERPRISE", "WPA2_WPA3_ENTERPRISE":
		case "OPEN", "WPA2_PERSONAL", "WPA2_WPA3_PERSONAL":
			return false, true
		default:
			unknown = true
		}
	}
	if !saw {
		return false, false
	}
	if unknown {
		return false, false
	}
	return true, true
}

func unifiGuestBroadcast(item map[string]any) bool {
	return item["hotspotConfiguration"] != nil
}

func unifiGuestIsolated(broadcasts []map[string]any, networkIsolation, networkKnown map[string]bool) (bool, bool) {
	sawGuest := false
	unknown := false
	for _, item := range broadcasts {
		enabled, ok := anyBool(item["enabled"])
		if ok && !enabled {
			continue
		}
		if !unifiGuestBroadcast(item) {
			continue
		}
		sawGuest = true
		clientIsolated, clientOK := anyBool(item["clientIsolationEnabled"])
		if !clientOK || !clientIsolated {
			if clientOK && !clientIsolated {
				return false, true
			}
			unknown = true
			continue
		}
		netID := unifiNetworkID(item)
		if netID == "" || !networkKnown[netID] {
			unknown = true
			continue
		}
		if !networkIsolation[netID] {
			return false, true
		}
	}
	if !sawGuest {
		return false, false
	}
	if unknown {
		return false, false
	}
	return true, true
}

func unifiNetworkID(item map[string]any) string {
	network, _ := item["network"].(map[string]any)
	if network == nil {
		return ""
	}
	id := strings.TrimSpace(fmt.Sprint(network["networkId"]))
	if !unifiUUID(id) {
		return ""
	}
	return id
}

func vsphereAccessEnabled(raw []byte) (bool, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return false, false
	}
	if v, ok := anyBool(text); ok {
		return v, true
	}
	var flag bool
	if json.Unmarshal(raw, &flag) == nil {
		return flag, true
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return false, false
	}
	return anyBool(obj["enabled"])
}

func vsphereNTPCount(raw []byte) (int, bool) {
	var servers []any
	if json.Unmarshal(raw, &servers) != nil {
		return 0, false
	}
	return len(servers), true
}

func walkJSON(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, child := range x {
			walkJSON(child, fn)
		}
	case []any:
		for _, child := range x {
			walkJSON(child, fn)
		}
	}
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			return v
		}
	}
	return nil
}
