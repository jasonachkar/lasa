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
