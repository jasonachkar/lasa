package deviceprovider

import (
	"encoding/json/v2"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var inventoryVersion = regexp.MustCompile(`^[0-9]{1,5}(?:\.[0-9]{1,6}){1,4}(?:[-_][0-9]{1,6})?(?: \((?:stable|long-term|testing|development)\))?$`)

// Ignore arbitrary labels, model names, addresses and unknown fields. Only
// return bounded release numbers. These do not establish lifecycle support.
func observeInventory(raw []byte) map[string]string {
	out := map[string]string{}
	payload := singleObject(raw)
	if payload == nil {
		if len(raw) > 0 {
			out["response_bytes"] = strconv.Itoa(len(raw))
		}
		return out
	}
	version := func(obj map[string]any, key string) {
		v, _ := obj[key].(string)
		if inventoryVersion.MatchString(v) {
			out[key] = v
		}
	}
	version(payload, "version")
	version(payload, "product_version")
	if data, ok := payload["data"].(map[string]any); ok {
		version(data, "version")
	}
	if product, ok := payload["product"].(map[string]any); ok {
		version(product, "product_version")
	}
	return out
}

func singleObject(raw []byte) map[string]any {
	var v any
	if len(raw) > maxProviderBytes || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	// RouterOS REST print can wrap a single settings object in an array.
	if list, ok := v.([]any); ok {
		if len(list) != 1 {
			return nil
		}
		v = list[0]
	}
	m, _ := v.(map[string]any)
	if len(m) == 0 || m["error"] != nil || m["errors"] != nil {
		return nil
	}
	return m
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
		if x == 0 || x == 1 {
			return x == 1, true
		}
	}
	return false, false
}

func jsonBoolField(raw []byte, key string) (bool, bool) { return anyBool(singleObject(raw)[key]) }

// OPNsense returns collections as lists or as objects keyed by record IDs.
// Restrict each read to the documented resource path.
func settingsRows(raw []byte, keys ...string) ([]map[string]any, bool) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil, false
	}
	for _, key := range keys {
		obj, ok := v.(map[string]any)
		if !ok || obj["error"] != nil {
			return nil, false
		}
		v = obj[key]
	}
	var result []map[string]any
	add := func(v any) bool {
		m, ok := v.(map[string]any)
		if !ok || len(result) >= 4096 {
			return false
		}
		result = append(result, m)
		return true
	}
	switch list := v.(type) {
	case []any:
		for _, m := range list {
			if !add(m) {
				return nil, false
			}
		}
	case map[string]any:
		for _, m := range list {
			if !add(m) {
				return nil, false
			}
		}
	default:
		return nil, false
	}
	return result, true
}

func opnsenseRemoteLogging(raw []byte) (bool, bool) {
	dests, ok := settingsRows(raw, "syslog", "destinations", "destination")
	if !ok {
		return false, false
	}
	remote := false
	for _, m := range dests {
		en, valid := anyBool(m["enabled"])
		if !valid {
			return false, false
		}
		if !en {
			continue
		}
		host, _ := m["hostname"].(string)
		if host == "" || strings.ContainsAny(host, " \r\n\t/:@") || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
			return false, false
		}
		if ip, err := netip.ParseAddr(host); err == nil && !ip.Unmap().IsGlobalUnicast() {
			return false, false
		}
		remote = true
	}
	return remote, true
}

// This describes the supplied explicit ACL rules only. It does not establish
// public reachability, the effect of automatic ACLs or effective firewall policy.
func opnsenseResolverRestricted(raw []byte) (bool, bool) {
	rules, ok := settingsRows(raw, "unbound", "acls", "acl")
	if !ok {
		return false, false
	}
	found, open := false, false
	for _, r := range rules {
		enabled, ok := anyBool(r["enabled"])
		if !ok {
			return false, false
		}
		if !enabled {
			continue
		}
		action, _ := r["action"].(string)
		switch action {
		case "allow", "allow_snoop":
		case "deny", "refuse":
			continue
		default:
			return false, false
		}
		networks, _ := r["networks"].(string)
		for _, raw := range strings.Split(networks, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || prefix != prefix.Masked() {
				return false, false
			}
			found = true
			if prefix.Bits() == 0 {
				open = true
				continue
			}
			addr := prefix.Addr()
			if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
				return false, false
			}
			if addr.Is6() && prefix.Bits() < 7 || addr.Is4() && prefix.Bits() < 8 {
				return false, false
			}
		}
	}
	return !open && found, found
}

func proxmoxData(raw []byte) map[string]any {
	data, _ := singleObject(raw)["data"].(map[string]any)
	return data
}

func proxmoxFirewallEnabled(raw []byte) (bool, bool) { return anyBool(proxmoxData(raw)["enable"]) }
func proxmoxFirewallPolicy(raw []byte) string {
	v, _ := proxmoxData(raw)["policy_in"].(string)
	switch v {
	case "DROP", "REJECT", "ACCEPT":
		return v
	}
	return ""
}

func vsphereAccessEnabled(raw []byte) (bool, bool) {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false, false
	}
	if obj, ok := value.(map[string]any); ok {
		value = obj["enabled"]
	}
	b, ok := value.(bool)
	return b, ok
}

func vsphereNTPCount(raw []byte) (int, bool) {
	var servers []string
	if json.Unmarshal(raw, &servers) != nil || servers == nil || len(servers) > 256 {
		return 0, false
	}
	for _, s := range servers {
		if s == "" || len(s) > 253 || strings.ContainsAny(s, " \r\n\t/@") {
			return 0, false
		}
	}
	return len(servers), true
}
