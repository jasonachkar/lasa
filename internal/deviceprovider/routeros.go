package deviceprovider

import (
	"encoding/json/v2"
	"net/netip"
	"strings"
)

func mikrotikEncryptedOnly(raw []byte) (bool, bool) {
	services, ok := settingsRows(raw)
	if !ok || len(services) == 0 {
		return false, false
	}
	// All four built-in cleartext IP services must be accounted for. An
	// enabled one is sufficient evidence of a violation even in a short list.
	seen := map[string]bool{}
	weak := false
	for _, s := range services {
		name, ok := s["name"].(string)
		if !ok || name == "" {
			return false, false
		}
		switch name {
		case "telnet", "ftp", "www", "api":
		default:
			continue
		}
		disabled, valid := anyBool(s["disabled"])
		if !valid || seen[name] {
			return false, false
		}
		seen[name] = true
		weak = weak || !disabled
	}
	if weak {
		return false, true
	}
	return len(seen) == 4, len(seen) == 4
}

func mikrotikLegacySNMPDisabled(raw []byte) (bool, bool) {
	var rows []map[string]any
	if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 4096 {
		return false, false
	}
	legacy := false
	for _, row := range rows {
		read, r := anyBool(row["read-access"])
		write, w := anyBool(row["write-access"])
		if !r || !w {
			return false, false
		}
		if !read && !write {
			continue
		}
		switch row["security"] {
		case "authorized", "private":
		case "none":
			legacy = true
		default:
			return false, false
		}
	}
	return !legacy, true
}

// A remote action may be unused. Require a non-local destination and an
// enabled rule selecting account events before describing forwarding.
func mikrotikRemoteLogging(actionsRaw, rulesRaw []byte) (bool, bool) {
	actions, ok := settingsRows(actionsRaw)
	if !ok {
		return false, false
	}
	rules, ok := settingsRows(rulesRaw)
	if !ok {
		return false, false
	}
	remote := map[string]bool{}
	for _, row := range actions {
		name, _ := row["name"].(string)
		target, _ := row["target"].(string)
		if _, dup := remote[name]; dup || name == "" || target == "" {
			return false, false
		}
		remote[name] = false
		if target != "remote" {
			continue
		}
		dst, _ := row["remote"].(string)
		addr, err := netip.ParseAddr(dst)
		if err != nil || !addr.IsGlobalUnicast() {
			return false, false
		}
		remote[name] = true
	}
	enabled := false
	for _, row := range rules {
		action, _ := row["action"].(string)
		disabled, ok := anyBool(row["disabled"])
		if !ok || action == "" {
			return false, false
		}
		if disabled || !remote[action] {
			continue
		}
		topics, _ := row["topics"].(string)
		hasAccount := false
		negatedAccount := false
		for _, tok := range strings.Split(topics, ",") {
			switch strings.TrimSpace(tok) {
			case "account":
				hasAccount = true
			case "!account":
				negatedAccount = true
			}
		}
		if hasAccount && !negatedAccount {
			enabled = true
		}
	}
	return enabled, true
}
