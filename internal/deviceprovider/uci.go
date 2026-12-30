package deviceprovider

import (
	"bufio"
	"bytes"
	"strings"
)

// readUCISecurity reads the simple, line-oriented UCI export subset only.
// It never evaluates commands or copies arbitrary option values into a result.
// Client isolation alone cannot establish a guest network's LAN boundary.
func readUCISecurity(raw []byte) (wireless *bool, telnet bool) {
	var section string
	var invalid, unknown, seen, weak bool
	options := map[string]string{}
	finish := func() {
		if section == "telnet" {
			if enabled, ok := anyBool(options["enable"]); !invalid && ok && enabled {
				telnet = true
			}
			return
		}
		if section != "wifi-iface" {
			return
		}
		if invalid {
			unknown = true
			return
		}
		if raw, exists := options["disabled"]; exists {
			disabled, ok := anyBool(raw)
			if !ok {
				unknown = true
				return
			}
			if disabled {
				return
			}
		}
		switch options["mode"] {
		case "sta", "mesh", "adhoc", "monitor", "wds":
			return
		case "ap", "":
		default:
			unknown = true
			return
		}
		seen = true
		switch options["encryption"] {
		case "sae", "sae+ccmp", "wpa2", "wpa2+ccmp", "wpa3", "wpa3+ccmp", "wpa3-mixed":
		case "none", "psk", "psk2", "sae-mixed", "psk-mixed", "wep", "wep-open", "wep-shared", "psk2+ccmp", "psk2+tkip", "wpa2+tkip", "wpa", "mixed-psk":
			weak = true
		default:
			unknown = true
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 16384)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if bytes.IndexByte(line, 0) >= 0 || line[len(line)-1] == '\\' {
			return nil, false
		}
		fields := bytes.Fields(line)
		switch string(fields[0]) {
		case "config", "package":
			finish()
			clear(options)
			section = ""
			invalid = false
			if len(fields) < 2 {
				return nil, false
			}
			if string(fields[0]) == "config" {
				sec := string(fields[1])
				if len(sec) >= 2 && (sec[0] == '\'' || sec[0] == '"') && sec[len(sec)-1] == sec[0] {
					sec = sec[1 : len(sec)-1]
				}
				section = sec
			}
		case "option":
			if section != "wifi-iface" && section != "telnet" {
				continue
			}
			if len(fields) < 2 {
				invalid = true
				continue
			}
			switch string(fields[1]) {
			case "mode", "encryption", "disabled", "enable":
			default:
				continue
			}
			key := string(fields[1])
			if _, dup := options[key]; dup || len(fields) < 3 || len(fields) > 3 && fields[3][0] != '#' || len(fields[2]) > 64 {
				invalid = true
				continue
			}
			value := string(fields[2])
			if strings.HasPrefix(value, "'") || strings.HasPrefix(value, "\"") {
				if len(value) < 2 || value[len(value)-1] != value[0] {
					invalid = true
					continue
				}
				value = value[1 : len(value)-1]
			}
			if value == "" {
				invalid = true
				continue
			}
			options[key] = value
		case "list":
		default:
			return nil, false
		}
	}
	if scanner.Err() != nil {
		return nil, false
	}
	finish()
	if !seen || unknown && !weak {
		return nil, telnet
	}
	return new(!weak), telnet
}
