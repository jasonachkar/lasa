package deviceprovider

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
)

// The supported XML profile describes explicit booleans, directly under
// NetworkServices. Unrelated status elements and missing attributes cannot
// establish that any protocol is off.
func printerLegacyDisabled(raw []byte) (bool, bool) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	depth := 0
	root, services, inside := false, false, false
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
		switch el := tok.(type) {
		case xml.Directive:
			return false, false
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(el)) > 0 {
				return false, false
			}
		case xml.StartElement:
			depth++
			if depth > 32 {
				return false, false
			}
			switch depth {
			case 1:
				if root || el.Name.Space != "" || (el.Name.Local != "ProductConfigDyn" && el.Name.Local != "ProductStatusDyn") {
					return false, false
				}
				root = true
			case 2:
				if el.Name.Local == "NetworkServices" && el.Name.Space == "" {
					if services {
						return false, false
					}
					services, inside = true, true
				}
			case 3:
				if !inside || el.Name.Space != "" {
					continue
				}
				name := strings.ToLower(el.Name.Local)
				switch name {
				case "telnet", "ftp", "http", "snmpv1", "snmpv2c":
				case "snmpv2":
					name = "snmpv2c"
				default:
					continue
				}
				if seen[name] {
					return false, false
				}
				for _, attr := range el.Attr {
					if attr.Name.Space == "" && attr.Name.Local == "enabled" {
						on, ok := anyBool(attr.Value)
						if !ok || seen[name] {
							return false, false
						}
						enabled = enabled || on
						seen[name] = true
					}
				}
				if !seen[name] {
					return false, false
				}
			}
		case xml.EndElement:
			if depth == 2 {
				inside = false
			}
			depth--
		}
	}
	if depth != 0 || !root || !services {
		return false, false
	}
	if enabled {
		return false, true
	}
	return len(seen) == 5, len(seen) == 5
}
