package netsec

import (
	"sort"
	"strings"
)

// ClassificationSignal is one independent observation used to infer device type.
// MAC vendor, hostname and service hints may support inference but cannot
// independently establish a verified model or identity.
type ClassificationSignal struct {
	Kind   string // os_family, enrolled_report, gateway, hostname, mac_vendor, service, interface_role
	Value  string
	Weight int
}

// Classification is the evidence-based device type result. Confidence is
// independent of security-assessment confidence.
type Classification struct {
	Class      AssetClass
	State      ClassificationState
	Confidence string
	Reasons    []string
	Conflicts  []string
}

// ClassifyAsset combines available signals. A high-confidence router inference
// does not mean the device configuration has been assessed.
func ClassifyAsset(signals []ClassificationSignal, enrolledVerified bool) Classification {
	type vote struct {
		kind  string
		class AssetClass
	}
	independent := map[vote]int{}
	authenticated := map[AssetClass]bool{}
	for _, signal := range signals {
		class, ok := classFromSignal(signal)
		if !ok {
			continue
		}
		key := vote{signal.Kind, class}
		independent[key] = max(independent[key], min(3, max(1, signal.Weight)))
		if enrolledVerified && (signal.Kind == "enrolled_report" || signal.Kind == "provider_class") {
			authenticated[class] = true
		}
	}
	votes := map[AssetClass]int{}
	sources := map[AssetClass]int{}
	var reasons []string
	for v, weight := range independent {
		votes[v.class] += weight
		sources[v.class]++
		reasons = append(reasons, v.kind+":"+string(v.class))
	}
	sort.Strings(reasons)
	if len(votes) == 0 {
		return Classification{Class: AssetUnmanaged, State: ClassUnknown, Confidence: "none"}
	}
	if len(authenticated) == 1 {
		for class := range authenticated {
			return Classification{Class: class, State: ClassVerified, Confidence: "high", Reasons: reasons}
		}
	}
	if len(votes) > 1 {
		return Classification{Class: AssetUnmanaged, State: ClassConflicting, Confidence: "low", Reasons: reasons, Conflicts: conflictClasses(votes)}
	}
	for class, score := range votes {
		if sources[class] >= 2 && score >= 3 {
			return Classification{Class: class, State: ClassHighConfidence, Confidence: "high", Reasons: reasons}
		}
		return Classification{Class: class, State: ClassLowConfidence, Confidence: "low", Reasons: reasons}
	}
	return Classification{Class: AssetUnmanaged, State: ClassUnknown, Confidence: "none"}
}

func classFromSignal(s ClassificationSignal) (AssetClass, bool) {
	v := strings.ToLower(strings.TrimSpace(s.Value))
	switch s.Kind {
	case "provider_class", "enrolled_report", "os_family":
		typ := AssetClass(strings.ReplaceAll(v, " ", "_"))
		if typ == "darwin_workstation" {
			typ = AssetMacOSWorkstation
		}
		if s.Kind == "provider_class" {
			for _, c := range AllAssetClasses {
				if typ == c && c != AssetUnmanaged {
					return typ, true
				}
			}
		}
		switch typ {
		case AssetLinuxServer, AssetLinuxWorkstation, AssetWindowsServer, AssetWindowsWorkstation, AssetMacOSWorkstation:
			return typ, true
		}
	case "gateway", "interface_role":
		switch v {
		case "access_point", "wireless_ap":
			return AssetWirelessAP, true
		case "virtual_machine":
			return AssetVirtualMachine, true
		case "iot":
			return AssetIoTDevice, true
		case "hypervisor":
			return AssetHypervisor, true
		case "network_storage":
			return AssetNetworkStorage, true
		}
		if strings.Contains(v, "firewall") {
			return AssetFirewall, true
		}
		if strings.Contains(v, "gateway") || strings.Contains(v, "router") {
			return AssetRouter, true
		}
		if strings.Contains(v, "bridge") || strings.Contains(v, "switch") {
			return AssetNetworkSwitch, true
		}
		if strings.Contains(v, "container") {
			return AssetContainerHost, true
		}
	case "hostname":
		switch {
		case strings.Contains(v, "printer") || hasHostLabelPrefix(v, "prn"):
			return AssetPrinter, true
		case hasHostLabelPrefix(v, "nas") || strings.Contains(v, "synology") || strings.Contains(v, "qnap"):
			return AssetNAS, true
		case strings.Contains(v, "camera") || strings.Contains(v, "nvr") || hasHostLabelPrefix(v, "cam"):
			return AssetSecurityCamera, true
		case strings.Contains(v, "iphone") || strings.Contains(v, "android") || strings.Contains(v, "pixel"):
			return AssetMobileDevice, true
		case hasHostLabelPrefix(v, "ap") || strings.Contains(v, "unifi") || strings.Contains(v, "access-point") || strings.Contains(v, "accesspoint"):
			return AssetWirelessAP, true
		case strings.Contains(v, "firewall") || strings.Contains(v, "opnsense") || strings.Contains(v, "pfsense"):
			return AssetFirewall, true
		case strings.Contains(v, "esxi") || strings.Contains(v, "proxmox") || strings.Contains(v, "hyperv"):
			return AssetHypervisor, true
		}
	case "mac_vendor":
		switch {
		case strings.Contains(v, "apple"):
			return AssetMacOSWorkstation, true
		case strings.Contains(v, "cisco") || strings.Contains(v, "juniper") || strings.Contains(v, "mikrotik"):
			return AssetRouter, true
		case strings.Contains(v, "hp") && strings.Contains(v, "print"):
			return AssetPrinter, true
		case strings.Contains(v, "synology") || strings.Contains(v, "qnap"):
			return AssetNAS, true
		case strings.Contains(v, "vmware"):
			return AssetVirtualMachine, true
		case strings.Contains(v, "hikvision") || strings.Contains(v, "dahua"):
			return AssetSecurityCamera, true
		}
	case "service":
		switch {
		case v == "ipp" || v == "printer" || v == "9100":
			return AssetPrinter, true
		case v == "iscsi":
			return AssetNetworkStorage, true
		case v == "mqtt" || v == "coap":
			return AssetIoTDevice, true
		case v == "smb" || v == "nfs":
			return AssetNAS, true
		case v == "rtsp" || v == "onvif":
			return AssetSecurityCamera, true
		}
	}
	return "", false
}

func hasHostLabelPrefix(host, prefix string) bool {
	tokens := strings.FieldsFunc(host, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	for _, tok := range tokens {
		rest, ok := strings.CutPrefix(tok, prefix)
		if !ok {
			continue
		}
		allDigits := true
		for i := 0; i < len(rest); i++ {
			if rest[i] < '0' || rest[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

func conflictClasses(votes map[AssetClass]int) []string {
	var out []string
	for class := range votes {
		out = append(out, string(class))
	}
	sort.Strings(out)
	return out
}
