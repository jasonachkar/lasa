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
	votes := map[AssetClass]int{}
	var reasons []string
	hostnameOnly := true
	macOnly := true
	for _, s := range signals {
		class, ok := classFromSignal(s)
		if !ok {
			continue
		}
		weight := s.Weight
		if weight <= 0 {
			weight = 1
		}
		votes[class] += weight
		reasons = append(reasons, s.Kind+":"+s.Value)
		if s.Kind != "hostname" {
			hostnameOnly = false
		}
		if s.Kind != "mac_vendor" {
			macOnly = false
		}
	}
	if enrolledVerified {
		if class, ok := votesFromOS(signals); ok {
			return Classification{Class: class, State: ClassVerified, Confidence: "high", Reasons: append(reasons, "enrolled_lasa_report")}
		}
	}
	if len(votes) == 0 {
		return Classification{Class: AssetUnmanaged, State: ClassUnknown, Confidence: "none", Reasons: reasons}
	}
	classes := make([]AssetClass, 0, len(votes))
	for class := range votes {
		classes = append(classes, class)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })
	var best AssetClass
	bestScore, second := 0, 0
	for _, class := range classes {
		score := votes[class]
		if score > bestScore {
			second = bestScore
			best, bestScore = class, score
		} else if score > second {
			second = score
		}
	}
	if second > 0 && bestScore-second <= 1 && len(votes) > 1 {
		return Classification{Class: best, State: ClassConflicting, Confidence: "low", Reasons: reasons, Conflicts: conflictClasses(votes)}
	}
	if hostnameOnly || macOnly {
		return Classification{Class: best, State: ClassLowConfidence, Confidence: "low", Reasons: reasons}
	}
	if bestScore >= 3 && len(votes) == 1 {
		return Classification{Class: best, State: ClassHighConfidence, Confidence: "high", Reasons: reasons}
	}
	return Classification{Class: best, State: ClassLowConfidence, Confidence: "medium", Reasons: reasons}
}

func votesFromOS(signals []ClassificationSignal) (AssetClass, bool) {
	for _, s := range signals {
		if s.Kind == "os_family" || s.Kind == "enrolled_report" {
			if class, ok := classFromSignal(s); ok {
				return class, true
			}
		}
	}
	return "", false
}

func classFromSignal(s ClassificationSignal) (AssetClass, bool) {
	v := strings.ToLower(strings.TrimSpace(s.Value))
	switch s.Kind {
	case "os_family", "enrolled_report":
		switch {
		case strings.Contains(v, "darwin") || strings.Contains(v, "macos"):
			return AssetMacOSWorkstation, true
		case strings.Contains(v, "windows") && strings.Contains(v, "server"):
			return AssetWindowsServer, true
		case strings.Contains(v, "windows"):
			return AssetWindowsWorkstation, true
		case strings.Contains(v, "linux") && strings.Contains(v, "workstation"):
			return AssetLinuxWorkstation, true
		case strings.Contains(v, "linux"):
			return AssetLinuxServer, true
		}
	case "gateway", "interface_role":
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
		case strings.Contains(v, "printer") || strings.Contains(v, "prn"):
			return AssetPrinter, true
		case strings.Contains(v, "nas") || strings.Contains(v, "synology") || strings.Contains(v, "qnap"):
			return AssetNAS, true
		case strings.Contains(v, "camera") || strings.Contains(v, "nvr") || strings.Contains(v, "cam-"):
			return AssetSecurityCamera, true
		case strings.Contains(v, "iphone") || strings.Contains(v, "android") || strings.Contains(v, "pixel"):
			return AssetMobileDevice, true
		case strings.Contains(v, "ap-") || strings.Contains(v, "unifi") || strings.Contains(v, "access"):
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
		case strings.Contains(v, "vmware") || strings.Contains(v, "proxmox"):
			return AssetHypervisor, true
		case strings.Contains(v, "hikvision") || strings.Contains(v, "dahua"):
			return AssetSecurityCamera, true
		}
	case "service":
		switch {
		case v == "ipp" || v == "printer" || v == "9100":
			return AssetPrinter, true
		case v == "smb" || v == "nfs" || v == "iscsi":
			return AssetNAS, true
		case v == "rtsp" || v == "onvif":
			return AssetSecurityCamera, true
		}
	}
	return "", false
}

func conflictClasses(votes map[AssetClass]int) []string {
	var out []string
	for class := range votes {
		out = append(out, string(class))
	}
	sort.Strings(out)
	return out
}
