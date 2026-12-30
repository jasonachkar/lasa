package controlspec

// Verified Apple-documented macOS defaults (applied only when OSProductVersion >= 13
// and the preference is positively absent across plists and CFPreferences).
// Insecure defaults intentionally evaluate to FAIL rather than false PASS.
const (
	appleLoginWindowDoc = "https://developer.apple.com/documentation/devicemanagement/loginwindow"
	appleSoftwareUpdDoc = "https://developer.apple.com/documentation/devicemanagement/softwareupdate"
	appleDeployDoc      = "https://support.apple.com/guide/deployment/welcome/web"
	appleSafariDoc      = "https://support.apple.com/guide/safari/welcome/mac"
	appleLoggingDoc     = "https://support.apple.com/guide/mac-help/use-console-on-mac-mchlp1085/mac"
)

func init() {
	for id, d := range map[string]Default{
		// com.apple.SoftwareUpdate & App Store
		"LASA-MACOS-V4-UPD-0072": {Value: "true", Source: appleSoftwareUpdDoc},
		"LASA-MACOS-V4-UPD-0073": {Value: "true", Source: appleSoftwareUpdDoc},
		"LASA-MACOS-V4-UPD-0075": {Value: "true", Source: appleSoftwareUpdDoc},
		"LASA-MACOS-V4-UPD-0076": {Value: "true", Source: appleSoftwareUpdDoc},
		"LASA-MACOS-V4-APP-0079": {Value: "true", Source: appleSoftwareUpdDoc},

		// com.apple.loginwindow (defaults documented by Apple MDM LoginWindow payload)
		"LASA-MACOS-V4-ACCT-0086": {Value: "false", Source: appleLoginWindowDoc},
		"LASA-MACOS-V4-ACCT-0087": {Value: "false", Source: appleLoginWindowDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-ACCT-0088": {Value: "false", Source: appleLoginWindowDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-ACCT-0091": {Value: "false", Source: appleLoginWindowDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-ACCT-0092": {Value: "false", Source: appleLoginWindowDoc},
		"LASA-MACOS-V4-ACCT-0093": {Value: "false", Source: appleLoginWindowDoc},
		"LASA-MACOS-V4-ACCT-0094": {Value: "false", Source: appleLoginWindowDoc},
		"LASA-MACOS-V4-ACCT-0096": {Value: "false", Source: appleLoginWindowDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-ACCT-0097": {Value: "false", Source: appleLoginWindowDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-ACCT-0098": {Value: "true", Source: appleLoginWindowDoc},  // insecure default -> FAIL

		// Privacy, Sharing, Logging, Networking
		"LASA-MACOS-V4-PRIV-0099": {Value: "false", Source: appleDeployDoc},
		"LASA-MACOS-V4-PRIV-0100": {Value: "false", Source: appleDeployDoc},
		"LASA-MACOS-V4-NET-0103":  {Value: "false", Source: appleDeployDoc},
		"LASA-MACOS-V4-NET-0107":  {Value: "false", Source: appleDeployDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-NET-0110":  {Value: "Contacts Only", Source: appleDeployDoc},
		"LASA-MACOS-V4-LOG-0117":  {Value: "crashreport", Source: appleDeployDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-LOG-0118":  {Value: "false", Source: appleLoggingDoc},

		// Safari defaults
		"LASA-MACOS-V4-BRW-0236": {Value: "true", Source: appleSafariDoc},
		"LASA-MACOS-V4-BRW-0240": {Value: "false", Source: appleSafariDoc}, // insecure default -> FAIL
		"LASA-MACOS-V4-BRW-0241": {Value: "false", Source: appleSafariDoc},
		"LASA-MACOS-V4-BRW-0242": {Value: "true", Source: appleSafariDoc},  // insecure default -> FAIL
		"LASA-MACOS-V4-BRW-0243": {Value: "true", Source: appleSafariDoc},  // insecure default -> FAIL
		"LASA-MACOS-V4-BRW-0244": {Value: "true", Source: appleSafariDoc},  // insecure default -> FAIL
		"LASA-MACOS-V4-BRW-0245": {Value: "false", Source: appleSafariDoc}, // insecure default -> FAIL
	} {
		Defaults[id] = d
	}
}
