package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

// ExportArtifact holds a review-only, idempotent OS hardening draft generated
// strictly offline from failing controls in a saved snapshot.
// SECURITY INVARIANT: ExportConfig NEVER writes to system directories or executes commands.
type ExportArtifact struct {
	Target   string `json:"target"` // linux-dropins, macos-mobileconfig, windows-reg
	Filename string `json:"filename"`
	Count    int    `json:"count"`
	Content  string `json:"content"`
}

var (
	safeSysctlKey = regexp.MustCompile(`^[a-z0-9_.-]+$`)
	safeSSHKey    = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	safeScalarVal = regexp.MustCompile(`^[A-Za-z0-9_.,:/@+-]+$`)
)

// ExportConfig renders failing declarative controls into a review-only native
// configuration draft for Linux drop-ins, macOS .mobileconfig, or Windows .reg.
func ExportConfig(s domain.Snapshot, target string) (ExportArtifact, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" || t == "auto" {
		switch strings.ToLower(s.Host.OS) {
		case "darwin", "macos":
			t = "macos-mobileconfig"
		case "windows":
			t = "windows-reg"
		default:
			t = "linux-dropins"
		}
	}

	failed := make(map[string]bool, len(s.ControlResults))
	for _, cr := range s.ControlResults {
		if cr.Status == domain.ControlFail {
			failed[cr.ID] = true
		}
	}

	switch t {
	case "linux-dropins":
		return exportLinuxDropins(failed), nil
	case "macos-mobileconfig":
		return exportMacOSMobileconfig(s.Host.ID, failed), nil
	case "windows-reg":
		return exportWindowsReg(failed), nil
	default:
		return ExportArtifact{}, fmt.Errorf("unsupported export target %q; choose auto, linux-dropins, macos-mobileconfig, or windows-reg", target)
	}
}

func exportLinuxDropins(failed map[string]bool) ExportArtifact {
	var sysctls, sshLines []string
	for _, it := range controlspec.LinuxV4 {
		if !failed[it.ID] {
			continue
		}
		val := recommendedValue(it)
		if val == "" || !safeScalarVal.MatchString(val) {
			continue
		}
		switch it.SourceKind {
		case controlspec.LinuxSysctl:
			key := strings.ReplaceAll(strings.TrimSpace(it.Target), "/", ".")
			if safeSysctlKey.MatchString(key) {
				sysctls = append(sysctls, fmt.Sprintf("%s = %s  # %s", key, val, it.ID))
			}
		case controlspec.LinuxConfigKV:
			if strings.HasSuffix(it.Path, "sshd_config") && safeSSHKey.MatchString(strings.TrimSpace(it.Target)) {
				sshLines = append(sshLines, fmt.Sprintf("%s %s  # %s", strings.TrimSpace(it.Target), val, it.ID))
			}
		}
	}
	sort.Strings(sysctls)
	sort.Strings(sshLines)

	var b strings.Builder
	b.WriteString("# LASA Hardening Drop-In Draft (REVIEW BEFORE APPLYING)\n")
	b.WriteString("# Never applied automatically. Validate sshd with 'sshd -t' before reload.\n\n")
	b.WriteString("# --- /etc/sysctl.d/99-lasa.conf ---\n")
	if len(sysctls) == 0 {
		b.WriteString("# (no failing declarative sysctl controls)\n")
	} else {
		for _, l := range sysctls {
			b.WriteString(l + "\n")
		}
	}
	b.WriteString("\n# --- /etc/ssh/sshd_config.d/99-lasa.conf ---\n")
	if len(sshLines) == 0 {
		b.WriteString("# (no failing declarative sshd_config controls)\n")
	} else {
		for _, l := range sshLines {
			b.WriteString(l + "\n")
		}
	}
	return ExportArtifact{
		Target:   "linux-dropins",
		Filename: "lasa-hardening-dropins.conf",
		Count:    len(sysctls) + len(sshLines),
		Content:  b.String(),
	}
}

func exportMacOSMobileconfig(hostID string, failed map[string]bool) ExportArtifact {
	byDomain := map[string][]controlspec.V4Item{}
	count := 0
	for _, it := range controlspec.DarwinV4 {
		if !failed[it.ID] || it.SourceKind != controlspec.MacPlist {
			continue
		}
		if recommendedValue(it) == "" {
			continue
		}
		dom := strings.TrimSuffix(it.Path[strings.LastIndex(it.Path, "/")+1:], ".plist")
		if dom == "" || strings.ContainsAny(dom, "\r\n<>") {
			continue
		}
		byDomain[dom] = append(byDomain[dom], it)
		count++
	}
	domains := make([]string, 0, len(byDomain))
	for d := range byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<!-- LASA Unsigned MDM Profile Draft (REVIEW AND SIGN BEFORE DEPLOYING) -->\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	b.WriteString("  <key>PayloadDisplayName</key><string>LASA Hardening Baseline Draft</string>\n")
	b.WriteString("  <key>PayloadIdentifier</key><string>com.secureobs.lasa.hardening</string>\n")
	b.WriteString("  <key>PayloadRemovalDisallowed</key><false/>\n")
	b.WriteString("  <key>PayloadType</key><string>Configuration</string>\n")
	b.WriteString("  <key>PayloadUUID</key><string>" + detUUID(hostID, "root") + "</string>\n")
	b.WriteString("  <key>PayloadVersion</key><integer>1</integer>\n")
	b.WriteString("  <key>PayloadContent</key>\n  <array>\n")

	for _, dom := range domains {
		items := byDomain[dom]
		sort.Slice(items, func(i, j int) bool { return items[i].Target < items[j].Target })
		b.WriteString("    <dict>\n")
		b.WriteString("      <key>PayloadDisplayName</key><string>" + xmlEscape(dom) + "</string>\n")
		b.WriteString("      <key>PayloadIdentifier</key><string>com.secureobs.lasa." + xmlEscape(dom) + "</string>\n")
		b.WriteString("      <key>PayloadType</key><string>" + xmlEscape(dom) + "</string>\n")
		b.WriteString("      <key>PayloadUUID</key><string>" + detUUID(hostID, dom) + "</string>\n")
		b.WriteString("      <key>PayloadVersion</key><integer>1</integer>\n")
		for _, it := range items {
			val := recommendedValue(it)
			b.WriteString("      <key>" + xmlEscape(it.Target) + "</key>" + plistTypedValue(val) + "\n")
		}
		b.WriteString("    </dict>\n")
	}

	b.WriteString("  </array>\n</dict>\n</plist>\n")
	return ExportArtifact{
		Target:   "macos-mobileconfig",
		Filename: "lasa-hardening.mobileconfig",
		Count:    count,
		Content:  b.String(),
	}
}

func exportWindowsReg(failed map[string]bool) ExportArtifact {
	byKey := map[string][]controlspec.V4Item{}
	count := 0
	for _, it := range controlspec.WindowsV4 {
		if !failed[it.ID] || (it.SourceKind != controlspec.WinRegDWORD && it.SourceKind != controlspec.WinRegString) {
			continue
		}
		val := recommendedValue(it)
		if val == "" || strings.ContainsAny(it.Path+it.Target+val, "\r\n") {
			continue
		}
		root := "HKEY_LOCAL_MACHINE"
		if strings.EqualFold(it.Root, "HKCU") {
			root = "HKEY_CURRENT_USER"
		}
		fullKey := root + `\` + strings.Trim(it.Path, `\`)
		byKey[fullKey] = append(byKey[fullKey], it)
		count++
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString("Windows Registry Editor Version 5.00\r\n\r\n")
	b.WriteString("; LASA Windows Hardening Draft (REVIEW AND TEST BEFORE IMPORTING)\r\n")
	if len(keys) == 0 {
		b.WriteString("; (no failing declarative Windows registry controls)\r\n")
	}
	for _, k := range keys {
		b.WriteString("\r\n[" + k + "]\r\n")
		items := byKey[k]
		sort.Slice(items, func(i, j int) bool { return items[i].Target < items[j].Target })
		for _, it := range items {
			val := recommendedValue(it)
			if n, err := strconv.ParseUint(val, 10, 32); err == nil {
				fmt.Fprintf(&b, "%q=dword:%08x ; %s\r\n", it.Target, uint32(n), it.ID)
			} else {
				fmt.Fprintf(&b, "%q=%q ; %s\r\n", it.Target, val, it.ID)
			}
		}
	}
	return ExportArtifact{
		Target:   "windows-reg",
		Filename: "lasa-hardening.reg",
		Count:    count,
		Content:  b.String(),
	}
}

func recommendedValue(it controlspec.V4Item) string {
	switch it.Eval {
	case controlspec.EvalEq, controlspec.EvalMin, controlspec.EvalMax:
		return strings.TrimSpace(it.Want)
	case controlspec.EvalRange:
		if _, hi, ok := strings.Cut(strings.TrimSpace(it.Want), ".."); ok {
			return strings.TrimSpace(hi)
		}
		return ""
	default:
		return ""
	}
}

func plistTypedValue(val string) string {
	switch strings.ToLower(val) {
	case "true":
		return "<true/>"
	case "false":
		return "<false/>"
	}
	if n, err := strconv.ParseInt(val, 10, 64); err == nil {
		return fmt.Sprintf("<integer>%d</integer>", n)
	}
	return "<string>" + xmlEscape(val) + "</string>"
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func detUUID(parts ...string) string {
	h := sha256.New()
	h.Write([]byte("lasa-mobileconfig-uuid-v1\x00"))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s", sum[0:8], sum[8:12], sum[12:16], sum[16:20], sum[20:32]))
}
