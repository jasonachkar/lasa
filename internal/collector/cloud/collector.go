//go:build linux

// Package cloud detects cloud-provider Linux host context strictly from local
// DMI/sysfs and local cloud-init/agent configuration files.
//
// SECURITY INVARIANT: ZERO network calls. NEVER queries IMDSv1/v2 endpoints
// (169.254.169.254) or retrieves cloud identity tokens.
package cloud

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root   linux.Reader
	Sys    linux.Reader
	HostID string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "cloud",
		Version:  "1",
		Features: []string{"dmi-cloud-detect", "cloud-init-posture", "zero-imds-fetch"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("cloud", "local-only cloud provider and cloud-init posture (zero IMDS/network queries)")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "cloud", st, at))
	}

	provider := "none"
	providerState := domain.Observed
	var dmiErr error
	if c.Sys != nil {
		b.Coverage.Attempted++
		var dmi []string
		readOK := false
		for _, p := range []string{"class/dmi/id/sys_vendor", "class/dmi/id/product_name", "class/dmi/id/board_vendor", "class/dmi/id/bios_vendor"} {
			raw, err := c.Sys.Read(p)
			if err == nil {
				readOK = true
				dmi = append(dmi, strings.ToLower(strings.TrimSpace(string(raw))))
				continue
			}
			if !errors.Is(err, os.ErrNotExist) && dmiErr == nil {
				dmiErr = err
			}
		}
		if readOK || dmiErr == nil {
			b.Coverage.Successful++
		} else {
			b.Coverage.Inconclusive++
			provider = ""
			providerState = domain.Unknown
		}
		if readOK {
			joined := strings.Join(dmi, " ")
			switch {
			case strings.Contains(joined, "amazon") || strings.Contains(joined, "ec2"):
				provider = "aws"
			case strings.Contains(joined, "microsoft corporation") && (strings.Contains(joined, "virtual machine") || strings.Contains(joined, "azure")):
				provider = "azure"
			case strings.Contains(joined, "google") || strings.Contains(joined, "compute engine"):
				provider = "gcp"
			case strings.Contains(joined, "digitalocean"):
				provider = "digitalocean"
			case strings.Contains(joined, "oracle"):
				provider = "oci"
			}
		}
	}
	providerObs := domain.Fact(c.HostID, "cloud.provider", provider, "/sys/class/dmi/id", "cloud", providerState, at)
	if providerState == domain.Unknown {
		if errors.Is(dmiErr, os.ErrPermission) {
			providerObs.ErrorCode = "PERMISSION_DENIED"
			providerObs.ReasonCode = domain.ReasonPermissionDenied
		} else {
			providerObs.ReasonCode = domain.ReasonMissingEvidence
		}
	}
	b.Observations = append(b.Observations, providerObs)

	if c.Root != nil {
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/cloud/cloud.cfg"); err == nil {
			b.Coverage.Successful++
			fact("cloud.cloud_init_present", "1", "/etc/cloud/cloud.cfg", domain.Observed)
			insecureSSH, unrestrictedSudo := parseCloudInitFlags(raw)
			fact("cloud.cloud_init_insecure_ssh", bool01(insecureSSH), "/etc/cloud/cloud.cfg", domain.Observed)
			fact("cloud.cloud_init_nopasswd_sudo", bool01(unrestrictedSudo), "/etc/cloud/cloud.cfg", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.cloud_init_present", "/etc/cloud/cloud.cfg", err, at)
		}
		// Local Azure Linux Agent (waagent.conf) posture (zero network calls)
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/waagent.conf"); err == nil {
			b.Coverage.Successful++
			fact("cloud.waagent_present", "1", "/etc/waagent.conf", domain.Observed)
			resetSys := parseWAAGENTAllowResetSysUser(raw)
			fact("cloud.waagent_allow_reset_sysuser", bool01(resetSys), "/etc/waagent.conf", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.waagent_present", "/etc/waagent.conf", err, at)
		}
		// Local GCP guest agent posture (instance_configs.cfg)
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/default/instance_configs.cfg"); err == nil {
			b.Coverage.Successful++
			fact("cloud.gcp_agent_present", "1", "/etc/default/instance_configs.cfg", domain.Observed)
			osLoginOff := parseGCPOSLoginDisabled(raw)
			fact("cloud.gcp_oslogin_disabled", bool01(osLoginOff), "/etc/default/instance_configs.cfg", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.gcp_agent_present", "/etc/default/instance_configs.cfg", err, at)
		}
	}

	return b
}

// stripConfigComment strips an unquoted comment starting at any rune in markers.
func stripConfigComment(s, markers string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if strings.IndexByte(markers, ch) >= 0 {
			return s[:i]
		}
	}
	return s
}

func splitYAMLKV(line string) (key, val string, ok bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	if idx+1 < len(line) && line[idx+1] != ' ' && line[idx+1] != '\t' {
		return "", "", false
	}
	key = strings.TrimSpace(line[:idx])
	if key == "" || strings.ContainsAny(key, " \t") {
		return "", "", false
	}
	val = strings.Trim(strings.TrimSpace(line[idx+1:]), `"'`)
	return key, val, true
}

func hasCloudInitNoPasswdAll(low string) bool {
	rest := low
	for {
		idx := strings.Index(rest, "nopasswd:")
		if idx < 0 {
			return false
		}
		after := rest[idx+len("nopasswd:"):]
		rest = after
		// Stop before any closing list bracket on a separate sudo rule, while
		// still inspecting comma-separated commands in the same NOPASSWD list.
		if end := strings.IndexByte(after, ']'); end >= 0 {
			after = after[:end]
		}
		for _, part := range strings.Split(after, ",") {
			tok := strings.TrimSpace(part)
			tok = strings.Trim(tok, `"'`)
			tok = strings.TrimSpace(tok)
			if tok == "all" {
				return true
			}
		}
	}
}

func parseCloudInitFlags(raw []byte) (insecureSSH, nopasswdSudo bool) {
	sshPWAuth := false
	disableRootFalse := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(stripConfigComment(rawLine, "#"))
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if k, v, ok := splitYAMLKV(low); ok {
			switch k {
			case "ssh_pwauth":
				sshPWAuth = v == "true" || v == "1" || v == "yes"
			case "disable_root":
				disableRootFalse = v == "false" || v == "0" || v == "no"
			}
		}
		if hasCloudInitNoPasswdAll(low) {
			nopasswdSudo = true
		}
	}
	return sshPWAuth || disableRootFalse, nopasswdSudo
}

func parseWAAGENTAllowResetSysUser(raw []byte) bool {
	resetSys := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(stripConfigComment(rawLine, "#"))
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(k)) == "provisioning.allowresetsysuser" {
			lv := strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
			resetSys = lv == "y" || lv == "yes"
		}
	}
	return resetSys
}

func parseGCPOSLoginDisabled(raw []byte) bool {
	disabled := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(stripConfigComment(rawLine, "#;"))
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(k)) == "enable-oslogin" {
			lv := strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
			disabled = lv == "false" || lv == "0" || lv == "no"
		}
	}
	return disabled
}

func emitCloudPresence(b *domain.Batch, hostID, key, source string, err error, at time.Time) {
	if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		b.Observations = append(b.Observations, domain.Fact(hostID, key, "0", source, "cloud", domain.Observed, at))
		return
	}
	b.Coverage.Inconclusive++
	o := domain.Fact(hostID, key, "", source, "cloud", domain.Unknown, at)
	if errors.Is(err, os.ErrPermission) {
		o.ErrorCode = "PERMISSION_DENIED"
		o.ReasonCode = domain.ReasonPermissionDenied
	} else {
		o.ReasonCode = domain.ReasonMissingEvidence
	}
	b.Observations = append(b.Observations, o)
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
