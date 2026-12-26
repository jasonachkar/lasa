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
	if c.Sys != nil {
		b.Coverage.Attempted++
		var dmi []string
		for _, p := range []string{"class/dmi/id/sys_vendor", "class/dmi/id/product_name", "class/dmi/id/board_vendor", "class/dmi/id/bios_vendor"} {
			if raw, err := c.Sys.Read(p); err == nil {
				dmi = append(dmi, strings.ToLower(strings.TrimSpace(string(raw))))
			}
		}
		b.Coverage.Successful++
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
	fact("cloud.provider", provider, "/sys/class/dmi/id", domain.Observed)

	if c.Root != nil {
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/cloud/cloud.cfg"); err == nil {
			b.Coverage.Successful++
			low := strings.ToLower(string(raw))
			fact("cloud.cloud_init_present", "1", "/etc/cloud/cloud.cfg", domain.Observed)
			sshPWAuth := strings.Contains(low, "ssh_pwauth: true") || strings.Contains(low, "ssh_pwauth: 1")
			disableRootFalse := strings.Contains(low, "disable_root: false") || strings.Contains(low, "disable_root: 0")
			fact("cloud.cloud_init_insecure_ssh", bool01(sshPWAuth || disableRootFalse), "/etc/cloud/cloud.cfg", domain.Observed)
			unrestrictedSudo := strings.Contains(low, "nopasswd:all")
			fact("cloud.cloud_init_nopasswd_sudo", bool01(unrestrictedSudo), "/etc/cloud/cloud.cfg", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.cloud_init_present", "/etc/cloud/cloud.cfg", err, at)
		}
		// Local Azure Linux Agent (waagent.conf) posture (zero network calls)
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/waagent.conf"); err == nil {
			b.Coverage.Successful++
			low := strings.ToLower(string(raw))
			fact("cloud.waagent_present", "1", "/etc/waagent.conf", domain.Observed)
			resetSys := strings.Contains(low, "provisioning.allowresetsysuser=y")
			fact("cloud.waagent_allow_reset_sysuser", bool01(resetSys), "/etc/waagent.conf", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.waagent_present", "/etc/waagent.conf", err, at)
		}
		// Local GCP guest agent posture (instance_configs.cfg)
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/default/instance_configs.cfg"); err == nil {
			b.Coverage.Successful++
			low := strings.ToLower(string(raw))
			fact("cloud.gcp_agent_present", "1", "/etc/default/instance_configs.cfg", domain.Observed)
			osLoginOff := strings.Contains(low, "enable-oslogin = false")
			fact("cloud.gcp_oslogin_disabled", bool01(osLoginOff), "/etc/default/instance_configs.cfg", domain.Observed)
		} else {
			emitCloudPresence(&b, c.HostID, "cloud.gcp_agent_present", "/etc/default/instance_configs.cfg", err, at)
		}
	}

	return b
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
