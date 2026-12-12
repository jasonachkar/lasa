package ssh

import (
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// collectDeepExtensions evaluates advanced OpenSSH server & client controls:
// AuthenticationMethods, CA/revocation, AuthorizedKeysCommand provenance
// (stat-only, never executed), agent/tunnel/gateway forwarding, StrictModes,
// and /etc/ssh/ssh_config client trust settings.
func (c Collector) collectDeepExtensions(b *domain.Batch, opts map[string]string, statFn func(string) (uint32, uint32, uint32, error), src string, at time.Time) {
	fact := func(key, val, s string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, s, "ssh", st, at))
	}
	get := func(key, def string) string {
		if v, ok := opts[strings.ToLower(key)]; ok && v != "" {
			return v
		}
		return def
	}

	authMethods := strings.ToLower(get("AuthenticationMethods", ""))
	if authMethods != "" {
		fact("ssh.authentication_methods", authMethods, src, domain.Observed)
	}
	fact("ssh.trusted_user_ca_configured", bool01(get("TrustedUserCAKeys", "none") != "none"), src, domain.Observed)
	fact("ssh.revoked_keys_configured", bool01(get("RevokedKeys", "none") != "none"), src, domain.Observed)
	fact("ssh.allow_agent_forwarding", strings.ToLower(get("AllowAgentForwarding", "yes")), src, domain.Observed)
	fact("ssh.permit_tunnel", strings.ToLower(get("PermitTunnel", "no")), src, domain.Observed)
	fact("ssh.gateway_ports", strings.ToLower(get("GatewayPorts", "no")), src, domain.Observed)
	fact("ssh.strict_modes", strings.ToLower(get("StrictModes", "yes")), src, domain.Observed)

	// AuthorizedKeysCommand provenance check (stat only — NEVER execute!)
	akc := get("AuthorizedKeysCommand", "none")
	if !strings.EqualFold(akc, "none") && akc != "" {
		cmdPath := strings.Fields(akc)[0]
		fact("ssh.authorized_keys_command", cmdPath, src, domain.Observed)
		if mode, uid, _, err := statFn(cmdPath); err == nil {
			perm := mode & 0o777
			unsafe := uid != 0 || perm&0o022 != 0
			fact("ssh.authorized_keys_command_unsafe", bool01(unsafe), cmdPath, domain.Observed)
		} else {
			fact("ssh.authorized_keys_command_unsafe", "unknown", cmdPath, domain.Unknown)
		}
	}

	// Client trust posture (/etc/ssh/ssh_config)
	if raw, err := c.Root.Read("etc/ssh/ssh_config"); err == nil {
		clientSrc := linux.Source(c.Root, "etc/ssh/ssh_config")
		weakClient := []string{}
		for _, line := range strings.Split(string(raw), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			fields := strings.Fields(s)
			if len(fields) < 2 {
				continue
			}
			k := strings.ToLower(fields[0])
			v := strings.ToLower(fields[1])
			if k == "stricthostkeychecking" && v == "no" {
				weakClient = append(weakClient, "StrictHostKeyChecking=no")
			}
			if k == "userknownhostsfile" && v == "/dev/null" {
				weakClient = append(weakClient, "UserKnownHostsFile=/dev/null")
			}
			if k == "forwardagent" && v == "yes" {
				weakClient = append(weakClient, "ForwardAgent=yes")
			}
		}
		fact("ssh.client_weak_trust_count", strconv.Itoa(len(weakClient)), clientSrc, domain.Observed)
		if len(weakClient) > 0 {
			fact("ssh.client_weak_trust_detail", strings.Join(weakClient, ","), clientSrc, domain.Observed)
		}
	}
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
