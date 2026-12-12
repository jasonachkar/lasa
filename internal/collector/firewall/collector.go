// Package firewall inspects host firewall configuration and active state across
// UFW, firewalld, nftables, and iptables using read-only configuration files
// and optional bounded fixed-argument introspection of verified system binaries.
package firewall

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// CommandRunner executes fixed, trusted read-only system commands with bounded
// timeout and output. Overridden in unit tests.
type CommandRunner func(ctx context.Context, bin string, args ...string) ([]byte, error)

type Collector struct {
	Root      linux.Reader
	Processes []domain.Process
	Run       CommandRunner
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:                 "firewall",
		Version:            "1",
		Features:           []string{"ufw", "firewalld", "nftables", "iptables"},
		OptionalPrivileges: []string{"CAP_NET_ADMIN / root to inspect live nftables/iptables rulesets"},
	}
}

func defaultRun(ctx context.Context, bin string, args ...string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, bin, args...) // #nosec G204 -- bin and args are strictly hardcoded allowlisted read-only system inspection commands
	cmd.Env = []string{"PATH=/usr/sbin:/sbin:/usr/bin:/bin", "LC_ALL=C"}
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	data := out.Bytes()
	if len(data) > 256<<10 {
		data = data[:256<<10]
	}
	return data, err
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("firewall", "read-only UFW, firewalld, nftables, and iptables posture assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	run := c.Run
	if run == nil {
		run = defaultRun
	}
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "firewall", state, at))
	}

	detected := []string{}
	active := false
	defaultInputDeny := false
	policyKnown := false
	backend := "none"

	// 1. UFW configuration (/etc/ufw/ufw.conf & /etc/default/ufw)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/ufw/ufw.conf"); err == nil {
		b.Coverage.Successful++
		detected = append(detected, "ufw")
		if parseUFWEnabled(string(raw)) {
			active = true
			backend = "ufw"
		}
		if defRaw, derr := c.Root.Read("etc/default/ufw"); derr == nil {
			pol := parseUFWDefaultInput(string(defRaw))
			if pol != "" {
				policyKnown = true
				defaultInputDeny = pol == "DROP" || pol == "REJECT"
			}
		}
	} else {
		b.Coverage.Unsupported++
	}

	// 2. firewalld process & configuration (/etc/firewalld/firewalld.conf)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/firewalld/firewalld.conf"); err == nil {
		b.Coverage.Successful++
		detected = append(detected, "firewalld")
		for _, p := range c.Processes {
			if p.Name == "firewalld" || strings.HasSuffix(p.Executable, "/firewalld") {
				active = true
				backend = "firewalld"
				policyKnown = true
				defaultInputDeny = true // firewalld default zones drop unsolicited inbound unless allowed
				break
			}
		}
		_ = raw
	} else {
		b.Coverage.Unsupported++
	}

	// 3. nftables live ruleset (bounded fixed command, read-only) or /etc/nftables.conf
	b.Coverage.Attempted++
	nftChecked := false
	for _, bin := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if out, err := run(ctx, bin, "list", "ruleset"); err == nil {
			b.Coverage.Successful++
			nftChecked = true
			text := string(out)
			if strings.Contains(text, "table ") {
				detected = append(detected, "nftables")
				if strings.Contains(text, "hook input") {
					active = true
					if backend == "none" {
						backend = "nftables"
					}
					policyKnown = true
					if strings.Contains(text, "policy drop") || strings.Contains(text, "policy reject") {
						defaultInputDeny = true
					}
				}
			}
			break
		}
	}
	if !nftChecked {
		if raw, err := c.Root.Read("etc/nftables.conf"); err == nil {
			b.Coverage.Successful++
			detected = append(detected, "nftables-conf")
			if strings.Contains(string(raw), "policy drop") {
				policyKnown = true
				defaultInputDeny = true
			}
		} else {
			b.Coverage.Unsupported++
		}
	}

	// 4. iptables live ruleset (read-only `-S`) if no active firewall confirmed yet
	b.Coverage.Attempted++
	iptChecked := false
	for _, bin := range []string{"/usr/sbin/iptables", "/sbin/iptables"} {
		if out, err := run(ctx, bin, "-S"); err == nil {
			b.Coverage.Successful++
			iptChecked = true
			text := string(out)
			lines := strings.Split(strings.TrimSpace(text), "\n")
			hasInputRules := false
			for _, line := range lines {
				if strings.HasPrefix(line, "-P INPUT DROP") || strings.HasPrefix(line, "-P INPUT REJECT") {
					active = true
					policyKnown = true
					defaultInputDeny = true
					if backend == "none" {
						backend = "iptables"
					}
				} else if strings.HasPrefix(line, "-P INPUT ACCEPT") {
					policyKnown = true
				} else if strings.HasPrefix(line, "-A INPUT ") {
					hasInputRules = true
				}
			}
			if hasInputRules && !active {
				active = true
				if backend == "none" {
					backend = "iptables"
				}
			}
			if len(lines) > 0 {
				detected = append(detected, "iptables")
			}
			break
		}
	}
	if !iptChecked {
		b.Coverage.Unsupported++
	}

	// If no firewall tool could be read AND neither nft nor iptables could run (e.g. unprivileged),
	// distinguish confirmed-inactive UFW/firewalld vs truly unknown state.
	if len(detected) == 0 && !nftChecked && !iptChecked {
		fact("firewall.active", "", "firewall", domain.Unknown)
		fact("firewall.backend", "unknown", "firewall", domain.Unknown)
		fact("firewall.default_input_deny", "", "firewall", domain.Unknown)
		return b
	}

	fact("firewall.active", strconv.FormatBool(active), "firewall:"+backend, domain.Observed)
	fact("firewall.backend", backend, "firewall:"+backend, domain.Observed)
	if policyKnown {
		fact("firewall.default_input_deny", strconv.FormatBool(defaultInputDeny), "firewall:"+backend, domain.Observed)
	} else if !active {
		fact("firewall.default_input_deny", "false", "firewall:"+backend, domain.Observed)
	} else {
		fact("firewall.default_input_deny", "", "firewall:"+backend, domain.Unknown)
	}
	return b
}

func parseUFWEnabled(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") {
			continue
		}
		if k, v, ok := strings.Cut(s, "="); ok && strings.EqualFold(strings.TrimSpace(k), "ENABLED") {
			return strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "yes")
		}
	}
	return false
}

func parseUFWDefaultInput(text string) string {
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") {
			continue
		}
		if k, v, ok := strings.Cut(s, "="); ok && strings.EqualFold(strings.TrimSpace(k), "DEFAULT_INPUT_POLICY") {
			return strings.ToUpper(strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
	return ""
}
