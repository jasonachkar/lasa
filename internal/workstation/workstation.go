// Package workstation implements strictly read-only, secret-free posture checks
// for local AI/LLM inference servers and MCP (Model Context Protocol) client
// configurations.
//
// PRIVACY INVARIANT: AuditMCPConfig NEVER returns or logs environment variable
// values, bearer tokens, API keys, or URL query parameters/userinfo.
package workstation

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"strings"
)

const MaxMCPConfigBytes = 1 << 20 // 1 MiB hard cap

// Listener describes a listening TCP socket for AI/dev service exposure checks.
type Listener struct {
	Proto       string
	LocalAddr   string
	LocalPort   int
	ProcessName string
}

// ExposedAIService reports a non-loopback local AI inference or notebook service.
type ExposedAIService struct {
	Service     string `json:"service"`
	LocalAddr   string `json:"local_addr"`
	LocalPort   int    `json:"local_port"`
	ProcessName string `json:"process_name,omitempty"`
}

// AuditAIListeners flags local AI/LLM and notebook servers bound to non-loopback interfaces.
func AuditAIListeners(listeners []Listener) []ExposedAIService {
	var out []ExposedAIService
	for _, l := range listeners {
		if strings.ToLower(l.Proto) != "tcp" || !isNonLoopback(l.LocalAddr) {
			continue
		}
		pn := strings.ToLower(strings.TrimSpace(l.ProcessName))
		svc := classifyAIService(l.LocalPort, pn)
		if svc == "" {
			continue
		}
		out = append(out, ExposedAIService{
			Service:     svc,
			LocalAddr:   l.LocalAddr,
			LocalPort:   l.LocalPort,
			ProcessName: l.ProcessName,
		})
	}
	return out
}

func classifyAIService(port int, procLower string) string {
	switch port {
	case 11434:
		return "ollama"
	case 1234:
		return "lm-studio"
	case 8188:
		return "comfyui"
	case 8888:
		return "jupyter"
	}
	switch {
	case strings.Contains(procLower, "ollama"):
		return "ollama"
	case strings.Contains(procLower, "vllm"):
		return "vllm"
	case strings.Contains(procLower, "llama-server") || strings.Contains(procLower, "llamafile"):
		return "llama.cpp"
	case strings.Contains(procLower, "jupyter"):
		return "jupyter"
	case strings.Contains(procLower, "open-webui"):
		return "open-webui"
	}
	if port == 8000 && strings.Contains(procLower, "python") {
		return "python-ml-api"
	}
	return ""
}

func isNonLoopback(addr string) bool {
	a := strings.TrimSpace(addr)
	switch a {
	case "", "127.0.0.1", "::1", "localhost":
		return false
	}
	return !strings.HasPrefix(a, "127.")
}

// MCPAudit summarizes non-secret security posture issues in an MCP JSON config.
type MCPAudit struct {
	Path                   string   `json:"path"`
	ServerCount            int      `json:"server_count"`
	PermissivePermissions  bool     `json:"permissive_permissions"`
	PlaintextHTTPServers   []string `json:"plaintext_http_servers,omitempty"`
	UnpinnedPackages       []string `json:"unpinned_packages,omitempty"`
	PlaintextSecretKeyRefs []string `json:"plaintext_secret_key_refs,omitempty"` // server:ENV_KEY only, never values
}

type mcpServerEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Env     map[string]string `json:"env"`
}

// AuditMCPConfig parses an MCP JSON config without ever retaining secret values.
func AuditMCPConfig(path string, mode fs.FileMode, raw []byte) (MCPAudit, error) {
	if len(raw) > MaxMCPConfigBytes {
		return MCPAudit{}, errors.New("workstation: MCP config exceeds 1 MiB limit")
	}
	var doc struct {
		MCPServers map[string]mcpServerEntry `json:"mcpServers"`
		Servers    map[string]mcpServerEntry `json:"servers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return MCPAudit{}, err
	}
	audit := MCPAudit{
		Path:                  path,
		PermissivePermissions: (mode & 0o077) != 0,
	}
	all := make(map[string]mcpServerEntry, len(doc.MCPServers)+len(doc.Servers))
	for k, v := range doc.MCPServers {
		all[k] = v
	}
	for k, v := range doc.Servers {
		all[k] = v
	}
	audit.ServerCount = len(all)

	for name, srv := range all {
		if srv.URL != "" {
			if u, err := url.Parse(srv.URL); err == nil && strings.EqualFold(u.Scheme, "http") && isNonLoopback(u.Hostname()) {
				audit.PlaintextHTTPServers = append(audit.PlaintextHTTPServers, name+":"+u.Host)
			}
		}
		if pkg, unpinned := detectUnpinnedLauncher(srv.Command, srv.Args); unpinned {
			audit.UnpinnedPackages = append(audit.UnpinnedPackages, name+":"+pkg)
		}
		for envKey, envVal := range srv.Env {
			if strings.TrimSpace(envVal) == "" || strings.HasPrefix(strings.TrimSpace(envVal), "${") {
				continue
			}
			if looksLikeSecretKeyName(envKey) {
				audit.PlaintextSecretKeyRefs = append(audit.PlaintextSecretKeyRefs, name+":"+envKey)
			}
		}
	}
	return audit, nil
}

func detectUnpinnedLauncher(cmd string, args []string) (string, bool) {
	base := strings.ToLower(strings.TrimSpace(cmd))
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "npx":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			// Scoped packages: @scope/name@1.2.3 (must have a second '@').
			if strings.HasPrefix(a, "@") {
				if strings.LastIndex(a, "@") == 0 {
					return a, true
				}
				return a, false
			}
			if !strings.Contains(a, "@") {
				return a, true
			}
			return a, false
		}
	case "uvx":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if !strings.Contains(a, "==") && !strings.Contains(a, "@") {
				return a, true
			}
			return a, false
		}
	}
	return "", false
}

func looksLikeSecretKeyName(k string) bool {
	u := strings.ToUpper(strings.TrimSpace(k))
	return strings.Contains(u, "KEY") ||
		strings.Contains(u, "TOKEN") ||
		strings.Contains(u, "SECRET") ||
		strings.Contains(u, "PASSWORD")
}
