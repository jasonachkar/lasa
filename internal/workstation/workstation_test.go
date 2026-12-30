package workstation

import (
	"strings"
	"testing"
)

func TestAuditAIListeners(t *testing.T) {
	listeners := []Listener{
		{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 11434, ProcessName: "ollama"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 11434, ProcessName: "ollama"},
		{Proto: "tcp", LocalAddr: "::", LocalPort: 1234, ProcessName: "LM Studio"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 8188, ProcessName: "python3"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 8888, ProcessName: "jupyter-lab"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 8000, ProcessName: "python3"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 9999, ProcessName: "vllm"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 9000, ProcessName: "llama-server"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 3000, ProcessName: "open-webui"},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 443, ProcessName: "nginx"},
		{Proto: "udp", LocalAddr: "0.0.0.0", LocalPort: 11434, ProcessName: "ollama"},
	}
	exposed := AuditAIListeners(listeners)
	if len(exposed) != 8 {
		t.Fatalf("expected 8 exposed AI listeners, got %d: %+v", len(exposed), exposed)
	}
	want := map[string]bool{
		"ollama": true, "lm-studio": true, "comfyui": true, "jupyter": true,
		"python-ml-api": true, "vllm": true, "llama.cpp": true, "open-webui": true,
	}
	for _, e := range exposed {
		if !want[e.Service] {
			t.Errorf("unexpected exposed service: %+v", e)
		}
	}
}

func TestAuditMCPConfigNeverLeaksSecretValues(t *testing.T) {
	const fakeSecret = "sk-FAKE-DO-NOT-APPEAR-IN-OUTPUT-123456"
	raw := []byte(`{
		"mcpServers": {
			"remote": {
				"url": "http://api.example.com:8080/mcp?token=` + fakeSecret + `",
				"env": {
					"OPENAI_API_KEY": "` + fakeSecret + `",
					"GITHUB_TOKEN": "${GITHUB_TOKEN}",
					"LOG_LEVEL": "info"
				}
			},
			"unpinned": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
			},
			"pinned": {
				"command": "/usr/local/bin/npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3"]
			}
		},
		"servers": {
			"py-unpinned": {
				"command": "uvx",
				"args": ["mcp-server-fetch"]
			},
			"py-pinned": {
				"command": "uvx",
				"args": ["mcp-server-fetch==0.9.0"]
			}
		}
	}`)

	audit, err := AuditMCPConfig("/home/u/.config/mcp.json", 0o644, raw)
	if err != nil {
		t.Fatalf("AuditMCPConfig failed: %v", err)
	}
	if !audit.PermissivePermissions || audit.ServerCount != 5 {
		t.Fatalf("unexpected metadata: %+v", audit)
	}
	if len(audit.PlaintextHTTPServers) != 1 || audit.PlaintextHTTPServers[0] != "remote:api.example.com:8080" {
		t.Fatalf("unexpected HTTP servers: %+v", audit.PlaintextHTTPServers)
	}
	if len(audit.PlaintextSecretKeyRefs) != 1 || audit.PlaintextSecretKeyRefs[0] != "remote:OPENAI_API_KEY" {
		t.Fatalf("unexpected secret key refs: %+v", audit.PlaintextSecretKeyRefs)
	}
	if len(audit.UnpinnedPackages) != 2 {
		t.Fatalf("expected 2 unpinned packages, got %+v", audit.UnpinnedPackages)
	}
	for _, s := range append(append(audit.PlaintextHTTPServers, audit.PlaintextSecretKeyRefs...), audit.UnpinnedPackages...) {
		if strings.Contains(s, fakeSecret) {
			t.Fatalf("secret value leaked in %q", s)
		}
	}

	if _, err := AuditMCPConfig("big.json", 0o600, make([]byte, MaxMCPConfigBytes+1)); err == nil {
		t.Fatal("expected error for oversized MCP config")
	}
	if _, err := AuditMCPConfig("bad.json", 0o600, []byte("{")); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func FuzzAuditMCPConfig(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"s":{"command":"npx","args":["pkg"]}}}`))
	f.Add([]byte(`{"servers":{"s":{"url":"http://example.com"}}}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = AuditMCPConfig("fuzz.json", 0o600, data)
	})
}
