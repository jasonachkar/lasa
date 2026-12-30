package vuln

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestPrioritizeWithContextRunningListenerAndKEV(t *testing.T) {
	snap := &domain.Snapshot{
		Processes: []domain.Process{
			{
				ID:         "p-sshd",
				Name:       "sshd",
				Executable: "/usr/sbin/sshd",
				Identity:   domain.Credentials{UID: [4]uint32{0, 0, 0, 0}},
			},
		},
		Sockets: []domain.Socket{
			{ID: "s-22", Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "LISTEN", Owners: []string{"p-sshd"}},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2024-6387", Package: "openssh-server", InstalledVersion: "1:9.6p1", Severity: "high"},
			{ID: "CVE-2024-9999", Package: "dormant-lib", InstalledVersion: "1.0", Severity: "high"},
		},
	}
	intel := &ThreatIntelCatalog{
		KEV:  map[string]bool{"CVE-2024-6387": true},
		EPSS: map[string]float64{"CVE-2024-6387": 0.85},
	}

	got := PrioritizeWithContext(snap, intel)
	if len(got) != 2 {
		t.Fatalf("expected 2 prioritized vulns, got %d", len(got))
	}
	if !got[0].RunningProcess || !got[0].NetworkListener || !got[0].PrivilegedProc || !got[0].KnownExploited {
		t.Fatalf("expected sshd CVE to have full runtime + KEV boost, got %+v", got[0])
	}
	if got[0].ContextScore <= got[1].ContextScore {
		t.Fatalf("expected active listening KEV CVE (%d) to rank above dormant package CVE (%d)", got[0].ContextScore, got[1].ContextScore)
	}
}

func TestPackageMatchesProcessAvoidsShortPrefixFalsePositives(t *testing.T) {
	shouldMatch := [][2]string{
		{"curl", "curl"},
		{"curl-minimal", "curl"},
		{"python3-requests", "python3"},
		{"python3.12", "python"},
		{"openssl-libs", "openssl"},
		{"openssl3", "openssl"},
		{"nginx-core", "nginx"},
		{"openssh-server", "sshd"},
		{"postgresql-16", "postgres"},
		{"ip", "ip"},
	}
	for _, tc := range shouldMatch {
		if !packageMatchesProcess(tc[0], tc[1]) {
			t.Errorf("expected packageMatchesProcess(%q, %q) = true", tc[0], tc[1])
		}
	}

	shouldNotMatch := [][2]string{
		{"shadow", "sh"},
		{"sudo", "su"},
		{"openssh", "ss"},
		{"gobject-introspection", "go"},
		{"iproute2", "ip"},
		{"curling-utils", "curl"},
		{"", "sshd"},
		{"curl", ""},
	}
	for _, tc := range shouldNotMatch {
		if packageMatchesProcess(tc[0], tc[1]) {
			t.Errorf("expected packageMatchesProcess(%q, %q) = false", tc[0], tc[1])
		}
	}
}
