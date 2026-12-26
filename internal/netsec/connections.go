package netsec

import (
	"github.com/jasonachkar/lasa/internal/domain"
	"time"
)

// ConnectionKind categorizes communication relationships without asserting trust.
type ConnectionKind string

const (
	ConnHostToHost    ConnectionKind = "host_to_host"
	ConnHostToRouter  ConnectionKind = "host_to_router"
	ConnHostToPrinter ConnectionKind = "host_to_printer"
	ConnHostToStorage ConnectionKind = "host_to_storage"
	ConnHostToCloud   ConnectionKind = "host_to_cloud"
	ConnGuestToHost   ConnectionKind = "guest_to_hypervisor"
	ConnWorkloadToSvc ConnectionKind = "workload_to_service"
	ConnIdentityToRes ConnectionKind = "identity_to_resource"
)

// ConnectionState separates observed traffic from policy-verified reachability.
type ConnectionState string

const (
	ConnObserved                ConnectionState = "observed"
	ConnConfigured              ConnectionState = "configured"
	ConnPotential               ConnectionState = "potential"
	ConnVerifiedPolicyReachable ConnectionState = "verified_policy_reachable"
	ConnBlockedByPolicy         ConnectionState = "blocked_by_policy"
	ConnUnknown                 ConnectionState = "unknown"
)

// EvidenceState preserves independent security properties instead of collapsing
// transport, auth, authz, isolation, and posture into one misleading Boolean.
type EvidenceState string

const (
	EvVerifiedStrong EvidenceState = "verified_strong"
	EvVerifiedWeak   EvidenceState = "verified_weak"
	EvPartial        EvidenceState = "partial"
	EvUnknown        EvidenceState = "unknown"
	EvNotApplicable  EvidenceState = "not_applicable"
)

// ConnectionRecord represents a typed communication relationship with explicit
// independent evidence dimensions and provenance.
type ConnectionRecord struct {
	Evidence          *domain.EvidenceRecord `json:"evidence,omitempty"`
	proof             *boundaryProof
	ID                string          `json:"id"`
	Kind              ConnectionKind  `json:"kind"`
	SourceAssetID     string          `json:"source_asset_id"`
	DestAssetID       string          `json:"dest_asset_id"`
	Direction         string          `json:"direction"` // outbound, inbound, bidirectional
	Transport         string          `json:"transport"` // tcp, udp, tls, ssh, smb3, ipps, unknown
	DestPort          uint16          `json:"dest_port,omitempty"`
	Service           string          `json:"service,omitempty"`
	Zone              string          `json:"zone,omitempty"`
	State             ConnectionState `json:"state"`
	TransportSecurity EvidenceState   `json:"transport_security"`
	EndpointAuth      EvidenceState   `json:"endpoint_auth"`
	Authorization     EvidenceState   `json:"authorization"`
	Isolation         EvidenceState   `json:"isolation"`
	HostPosture       EvidenceState   `json:"host_posture"`
	IsAdminPlane      bool            `json:"is_admin_plane,omitempty"`
	EvidenceSource    string          `json:"evidence_source"`
	ObservedAt        time.Time       `json:"observed_at"`
	Notes             []string        `json:"notes,omitempty"`
}

// IsLegacyCleartextService returns true for well-known plaintext/legacy protocols.
func IsLegacyCleartextService(port uint16, service string) bool {
	switch port {
	case 21, 23, 80, 161, 162, 389, 445:
		// Port 445 is only flagged weak when SMB3 encryption isn't verified; callers check TransportSecurity.
		if port == 445 {
			return false
		}
		return true
	}
	switch service {
	case "telnet", "ftp", "http", "snmpv1", "snmpv2c", "smbv1", "ldap":
		return true
	}
	return false
}
