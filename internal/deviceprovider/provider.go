// Package deviceprovider implements authorized, read-only device assessment
// integrations. Discovery never enrolls a device, and a provider never contacts
// a management endpoint without an explicit recorded authorization.
package deviceprovider

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

const maxProviderBytes = 1 << 20

// Capability declares what a provider can actually collect.
type Capability struct {
	ID                string
	ReadOnly          bool
	RequiresAuthz     bool
	OfflineImport     bool
	SupportedVersions []string
	PermissionNotes   string
	Limitations       []string
}

// Target is an explicitly authorized device endpoint or offline evidence source.
type Target struct {
	AssetID       string
	Class         netsec.AssetClass
	Scope         string
	SiteID        string
	Origin        string
	AllowedCIDRs  []string
	CredentialEnv string
	UsernameEnv   string
	ImportPath    string
	Authorized    bool
	AllowLoopback bool
	TLSRootCAs    *x509.CertPool
	ExpiresAt     time.Time
}

// Health reports integration availability without contacting unauthorized devices.
type Health struct {
	OK      bool
	Status  string
	Details string
}

// Result is normalized evidence plus honest assessment limitations.
type Result struct {
	ProviderID   string
	AssetID      string
	CollectedAt  time.Time
	Evidence     []domain.EvidenceRecord
	Observations map[string]string
	Limitations  []string
	Unsupported  []string
}

// Provider is the modular authorized device assessment interface.
type Provider interface {
	ID() string
	Capabilities() Capability
	SupportedClasses() []netsec.AssetClass
	SupportedEvidence() []string
	Authorize(Target) error
	Collect(context.Context, Target) (Result, error)
	Normalize(Result) ([]domain.EvidenceRecord, error)
	Health(context.Context, Target) Health
	Unsupported(string) error
}

// Registry returns the implemented providers. None of these auto-enroll neighbors.
func Registry() []Provider {
	return []Provider{
		LASAAgent{},
		SNMPv3{},
		HTTPSInventory{id: "https-readonly", classes: []netsec.AssetClass{netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetNAS, netsec.AssetPrinter}},
		OPNsense{},
		MikroTik{},
		UniFi{},
		Proxmox{},
		VSphere{},
		OpenWrtImport{},
		StructuredImport{},
		PrinterHTTPS{},
	}
}

func authorizeTarget(t Target, classes []netsec.AssetClass, now time.Time) error {
	if !t.Authorized {
		return fmt.Errorf("device %q is not explicitly authorized", t.AssetID)
	}
	if strings.TrimSpace(t.AssetID) == "" || strings.TrimSpace(t.Scope) == "" {
		return fmt.Errorf("authorization requires asset_id and scope")
	}
	if !t.ExpiresAt.IsZero() && now.After(t.ExpiresAt) {
		return fmt.Errorf("authorization for %q expired", t.AssetID)
	}
	ok := false
	for _, c := range classes {
		if c == t.Class {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("provider does not support class %s", t.Class)
	}
	return nil
}

func credentialFromEnv(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("authorized collection requires a credential environment variable")
	}
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return "", fmt.Errorf("credential environment variable is empty")
	}
	return v, nil
}

func boolPtr(v bool) *bool { return &v }

func evidenceRecord(assetID, collector, scope, key string, value bool, now time.Time, source domain.EvidenceSource) domain.EvidenceRecord {
	var expiry time.Time
	if !now.IsZero() {
		expiry = now.Add(netsec.DefaultEvidenceAge)
	}
	return domain.EvidenceRecord{
		ID:                 collector + ":" + key,
		Source:             source,
		CollectorID:        collector,
		AssetID:            assetID,
		ResourceID:         assetID + "/" + key,
		CollectedAt:        now,
		ExpiresAt:          expiry,
		Verification:       domain.Unverified,
		AuthorizationScope: scope,
		Integrity:          domain.Unverified,
		Confidence:         domain.ConfidenceLow,
		Limitations:        []string{"Collector output remains unverified until an independent receipt is checked."},
		Key:                key,
		Boolean:            boolPtr(value),
	}
}

func apiClient(t Target) *netsec.SafeAPIClient {
	origins := map[string]bool{}
	hosts := map[string]bool{}
	if t.Origin != "" {
		if u, err := url.Parse(t.Origin); err == nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				port = "443"
			}
			origins["https://"+net.JoinHostPort(strings.ToLower(u.Hostname()), port)] = true
			hosts[strings.ToLower(u.Hostname())] = true
		}
	}
	return &netsec.SafeAPIClient{
		AllowedOrigins: origins,
		AllowedHosts:   hosts,
		AllowedCIDRs:   t.AllowedCIDRs,
		AllowPrivate:   len(t.AllowedCIDRs) > 0,
		AllowLoopback:  t.AllowLoopback,
		TLSRootCAs:     t.TLSRootCAs,
		Timeout:        10 * time.Second,
		MinInterval:    time.Millisecond,
	}
}

func getJSON(ctx context.Context, t Target, path string, header http.Header) ([]byte, error) {
	if t.Origin == "" {
		return nil, fmt.Errorf("authorized origin is required")
	}
	url := strings.TrimRight(t.Origin, "/") + path
	return apiClient(t).FetchAuthorized(ctx, http.MethodGet, url, header, nil)
}
