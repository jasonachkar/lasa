// Package secureobs provides a local, reproducible SecureObs ingestion lab.
// It is a contract fixture for LASA, not a live SecureObs deployment.
package secureobs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
)

const maxPayload = 8 << 20

// Finding is a tenant-scoped finding lifecycle record.
type Finding struct {
	ID        string
	ControlID string
	Status    string
	Open      bool
}

// Asset is a tenant-scoped ingested host.
type Asset struct {
	HostID string
	ScanID string
}

type tenantState struct {
	assets   map[string]Asset
	findings map[string]Finding
	nonces   map[string]bool
	scans    map[string]bool
}

// Lab is an in-memory multi-tenant ingestion environment.
type Lab struct {
	mu      sync.Mutex
	tenants map[string]*tenantState
}

func NewLab() *Lab {
	return &Lab{tenants: map[string]*tenantState{}}
}

func (l *Lab) tenant(org string) *tenantState {
	st, ok := l.tenants[org]
	if !ok {
		st = &tenantState{assets: map[string]Asset{}, findings: map[string]Finding{}, nonces: map[string]bool{}, scans: map[string]bool{}}
		l.tenants[org] = st
	}
	return st
}

// IngestHost validates and stores a LASA host report for one organization.
func (l *Lab) IngestHost(org, token, nonce string, raw []byte) error {
	if org == "" || token == "" {
		return errors.New("organization credential required")
	}
	if len(raw) == 0 || len(raw) > maxPayload {
		return errors.New("payload exceeds bound")
	}
	snap, err := report.Decode(raw)
	if err != nil {
		return fmt.Errorf("schema validation failed: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.tenant(org)
	if nonce == "" || st.nonces[nonce] {
		return errors.New("replayed or missing nonce")
	}
	st.nonces[nonce] = true
	key := snap.Host.ID + "/" + snap.ScanID
	if st.scans[key] {
		return nil
	}
	st.scans[key] = true
	st.assets[snap.Host.ID] = Asset{HostID: snap.Host.ID, ScanID: snap.ScanID}
	for _, r := range snap.ControlResults {
		id := findingID(org, snap.Host.ID, r.ID)
		prev := st.findings[id]
		switch r.Status {
		case domain.ControlFail:
			st.findings[id] = Finding{ID: id, ControlID: r.ID, Status: string(r.Status), Open: true}
		case domain.ControlPass:
			if prev.ID != "" {
				prev.Open = false
				prev.Status = string(r.Status)
				st.findings[id] = prev
			}
		default:
			// UNKNOWN, missing, or rejected uploads never close a finding.
			if prev.ID != "" {
				st.findings[id] = prev
			}
		}
	}
	return nil
}

// Assets returns assets visible to one organization.
func (l *Lab) Assets(org string) []Asset {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.tenants[org]
	if st == nil {
		return nil
	}
	var out []Asset
	for _, a := range st.assets {
		out = append(out, a)
	}
	return out
}

// Findings returns findings visible to one organization.
func (l *Lab) Findings(org string) []Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.tenants[org]
	if st == nil {
		return nil
	}
	var out []Finding
	for _, f := range st.findings {
		out = append(out, f)
	}
	return out
}

func findingID(org, host, control string) string {
	sum := sha256.Sum256([]byte(org + "|" + host + "|" + control))
	return hex.EncodeToString(sum[:8])
}
