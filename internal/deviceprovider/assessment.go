package deviceprovider

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// Assessment keeps authenticated measurements distinct from inventory hints.
// An empty or partially measured baseline cannot be labeled PASS.
type Assessment struct {
	Asset        netsec.Asset
	Controls     []netsec.DeviceControlResult
	Verdict      domain.Verdict
	Observations map[string]string
	Limitations  []string
}

var envRef = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

func lookup(id string) (Provider, error) {
	for _, p := range Registry() {
		if p.ID() == id {
			return p, nil
		}
	}
	return nil, errors.New("unknown device integration")
}

// ValidateBinding checks the exact provider configuration without contacting
// the endpoint, looking up its name or retrieving credentials.
func ValidateBinding(id string, t Target) error {
	p, err := lookup(id)
	if err != nil {
		return err
	}
	if !slices.Contains(p.SupportedClasses(), t.Class) {
		return errors.New("integration is not available for this asset class")
	}
	if p.Capabilities().OfflineImport {
		if !filepath.IsAbs(t.ImportPath) || filepath.Clean(t.ImportPath) != t.ImportPath || t.Origin != "" || len(t.AllowedCIDRs) != 0 || t.SiteID != "" || t.CredentialEnv != "" || t.UsernameEnv != "" || t.PrivacyEnv != "" {
			return errors.New("offline providers require an absolute local import path and no management credentials")
		}
		return nil
	}
	if t.ImportPath != "" || len(t.AllowedCIDRs) == 0 || !envRef.MatchString(t.CredentialEnv) {
		return errors.New("remote integrations require an origin, destination CIDR and credential reference")
	}
	if err := netsec.ValidateManagementScope(t.AllowedCIDRs); err != nil {
		return err
	}
	if t.UsernameEnv != "" && (!envRef.MatchString(t.UsernameEnv) || t.UsernameEnv == t.CredentialEnv) {
		return errors.New("invalid username reference")
	}
	if t.SiteID != "" && (id != "unifi-api" || !unifiUUID(t.SiteID)) {
		return errors.New("supply a valid UniFi site UUID only for the UniFi integration")
	}
	if t.PrivacyEnv != "" && (id != "snmpv3-readonly" || !envRef.MatchString(t.PrivacyEnv) || t.PrivacyEnv == t.UsernameEnv) {
		return errors.New("invalid SNMPv3 privacy reference")
	}
	switch id {
	case "snmpv3-readonly", "opnsense-api", "mikrotik-rest":
		if t.UsernameEnv == "" {
			return errors.New("integration requires a read-only username reference")
		}
	case "printer-https":
	default:
		if t.UsernameEnv != "" {
			return errors.New("this provider uses a token without a username")
		}
	}
	// Scheduled reads must not let a registry field redirect unrelated
	// environment secrets to a device. Use a dedicated provider namespace.
	for _, ref := range []string{t.UsernameEnv, t.CredentialEnv, t.PrivacyEnv} {
		if ref != "" && !approvedReference(id, ref) {
			return errors.New("use a dedicated LASA_DEVICE_ or provider-specific environment reference")
		}
	}
	client := apiClient(t)
	if id == "snmpv3-readonly" {
		host, _, err := snmpTarget(t.Origin)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); ip != nil {
			return client.CheckManagementOrigin("https://" + net.JoinHostPort(host, "443"))
		}
		return nil
	}
	return client.CheckManagementOrigin(t.Origin)
}

// The mapping is deliberately narrower than SupportedEvidence. A remote
// action, a site setting, version data or reachability cannot by themselves
// verify effective forwarding, AP enforcement, product support or isolation.
func measurableKeys(id string, class netsec.AssetClass) []string {
	var keys []string
	switch id {
	case "mikrotik-rest":
		if class == netsec.AssetRouter {
			keys = []string{"dev.mgmt.encrypted_only", "dev.snmp.legacy_disabled", "dev.dns.open_resolver_disabled"}
		}
	case "printer-https":
		keys = []string{"dev.printer.legacy_protocols_disabled"}
	}
	return keys
}

// Assess always selects a built-in implementation. Offline assertions cannot
// enter the authenticated read path, even with a forged verification field.
func Assess(ctx context.Context, id string, t Target) (Assessment, error) {
	var out Assessment
	if err := ValidateBinding(id, t); err != nil {
		return out, err
	}
	p, err := lookup(id)
	if err != nil {
		return out, err
	}
	started := time.Now().UTC()
	if err := p.Authorize(t); err != nil {
		return out, err
	}
	if t.ExpiresAt.IsZero() || !started.Before(t.ExpiresAt) || !p.Capabilities().ReadOnly {
		return out, errors.New("authorized read requires a current, expiring grant")
	}
	if id == "lasa-agent" {
		return out, errors.New("LASA host reports require authenticated fleet intake")
	}
	keys := measurableKeys(id, t.Class)
	if len(keys) == 0 {
		r, err := p.Collect(ctx, t)
		if err != nil {
			return out, err
		}
		out.Observations, out.Limitations = r.Observations, r.Limitations
		out.Asset = netsec.Asset{ID: t.AssetID, Class: t.Class, ClassificationState: netsec.ClassUnknown, Enrollment: netsec.EnrollmentEnrolled, Evidence: r.Evidence, LastObserved: r.CollectedAt, EvidenceSource: string(domain.SourceIntegration)}
		if p.Capabilities().OfflineImport {
			out.Asset.EvidenceSource = string(domain.SourceOffline)
		}
	} else {
		client := apiClient(t)
		t.session = &readSession{client: client}
		grant := netsec.DeviceGrant{AssetID: t.AssetID, Class: t.Class, ResourceID: t.AssetID, CollectorID: id, Scope: t.Scope, Keys: keys, ValidFrom: started, ExpiresAt: t.ExpiresAt}
		asset, err := client.MeasureHTTPS(ctx, grant, func(ctx context.Context) ([]netsec.LiveMeasurement, error) {
			r, err := p.Collect(ctx, t)
			if err != nil {
				return nil, err
			}
			out.Observations, out.Limitations = r.Observations, r.Limitations
			records, err := p.Normalize(r)
			if err != nil {
				return nil, err
			}
			var measured []netsec.LiveMeasurement
			for _, rec := range records {
				if !slices.Contains(keys, rec.Key) {
					continue
				}
				if r.ProviderID != id || r.AssetID != t.AssetID || rec.Source != domain.SourceIntegration || rec.AssetID != t.AssetID ||
					rec.CollectorID != id || rec.AuthorizationScope != t.Scope || rec.CollectedAt.Before(started) || !rec.CollectedAt.Equal(r.CollectedAt) || rec.ResourceID != t.AssetID+"/"+rec.Key {
					return nil, errors.New("provider measurement does not match the live request")
				}
				measured = append(measured, netsec.LiveMeasurement{Key: rec.Key, Boolean: rec.Boolean, Count: rec.Count})
			}
			return measured, nil
		})
		if err != nil {
			return out, err
		}
		out.Asset = asset
	}
	if err := ctx.Err(); err != nil {
		return Assessment{}, err
	}
	now := time.Now().UTC()
	if !now.Before(t.ExpiresAt) {
		return Assessment{}, errors.New("management grant expired during collection")
	}
	out.Controls = netsec.AssessDeviceControlsAt(out.Asset, now)
	out.Verdict = domain.VerdictInconclusive
	passed := 0
	for _, r := range out.Controls {
		switch r.Status {
		case domain.ControlFail:
			out.Verdict = domain.VerdictFail
		case domain.ControlPass:
			passed++
		}
	}
	if len(out.Controls) > 0 && passed == len(out.Controls) {
		out.Verdict = domain.VerdictPass
	}
	return out, nil
}

var providerPrefixes = map[string][]string{
	"opnsense-api":    {"OPN_", "OPNSENSE_", "LASA_FW_"},
	"mikrotik-rest":   {"MT_", "MIKROTIK_", "ROUTEROS_"},
	"printer-https":   {"PRN_", "PRINTER_"},
	"proxmox-api":     {"PVE_", "PROXMOX_"},
	"vsphere-api":     {"VS_", "VSPHERE_", "VMWARE_"},
	"unifi-api":       {"UNIFI_"},
	"snmpv3-readonly": {"SNMP_", "SNMPV3_"},
	"https-readonly":  {"HTTPS_", "LASA_API_"},
}

func approvedReference(id, ref string) bool {
	if strings.HasPrefix(ref, "LASA_DEVICE_") {
		return true
	}
	for _, prefix := range providerPrefixes[id] {
		if strings.HasPrefix(ref, prefix) {
			return true
		}
	}
	return false
}
