package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

const (
	// FullReportDigestVersion binds the complete single-scan report. Legacy v2
	// signatures authenticate only the remediation subset and cannot attest a verdict.
	FullReportDigestVersion = "lasa.snapshot-evidence-digest/v4"
	// Refreshed reports authenticate the complete normalized report, including
	// per-control times and collector receipts outside the v2 remediation subset.
	RefreshedDigestVersion          = "lasa.snapshot-evidence-digest/v3"
	SnapshotEvidenceDigestVersion   = "lasa.snapshot-evidence-digest/v2"
	SnapshotEvidenceDigestVersionV1 = "lasa.snapshot-evidence-digest/v1"
)

// snapshotEvidenceCanon is the deterministic, versioned representation of the
// immutable report fields relevant to remediation verification. It establishes
// content binding of the originating before snapshot to a plan — not independent
// trust or authenticity.
type snapshotEvidenceCanon struct {
	Schema            string                       `json:"schema"`
	ScanID            string                       `json:"scan_id"`
	Profile           string                       `json:"profile"`
	Started           string                       `json:"started,omitempty"`
	Completed         string                       `json:"completed"`
	HostID            string                       `json:"host_id"`
	BootID            string                       `json:"boot_id"`
	OS                string                       `json:"os"`
	Scope             string                       `json:"scope"`
	MountNamespace    string                       `json:"mount_namespace"`
	UserNamespace     string                       `json:"user_namespace"`
	PIDNamespace      string                       `json:"pid_namespace"`
	PlatformEnv       string                       `json:"platform_environment,omitempty"`
	PlatformDistro    string                       `json:"platform_distro,omitempty"`
	Baseline          string                       `json:"baseline,omitempty"`
	PolicyFingerprint string                       `json:"policy_fingerprint,omitempty"`
	PolicyFPVersion   string                       `json:"policy_fingerprint_version,omitempty"`
	Coverage          []snapshotCoverageCanon      `json:"coverage"`
	Files             []snapshotFileCanon          `json:"files"`
	Observations      []snapshotObservationCanon   `json:"observations"`
	ControlResults    []snapshotControlResultCanon `json:"control_results"`
}

type snapshotCoverageCanon struct {
	Collector  string `json:"collector"`
	Complete   bool   `json:"complete"`
	Attempted  int    `json:"attempted"`
	Successful int    `json:"successful"`
	Scope      string `json:"scope,omitempty"`
}

type snapshotACLEntryCanon struct {
	Tag     string `json:"tag"`
	ID      uint32 `json:"id,omitempty"`
	Perms   uint8  `json:"perms"`
	Default bool   `json:"default,omitempty"`
}

type snapshotFileCanon struct {
	ID             string                  `json:"id"`
	Path           string                  `json:"path"`
	Inode          uint64                  `json:"inode"`
	Device         uint64                  `json:"device"`
	Mode           uint32                  `json:"mode"`
	UID            uint32                  `json:"uid"`
	GID            uint32                  `json:"gid"`
	ACL            string                  `json:"acl"`
	ACLEntries     []snapshotACLEntryCanon `json:"acl_entries,omitempty"`
	Capabilities   string                  `json:"capabilities,omitempty"`
	MountNamespace string                  `json:"mount_namespace,omitempty"`
	FSType         int64                   `json:"fs_type,omitempty"`
	MountID        uint64                  `json:"mount_id,omitempty"`
	Kind           string                  `json:"kind"`
}

type snapshotObservationCanon struct {
	Subject    string `json:"subject"`
	ResourceID string `json:"resource_id,omitempty"`
	Key        string `json:"key"`
	Value      string `json:"value"`
	State      string `json:"state"`
	Collector  string `json:"collector"`
	At         string `json:"at,omitempty"`
}

type snapshotControlResultCanon struct {
	ID               string                     `json:"id"`
	Status           string                     `json:"status"`
	ResourceOutcomes []snapshotResourceOutCanon `json:"resource_outcomes,omitempty"`
}

type snapshotResourceOutCanon struct {
	ResourceID   string `json:"resource_id"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceName string `json:"resource_name,omitempty"`
	Status       string `json:"status"`
}

// ComputeSnapshotEvidenceDigest retains the v2 plan binding for unsigned and
// historically signed inputs. New reports use their full signed representation.
func ComputeSnapshotEvidenceDigest(snap *domain.Snapshot) (string, error) {
	if snap != nil && (snap.Reassessed() || snap.EvidenceManifest != nil && snap.EvidenceManifest.EvidenceDigestSchema == FullReportDigestVersion) {
		return ComputeReportDigest(snap)
	}
	return computeSnapshotEvidenceDigestVersion(snap, SnapshotEvidenceDigestVersion)
}

// ComputeReportDigest signs the complete, normalized report exactly as exported.
// Only the self-referential manifest is excluded. Distinct digest domains prevent
// substituting a refreshed endorsement for a single locally collected scan.
func ComputeReportDigest(snap *domain.Snapshot) (string, error) {
	if snap == nil {
		return "", fmt.Errorf("snapshot unavailable for report digest")
	}
	version := FullReportDigestVersion
	if snap.Reassessed() {
		version = RefreshedDigestVersion
	}
	if err := validateFileIdentities(snap); err != nil {
		return "", err
	}
	cp := *snap
	cp.EvidenceManifest = nil
	h := sha256.New()
	h.Write([]byte(version + "\x00"))
	if err := json.NewEncoder(h).Encode(cp); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validateFileIdentities(snap *domain.Snapshot) error {
	type identity struct {
		path, namespace string
		device, inode   uint64
	}
	seen := make(map[identity]bool, len(snap.Files))
	for _, f := range snap.Files {
		key := identity{f.Path, f.MountNamespace, f.Device, f.Inode}
		if seen[key] {
			return fmt.Errorf("ambiguous duplicate file records for path %q (device=%d inode=%d)", f.Path, f.Device, f.Inode)
		}
		seen[key] = true
	}
	return nil
}

func computeSnapshotEvidenceDigestVersion(snap *domain.Snapshot, schema string) (string, error) {
	if snap == nil {
		return "", fmt.Errorf("snapshot unavailable for evidence digest")
	}
	switch schema {
	case SnapshotEvidenceDigestVersion, SnapshotEvidenceDigestVersionV1:
	default:
		return "", fmt.Errorf("unsupported snapshot evidence digest schema %q", schema)
	}
	canon := snapshotEvidenceCanon{
		Schema:         schema,
		ScanID:         snap.ScanID,
		Profile:        snap.Profile,
		Completed:      formatCanonTime(snap.Completed),
		HostID:         snap.Host.ID,
		BootID:         snap.Host.BootID,
		OS:             snap.Host.OS,
		Scope:          snap.Host.Scope,
		MountNamespace: snap.Host.MountNamespace,
		UserNamespace:  snap.Host.UserNamespace,
		PIDNamespace:   snap.Host.PIDNamespace,
	}
	if schema == SnapshotEvidenceDigestVersion {
		canon.Started = formatCanonTime(snap.Started)
		if snap.Platform != nil {
			canon.PlatformEnv = snap.Platform.Environment
			canon.PlatformDistro = snap.Platform.DistroID
		}
	}
	if snap.Assessment != nil {
		canon.Baseline = snap.Assessment.Baseline
		canon.PolicyFingerprint = snap.Assessment.PolicyFingerprint
		canon.PolicyFPVersion = snap.Assessment.PolicyFingerprintVersion
	}
	for _, c := range snap.Coverage {
		canon.Coverage = append(canon.Coverage, snapshotCoverageCanon{
			Collector: c.Collector, Complete: c.Complete,
			Attempted: c.Attempted, Successful: c.Successful, Scope: c.Scope,
		})
	}
	sort.Slice(canon.Coverage, func(i, j int) bool {
		if canon.Coverage[i].Collector != canon.Coverage[j].Collector {
			return canon.Coverage[i].Collector < canon.Coverage[j].Collector
		}
		return canon.Coverage[i].Scope < canon.Coverage[j].Scope
	})
	if err := validateFileIdentities(snap); err != nil {
		return "", err
	}
	for _, f := range snap.Files {
		entry := snapshotFileCanon{
			ID: f.ID, Path: f.Path, Inode: f.Inode, Device: f.Device,
			Mode: f.Mode, UID: f.UID, GID: f.GID, ACL: string(f.ACL),
			Capabilities: f.Capabilities, MountNamespace: f.MountNamespace,
			FSType: f.FSType, MountID: f.MountID, Kind: f.Kind,
		}
		if schema == SnapshotEvidenceDigestVersion {
			for _, ae := range f.ACLEntries {
				entry.ACLEntries = append(entry.ACLEntries, snapshotACLEntryCanon{
					Tag: ae.Tag, ID: ae.ID, Perms: ae.Perms, Default: ae.Default,
				})
			}
			sort.Slice(entry.ACLEntries, func(i, j int) bool {
				if entry.ACLEntries[i].Default != entry.ACLEntries[j].Default {
					return !entry.ACLEntries[i].Default && entry.ACLEntries[j].Default
				}
				if entry.ACLEntries[i].Tag != entry.ACLEntries[j].Tag {
					return entry.ACLEntries[i].Tag < entry.ACLEntries[j].Tag
				}
				return entry.ACLEntries[i].ID < entry.ACLEntries[j].ID
			})
		}
		canon.Files = append(canon.Files, entry)
	}
	sort.Slice(canon.Files, func(i, j int) bool {
		if canon.Files[i].Path != canon.Files[j].Path {
			return canon.Files[i].Path < canon.Files[j].Path
		}
		if canon.Files[i].MountNamespace != canon.Files[j].MountNamespace {
			return canon.Files[i].MountNamespace < canon.Files[j].MountNamespace
		}
		if canon.Files[i].Device != canon.Files[j].Device {
			return canon.Files[i].Device < canon.Files[j].Device
		}
		return canon.Files[i].Inode < canon.Files[j].Inode
	})
	for _, o := range snap.Observations {
		if o.Key != "file.metadata" && o.Key != "file.acl_present" && o.Key != "file.capability" &&
			!strings.HasPrefix(o.Key, "fs.") {
			continue
		}
		canon.Observations = append(canon.Observations, snapshotObservationCanon{
			Subject: o.Subject, ResourceID: o.ResourceID, Key: o.Key, Value: o.Value, State: string(o.State),
			Collector: o.Collector, At: formatCanonTime(o.At),
		})
	}
	sort.Slice(canon.Observations, func(i, j int) bool {
		if canon.Observations[i].Subject != canon.Observations[j].Subject {
			return canon.Observations[i].Subject < canon.Observations[j].Subject
		}
		if canon.Observations[i].Key != canon.Observations[j].Key {
			return canon.Observations[i].Key < canon.Observations[j].Key
		}
		if canon.Observations[i].At != canon.Observations[j].At {
			return canon.Observations[i].At < canon.Observations[j].At
		}
		return canon.Observations[i].Value < canon.Observations[j].Value
	})
	for _, cr := range snap.ControlResults {
		entry := snapshotControlResultCanon{ID: cr.ID, Status: string(cr.Status)}
		for _, ro := range cr.ResourceOutcomes {
			entry.ResourceOutcomes = append(entry.ResourceOutcomes, snapshotResourceOutCanon{
				ResourceID: ro.ResourceID, ResourceType: ro.ResourceType,
				ResourceName: ro.ResourceName, Status: string(ro.Status),
			})
		}
		sort.Slice(entry.ResourceOutcomes, func(i, j int) bool {
			return entry.ResourceOutcomes[i].ResourceID < entry.ResourceOutcomes[j].ResourceID
		})
		canon.ControlResults = append(canon.ControlResults, entry)
	}
	sort.Slice(canon.ControlResults, func(i, j int) bool {
		return canon.ControlResults[i].ID < canon.ControlResults[j].ID
	})

	digest, _, err := evidence.CanonicalDigest(canon)
	return digest, err
}

func formatCanonTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
