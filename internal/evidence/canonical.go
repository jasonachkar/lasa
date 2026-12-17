// Package evidence implements authenticated local evidence envelopes for LASA
// remediation journals, recovery artifacts, and snapshot manifests using
// Ed25519. Signatures establish authenticity against an independently trusted
// public key within a documented local trust boundary — they do NOT prove the
// host kernel was uncompromised.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	EnvelopeSchemaV1        = "lasa.evidence-envelope/v1"
	AlgEd25519              = "ed25519"
	PayloadJournal          = "remediation_journal"
	PayloadJournalEvent     = "remediation_journal_event"
	PayloadRollback         = "remediation_rollback_bundle"
	PayloadSnapshotManifest = "snapshot_evidence_manifest"
	PayloadPlan             = "remediation_plan"
	PayloadSuccessorAuth    = "remediation_successor_authorization"
)

// CanonicalDigest computes a deterministic SHA-256 hex digest over the
// canonical JSON representation of v (signature fields must already be excluded).
func CanonicalDigest(v any) (string, []byte, error) {
	raw, err := CanonicalJSON(v)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, nil
}

// CanonicalJSON marshals v to deterministic JSON with sorted object keys.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var node any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&node); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, node); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, node any) error {
	switch n := node.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if n {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(n.String())
	case float64:
		// Should not appear when UseNumber is set; fall back conservatively.
		fmt.Fprintf(buf, "%v", n)
	case string:
		enc, err := json.Marshal(n)
		if err != nil {
			return err
		}
		buf.Write(enc)
	case []any:
		buf.WriteByte('[')
		for i, el := range n {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, el); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encKey, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(encKey)
			buf.WriteByte(':')
			if err := writeCanonical(buf, n[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical JSON type %T", node)
	}
	return nil
}

// DomainSeparatedDigest binds payloadType to the canonical payload digest for
// signature domain separation across artifact types.
func DomainSeparatedDigest(payloadType, payloadDigest string) string {
	framed := "lasa.evidence.v1|" + strings.TrimSpace(payloadType) + "|" + strings.ToLower(strings.TrimSpace(payloadDigest))
	sum := sha256.Sum256([]byte(framed))
	return hex.EncodeToString(sum[:])
}
