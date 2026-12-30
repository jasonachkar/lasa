package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/spf13/cobra"
)

// keysCommand manages offline-first Ed25519 signing identities and trusted
// public keys for authenticated local remediation evidence. Ordinary scanning
// never initializes or requires these keys.
func keysCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "keys",
		Short: "Manage local Ed25519 signing identities and trusted public keys for authenticated evidence",
		Long:  "Explicit operator-managed signing identity and trust-store operations for authenticated local remediation journals. Ordinary LASA scans remain read-only and never create signing state.",
		Example: "  lasa keys init --dir ~/.lasa/keys\n" +
			"  lasa keys export-public --dir ~/.lasa/keys --output pubkey.json\n" +
			"  lasa keys trust --dir ~/.lasa/keys --public-key pubkey.json\n" +
			"  lasa keys list --dir ~/.lasa/keys\n" +
			"  lasa keys revoke --dir ~/.lasa/keys --key-id ed25519:...",
	}

	var initDir, initComment string
	var initForce bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a new local Ed25519 signing identity in a private 0700 directory",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			abs, err := absKeyDir(initDir)
			if err != nil {
				return failure("CONFIG_INVALID", "validate", "--dir", err)
			}
			kp, err := evidence.InitSigningIdentity(abs, initComment, initForce, time.Now().UTC())
			if err != nil {
				return failure("EVIDENCE_KEY_FAILED", "init", abs, err)
			}
			raw, merr := json.MarshalIndent(kp.Record, "", "  ")
			if merr != nil {
				return merr
			}
			_, _ = fmt.Fprintf(c.ErrOrStderr(), "created signing identity %s in %s (private key never printed)\n", kp.Record.KeyID, abs)
			return write(c, append(raw, '\n'), "")
		},
	}
	initCmd.Flags().StringVar(&initDir, "dir", "", "absolute (or ~-expanded) 0700 directory for the signing identity")
	initCmd.Flags().StringVar(&initComment, "comment", "", "optional operator comment recorded with the public key")
	initCmd.Flags().BoolVar(&initForce, "force", false, "rotate by replacing an existing private key (refuses symlinks)")
	_ = initCmd.MarkFlagRequired("dir")

	var exportDir, exportOut string
	exportCmd := &cobra.Command{
		Use:   "export-public",
		Short: "Export the public key record for an existing signing identity",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			abs, err := absKeyDir(exportDir)
			if err != nil {
				return failure("CONFIG_INVALID", "validate", "--dir", err)
			}
			kp, err := evidence.LoadSigningIdentity(abs)
			if err != nil {
				return failure("EVIDENCE_KEY_FAILED", "load", abs, err)
			}
			if exportOut != "" {
				if err := evidence.ExportPublicKey(kp, exportOut); err != nil {
					return failure("EVIDENCE_KEY_FAILED", "export", exportOut, err)
				}
			}
			raw, merr := json.MarshalIndent(kp.Record, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, append(raw, '\n'), "")
		},
	}
	exportCmd.Flags().StringVar(&exportDir, "dir", "", "absolute (or ~-expanded) signing identity directory")
	exportCmd.Flags().StringVar(&exportOut, "output", "", "optional 0600 destination for the public key JSON")
	_ = exportCmd.MarkFlagRequired("dir")

	var trustDir, trustPub string
	trustCmd := &cobra.Command{
		Use:   "trust",
		Short: "Add or update an independently trusted public key in a trust store",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			abs, err := absKeyDir(trustDir)
			if err != nil {
				return failure("CONFIG_INVALID", "validate", "--dir", err)
			}
			rec, err := evidence.LoadPublicKeyRecord(trustPub)
			if err != nil {
				return failure("EVIDENCE_KEY_FAILED", "load_pubkey", trustPub, err)
			}
			if err := evidence.TrustPublicKey(abs, rec); err != nil {
				return failure("EVIDENCE_KEY_FAILED", "trust", abs, err)
			}
			raw, merr := json.MarshalIndent(rec, "", "  ")
			if merr != nil {
				return merr
			}
			_, _ = fmt.Fprintf(c.ErrOrStderr(), "trusted key %s in %s\n", rec.KeyID, abs)
			return write(c, append(raw, '\n'), "")
		},
	}
	trustCmd.Flags().StringVar(&trustDir, "dir", "", "absolute (or ~-expanded) trust-store directory")
	trustCmd.Flags().StringVar(&trustPub, "public-key", "", "path to lasa.evidence-pubkey/v1 JSON")
	_ = trustCmd.MarkFlagRequired("dir")
	_ = trustCmd.MarkFlagRequired("public-key")

	var listDir string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List trusted public key identities in a trust store",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			abs, err := absKeyDir(listDir)
			if err != nil {
				return failure("CONFIG_INVALID", "validate", "--dir", err)
			}
			ts, err := evidence.LoadTrustStore(abs)
			if err != nil {
				return failure("EVIDENCE_KEY_FAILED", "list", abs, err)
			}
			raw, merr := json.MarshalIndent(ts, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, append(raw, '\n'), "")
		},
	}
	listCmd.Flags().StringVar(&listDir, "dir", "", "absolute (or ~-expanded) trust-store directory")
	_ = listCmd.MarkFlagRequired("dir")

	var revokeDir, revokeID string
	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke trust in a previously trusted public key",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			abs, err := absKeyDir(revokeDir)
			if err != nil {
				return failure("CONFIG_INVALID", "validate", "--dir", err)
			}
			if err := evidence.RevokeTrustedKey(abs, revokeID, time.Now().UTC()); err != nil {
				return failure("EVIDENCE_KEY_FAILED", "revoke", revokeID, err)
			}
			_, _ = fmt.Fprintf(c.OutOrStdout(), "{\"revoked\":true,\"key_id\":%q}\n", revokeID)
			return nil
		},
	}
	revokeCmd.Flags().StringVar(&revokeDir, "dir", "", "absolute (or ~-expanded) trust-store directory")
	revokeCmd.Flags().StringVar(&revokeID, "key-id", "", "key_id fingerprint to revoke")
	_ = revokeCmd.MarkFlagRequired("dir")
	_ = revokeCmd.MarkFlagRequired("key-id")

	c.AddCommand(initCmd, exportCmd, trustCmd, listCmd, revokeCmd)
	return c
}

// evidenceCommand verifies signed local evidence envelopes against explicit trust.
func evidenceCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "evidence",
		Short: "Verify authenticated local evidence envelopes",
		Long:  "Verify Ed25519-signed LASA evidence envelopes against an independently trusted public key. A valid signature from an unknown key is never treated as trusted.",
	}

	var inputPath, trustedKey, trustStore, expectedType string
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify a signed evidence envelope JSON file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := storage.Read(inputPath, report.MaxInput)
			if err != nil {
				return failure("EVIDENCE_VERIFY_FAILED", "read", inputPath, err)
			}
			ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1"}
			if strings.TrimSpace(trustStore) != "" {
				abs, aerr := absKeyDir(trustStore)
				if aerr != nil {
					return failure("CONFIG_INVALID", "validate", "--trust-store-dir", aerr)
				}
				store, serr := evidence.LoadTrustStore(abs)
				if serr != nil {
					return failure("EVIDENCE_VERIFY_FAILED", "trust_store", abs, serr)
				}
				ts = store
			}
			if strings.TrimSpace(trustedKey) != "" {
				rec, rerr := evidence.LoadPublicKeyRecord(trustedKey)
				if rerr != nil {
					return failure("EVIDENCE_VERIFY_FAILED", "trusted_key", trustedKey, rerr)
				}
				for _, existing := range ts.Keys {
					if existing.KeyID == rec.KeyID && existing.Revoked {
						return failure("EVIDENCE_UNTRUSTED", "trusted_key", trustedKey, fmt.Errorf("trusted key %q is revoked in trust store and cannot be re-trusted via --trusted-key", rec.KeyID))
					}
				}
				ts.Keys = append(ts.Keys, rec)
			}
			if len(ts.Keys) == 0 {
				return failure("CONFIG_INVALID", "validate", "--trusted-key", fmt.Errorf("provide --trusted-key or --trust-store-dir"))
			}
			schema, serr := peekJSONSchema(raw)
			if serr != nil {
				return failure("EVIDENCE_VERIFY_FAILED", "decode", inputPath, serr)
			}
			var res evidence.VerifyResult
			switch schema {
			case domain.SchemaVersion:
				if cmd.Flags().Changed("payload-type") && expectedType != evidence.PayloadSnapshotManifest {
					return failure("CONFIG_INVALID", "validate", "--payload-type", fmt.Errorf("report requires %s", evidence.PayloadSnapshotManifest))
				}
				snap, err := report.Decode(raw)
				if err != nil {
					return failure("EVIDENCE_VERIFY_FAILED", "decode", inputPath, err)
				}
				if err := remediation.VerifyReportManifest(&snap, "", ts); err != nil {
					return failure("EVIDENCE_UNTRUSTED", "verify", inputPath, err)
				}
				detail := "Signed remediation evidence subset verified"
				if snap.EvidenceManifest.EvidenceDigestSchema == remediation.FullReportDigestVersion {
					detail = "Signature verified for the complete report"
				}
				if snap.Reassessed() {
					detail = "Signed endorsement of mixed-time evidence verified"
				}
				res = evidence.VerifyResult{Status: evidence.SigTrusted, Trusted: true, PayloadType: evidence.PayloadSnapshotManifest, Detail: detail}
			case evidence.EnvelopeSchemaV1:
				if len(raw) > remediation.MaxPlanBytes {
					return fmt.Errorf("oversized envelope")
				}
				var env evidence.Envelope
				if err := remediation.StrictDecodeJSON(raw, &env); err != nil {
					return failure("EVIDENCE_VERIFY_FAILED", "decode_envelope", inputPath, err)
				}
				wantType := strings.TrimSpace(expectedType)
				if wantType == "" {
					return failure("CONFIG_INVALID", "validate", "--payload-type", fmt.Errorf("--payload-type is required to enforce envelope domain separation"))
				}
				res = evidence.VerifyEnvelope(env, wantType, ts)
			case "lasa.remediation-journal/v1":
				if len(raw) > remediation.MaxPlanBytes {
					return fmt.Errorf("oversized journal")
				}
				var journal remediation.ExecutionJournal
				if err := remediation.StrictDecodeJSON(raw, &journal); err != nil {
					return failure("EVIDENCE_VERIFY_FAILED", "decode_journal", inputPath, err)
				}
				_, vr, aerr := remediation.AuthenticateJournal(journal, ts)
				res = vr
				if aerr != nil && res.Detail == "" {
					res.Detail = aerr.Error()
				}
			default:
				return failure("EVIDENCE_VERIFY_FAILED", "schema", inputPath, fmt.Errorf("unsupported artifact schema %q", schema))
			}
			out, merr := json.MarshalIndent(res, "", "  ")
			if merr != nil {
				return merr
			}
			if werr := write(cmd, append(out, '\n'), ""); werr != nil {
				return werr
			}
			if !res.Trusted {
				return failure("EVIDENCE_UNTRUSTED", "verify", inputPath, fmt.Errorf("%s: %s", res.Status, res.Detail))
			}
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&inputPath, "input", "", "signed LASA report, envelope or journal")
	verifyCmd.Flags().StringVar(&trustedKey, "trusted-key", "", "path to lasa.evidence-pubkey/v1 JSON")
	verifyCmd.Flags().StringVar(&trustStore, "trust-store-dir", "", "absolute (or ~-expanded) trust-store directory")
	verifyCmd.Flags().StringVar(&expectedType, "payload-type", evidence.PayloadJournal, "expected payload_type for domain separation")
	_ = verifyCmd.MarkFlagRequired("input")

	c.AddCommand(verifyCmd)
	return c
}

func absKeyDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", fmt.Errorf("key directory is required")
	}
	if strings.HasPrefix(dir, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, dir[2:])
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func peekJSONSchema(raw []byte) (string, error) {
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return "", err
	}
	if strings.TrimSpace(head.Schema) == "" {
		return "", fmt.Errorf("artifact schema field is missing")
	}
	return head.Schema, nil
}
