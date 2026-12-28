package cli

import (
	"errors"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/spf13/cobra"
)

func enrollmentKey(path string) (*evidence.PublicKeyRecord, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := storage.Read(path, 1<<16)
	if err != nil {
		return nil, errors.New("identity public key is unreadable")
	}
	rec, err := evidence.ParsePublicKeyRecord(raw)
	if err != nil || rec.Revoked || !rec.RevokedAt.IsZero() || rec.CreatedAt.After(time.Now().UTC()) {
		return nil, errors.New("invalid or revoked identity public key")
	}
	return &rec, nil
}

func fleetIssueCommand(statePath *string) *cobra.Command {
	var asset, class, scope, path, keyPath string
	var lifetime time.Duration
	cmd := &cobra.Command{
		Use: "issue", Short: "Create a private, one-time fleet enrollment invitation", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			key, err := enrollmentKey(keyPath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet issue", "--identity-key", err)
			}
			id := ""
			if key != nil {
				id = key.KeyID
			}
			if err = fleet.IssueInvitation(c.Context(), *statePath, path, asset, netsec.AssetClass(class), scope, id, lifetime); err != nil {
				return failure("CONFIG_INVALID", "fleet issue", "--output", err)
			}
			return write(c, []byte("Invitation saved privately. Enroll with --invitation and a separate enrollment credential.\n"), "")
		},
	}
	f := cmd.Flags()
	f.StringVar(&asset, "asset", "", "stable asset ID")
	f.StringVar(&class, "class", string(netsec.AssetLinuxServer), "asset class")
	f.StringVar(&scope, "scope", "", "authorized organization and project scope")
	f.StringVar(&path, "output", "", "new owner-only invitation file")
	f.StringVar(&keyPath, "identity-key", "", "host public key record (required for hosts)")
	f.DurationVar(&lifetime, "valid-for", 15*time.Minute, "invitation lifetime (1m to 24h)")
	return cmd
}
