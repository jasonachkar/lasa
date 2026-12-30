package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SyncSettings records where fleet exports go. It holds no credential; the
// SecureObs CLI owns sign-in.
type SyncSettings struct {
	Auto          bool      `json:"auto,omitempty"`
	ProjectID     string    `json:"project_id,omitempty"`
	Environment   string    `json:"environment,omitempty"`
	RegisterAsset bool      `json:"register_asset,omitempty"`
	LastAttemptAt time.Time `json:"last_attempt_at,omitzero"`
	LastUploadAt  time.Time `json:"last_upload_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
}

// Uploader sends a redacted export through `secureobs findings upload`, which
// authenticates, converts and deduplicates it.
type Uploader struct {
	Executable string
	Run        func(ctx context.Context, name string, args []string) (exit int, detail string, err error)
	Backoff    func(attempt int) time.Duration
}

const (
	uploadAttempts = 3
	// Exit codes documented by the SecureObs CLI.
	secureObsAuth        = 5
	secureObsUnavailable = 8
)

// FindSecureObsCLI returns the absolute path of the SecureObs CLI. An explicit
// path must be absolute so the working directory cannot choose the program.
func FindSecureObsCLI(explicit string) (string, error) {
	if explicit != "" {
		if !filepath.IsAbs(explicit) {
			return "", fmt.Errorf("the SecureObs CLI path must be absolute")
		}
		return explicit, nil
	}
	found, err := exec.LookPath("secureobs")
	if err != nil || !filepath.IsAbs(found) {
		return "", fmt.Errorf("the SecureObs CLI (secureobs) was not found on PATH; install it or pass --secureobs-cli")
	}
	return found, nil
}

// Upload writes the export to a private temporary directory, uploads it, and
// retries only when SecureObs was unreachable. Uploads are idempotent.
func (u Uploader) Upload(ctx context.Context, export []byte, to SyncSettings) error {
	if strings.HasPrefix(to.ProjectID, "-") || strings.ContainsAny(to.ProjectID, "\r\n\x00") {
		return fmt.Errorf("invalid SecureObs project ID")
	}
	if strings.HasPrefix(to.Environment, "-") || strings.ContainsAny(to.Environment, "\r\n\x00") {
		return fmt.Errorf("invalid SecureObs environment name")
	}
	dir, err := os.MkdirTemp("", "lasa-sync-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "fleet.json")
	if err := os.WriteFile(path, export, 0o600); err != nil {
		return err
	}
	args := []string{"findings", "upload", path, "--format", "lasa-fleet", "-o", "json"}
	if to.ProjectID != "" {
		args = append(args, "--project-id", to.ProjectID)
	}
	if to.Environment != "" {
		args = append(args, "--environment", to.Environment)
	}
	if to.RegisterAsset {
		args = append(args, "--register-asset")
	}
	run, backoff := u.Run, u.Backoff
	if run == nil {
		run = runSecureObs
	}
	if backoff == nil {
		backoff = func(attempt int) time.Duration { return time.Duration(attempt*attempt) * 5 * time.Second }
	}
	for attempt := 1; ; attempt++ {
		exit, detail, err := run(ctx, u.Executable, args)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && exit == 0 {
			return nil
		}
		if exit != secureObsUnavailable || attempt == uploadAttempts {
			msg := fmt.Sprintf("SecureObs upload failed (exit %d): %s", exit, detail)
			if exit == secureObsAuth {
				msg += "; run `secureobs auth login` or set SECUREOBS_API_KEY"
			}
			return errors.New(msg)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff(attempt)):
		}
	}
}

func runSecureObs(ctx context.Context, name string, args []string) (int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- absolute path chosen by the operator; argv only, no shell
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	detail := strings.TrimSpace(stderr.String())
	if len(detail) > 500 {
		detail = detail[len(detail)-500:]
	}
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), detail, err
	case err != nil:
		return 1, err.Error(), err
	}
	return 0, detail, nil
}
