package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/fleet"
)

func TestFleetOneTimeInvitationScopeIdentityAndSecrecy(t *testing.T) {
	base := filepath.Join(t.TempDir(), "fleet")
	state := filepath.Join(base, "state.json")
	invite := filepath.Join(base, "enroll.once")
	k := func(f string) string {
		kp, err := evidence.GenerateKeyPair("local", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(base, f)
		raw, err := json.Marshal(kp.Record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := fleet.Init(t.Context(), state, "lab", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	key, other := k("first.pub"), k("other.pub")
	t.Setenv("LASA_ENROLL_TOKEN", "fixture-enrollment")
	var logs strings.Builder
	run := func(cmd string, args ...string) error {
		out, diagnostic, err := runFleetCLI(t, append([]string{"fleet", cmd, "--state", state, "--scope", "lab"}, args...)...)
		logs.WriteString(out)
		logs.WriteString(diagnostic)
		if err != nil {
			logs.WriteString(err.Error())
		}
		return err
	}
	args := []string{"--asset", "one", "--identity-key", key, "--output", invite}
	if err := run("issue", args...); err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(invite)
	if err != nil || len(bytes.TrimSpace(secret)) < 43 {
		t.Fatal("missing private credential")
	}
	if run("issue", args...) == nil {
		t.Fatal("replaced ticket")
	}
	if raw, err := os.ReadFile(state); err != nil || bytes.Contains(raw, bytes.TrimSpace(secret)) {
		t.Fatal("plaintext credential in registry")
	}
	for _, args := range [][]string{{"--asset", "one", "--identity-key", other, "--invitation", invite}, {"--asset", "two", "--identity-key", key, "--invitation", invite}, {"--asset", "one", "--identity-key", key}, {"--asset", "one", "--identity-key", key, "--class", "linux_workstation", "--invitation", invite}} {
		if run("enroll", args...) == nil {
			t.Error("invitation scope bypass")
		}
	}
	redeem := []string{"--asset", "one", "--identity-key", key, "--invitation", invite}
	if err := run("enroll", redeem...); err != nil {
		t.Fatal(err)
	}
	if run("enroll", redeem...) == nil {
		t.Fatal("reused ticket")
	}
	if strings.Contains(logs.String(), strings.TrimSpace(string(secret))) || strings.Contains(logs.String(), "fixture-enrollment") {
		t.Fatal("credential logged")
	}
}
