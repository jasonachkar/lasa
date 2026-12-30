package fleet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCLI struct {
	exits   []int
	calls   [][]string
	payload []byte
}

func (f *fakeCLI) run(_ context.Context, _ string, args []string) (int, string, error) {
	f.calls = append(f.calls, args)
	f.payload, _ = os.ReadFile(args[2])
	code := f.exits[0]
	f.exits = f.exits[1:]
	if code != 0 {
		return code, "server said no", errors.New("exit")
	}
	return 0, "", nil
}

func uploader(f *fakeCLI) Uploader {
	return Uploader{Executable: "/opt/secureobs", Run: f.run, Backoff: func(int) time.Duration { return 0 }}
}

func TestUploadPassesTheReportAndOptionsToSecureObs(t *testing.T) {
	f := &fakeCLI{exits: []int{0}}
	err := uploader(f).Upload(context.Background(), []byte(`{"a":1}`), SyncSettings{ProjectID: "p1", Environment: "lab", RegisterAsset: true})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.calls[0], " ")
	for _, want := range []string{"findings upload ", "--format lasa-fleet", "--project-id p1", "--environment lab", "--register-asset", "-o json"} {
		if !strings.Contains(got, want) {
			t.Errorf("arguments %q lack %q", got, want)
		}
	}
	if string(f.payload) != `{"a":1}` {
		t.Fatalf("payload = %s", f.payload)
	}
	if _, err := os.Stat(f.calls[0][2]); !os.IsNotExist(err) {
		t.Fatal("temporary report left behind")
	}
}

func TestUploadRetriesOnlyTransientFailures(t *testing.T) {
	f := &fakeCLI{exits: []int{8, 8, 0}}
	if err := uploader(f).Upload(context.Background(), []byte(`{}`), SyncSettings{}); err != nil || len(f.calls) != 3 {
		t.Fatalf("err=%v calls=%d", err, len(f.calls))
	}
	f = &fakeCLI{exits: []int{8, 8, 8, 0}}
	if err := uploader(f).Upload(context.Background(), []byte(`{}`), SyncSettings{}); err == nil || len(f.calls) != 3 {
		t.Fatalf("must give up after 3 attempts: err=%v calls=%d", err, len(f.calls))
	}
	f = &fakeCLI{exits: []int{5, 0}}
	err := uploader(f).Upload(context.Background(), []byte(`{}`), SyncSettings{})
	if err == nil || len(f.calls) != 1 || !strings.Contains(err.Error(), "secureobs auth login") {
		t.Fatalf("auth failure: err=%v calls=%d", err, len(f.calls))
	}
}

func TestUploadHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeCLI{exits: []int{8, 0}}
	u := uploader(f)
	u.Backoff = func(int) time.Duration { cancel(); return time.Hour }
	if err := u.Upload(ctx, []byte(`{}`), SyncSettings{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestFindSecureObsCLI(t *testing.T) {
	if _, err := FindSecureObsCLI("relative/secureobs"); err == nil {
		t.Fatal("expected relative explicit path to be rejected")
	}
	abs := filepath.Join(t.TempDir(), "secureobs")
	if got, err := FindSecureObsCLI(abs); err != nil || got != abs {
		t.Fatalf("FindSecureObsCLI(abs) = (%q, %v), want (%q, nil)", got, err, abs)
	}
	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)
	if _, err := FindSecureObsCLI(""); err == nil {
		t.Fatal("expected error when secureobs is absent from PATH")
	}
}

func TestUploadRejectsOptionLikeValues(t *testing.T) {
	f := &fakeCLI{exits: []int{0}}
	for _, s := range []SyncSettings{
		{ProjectID: "--dry-run"},
		{Environment: "--api-url=https://evil.example"},
		{ProjectID: "proj\ninjected"},
		{Environment: "prod\x00x"},
	} {
		if err := uploader(f).Upload(context.Background(), []byte(`{}`), s); err == nil {
			t.Fatalf("expected error for %+v", s)
		}
		if len(f.calls) != 0 {
			t.Fatalf("CLI must not be invoked for %+v", s)
		}
	}
}
