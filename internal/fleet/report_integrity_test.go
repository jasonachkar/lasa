package fleet

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/remediation"
)

func receivingFleet(t *testing.T, class netsec.AssetClass, now time.Time) (*State, *evidence.KeyPair, string) {
	t.Helper()
	st := &State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	tok, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	enrolled := now.Add(-6 * 24 * time.Hour)
	if err = st.Enroll("host:lab", class, "lab", tok, "24h", 7*24*time.Hour, enrolled); err != nil {
		t.Fatal(err)
	}
	key, err := evidence.GenerateKeyPair("lab", enrolled)
	if err != nil {
		t.Fatal(err)
	}
	if hostClass(class) {
		if err = st.BindIdentity("host:lab", key.Record); err != nil {
			t.Fatal(err)
		}
	}
	return st, key, tok
}

func TestFleetRejectsPartialManifestAndExpiredAuthorization(t *testing.T) {
	now := time.Now().UTC()
	st, key, tok := receivingFleet(t, netsec.AssetLinuxServer, now)
	path := filepath.Join(t.TempDir(), "host.json")
	writeSignedFixture(t, path, "host:lab", "scan-0", "FAIL", now, key, remediation.SnapshotEvidenceDigestVersion)
	if err := st.SubmitReport("host:lab", tok, "nonce", path, now); err == nil {
		t.Error("v2 remediation evidence cannot authenticate the verdict")
	}
	writeSignedHostReport(t, path, "host:lab", "scan-1", "FAIL", now, key)
	st.Devices[0].ExpiresAt = now
	if err := st.SubmitReport("host:lab", tok, "n2", path, now); err == nil {
		t.Error("accepted precisely at expiry")
	}
	st.Devices[0].ExpiresAt = now.Add(time.Hour)
	writeSignedHostReport(t, path, "host:lab", "scan-2", "FAIL", st.Devices[0].EnrolledAt.Add(-time.Hour), key)
	st.Settings.StaleAfter = (7 * 24 * time.Hour).String()
	if err := st.SubmitReport("host:lab", tok, "n3", path, now); err == nil {
		t.Error("accepted report before enrollment")
	}
}

func TestFleetSignaturesCoverVerdictAndArchitecture(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct{ from, to string }{{`"FAIL"`, `"PASS"`}, {`"amd64"`, `"arm64"`}} {
		st, key, tok := receivingFleet(t, netsec.AssetLinuxServer, now)
		path := filepath.Join(t.TempDir(), "host.json")
		writeSignedHostReport(t, path, "host:lab", "scan-A", "FAIL", now.Add(-time.Minute), key)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		altered := bytes.Replace(raw, []byte(tc.from), []byte(tc.to), 1)
		if bytes.Equal(raw, altered) {
			t.Fatal("fixture did not change")
		}
		if err = os.WriteFile(path, altered, 0600); err != nil {
			t.Fatal(err)
		}
		if err = st.SubmitReport("host:lab", tok, "test-nonce", path, now); err == nil || st.Devices[0].LastVerdict != "" {
			t.Errorf("accepted report with altered %s", tc.from)
		}
	}
}

func TestFleetRejectsUnsignedDeviceReportAndIncompatibleHost(t *testing.T) {
	now := time.Now().UTC()
	for _, class := range []netsec.AssetClass{netsec.AssetFirewall, netsec.AssetMacOSWorkstation} {
		st, key, tok := receivingFleet(t, class, now)
		path := filepath.Join(t.TempDir(), "host.json")
		if class == netsec.AssetFirewall {
			if err := os.WriteFile(path, unsignedHostReport("host:lab", "scan-A", now), 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			writeSignedHostReport(t, path, "host:lab", "scan-A", "FAIL", now, key)
		}
		if err := st.SubmitReport("host:lab", tok, "test-nonce", path, now); err == nil {
			t.Errorf("accepted host report for incompatible class %s", class)
		}
	}
}

func TestFleetRequiresFreshMonotonicReports(t *testing.T) {
	now := time.Now().UTC()
	for _, dt := range []time.Duration{-73 * time.Hour, time.Hour} {
		st, key, tok := receivingFleet(t, netsec.AssetLinuxServer, now)
		path := filepath.Join(t.TempDir(), "host.json")
		writeSignedHostReport(t, path, "host:lab", "scan-A", "FAIL", now.Add(dt), key)
		if err := st.SubmitReport("host:lab", tok, "test-nonce", path, now); err == nil {
			t.Errorf("accepted scan with invalid age %v", dt)
		}
	}
	st, key, tok := receivingFleet(t, netsec.AssetLinuxServer, now)
	path := filepath.Join(t.TempDir(), "host.json")
	at := now.Add(-2 * time.Hour)
	writeSignedHostReport(t, path, "host:lab", "scan-A", "FAIL", at, key)
	if err := st.SubmitReport("host:lab", tok, "test-nonce", path, now); err != nil {
		t.Fatal(err)
	}
	if !st.Devices[0].LastAssessedAt.Equal(at) {
		t.Error("intake moved evidence collection time forward")
	}
	writeSignedHostReport(t, path, "host:lab", "scan-A", "PASS", now, key)
	if err := st.SubmitReport("host:lab", tok, "another-nonce", path, now); err == nil {
		t.Error("reused scan identifier accepted")
	}
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Error("rejected intake changed historical verdict")
	}
}
