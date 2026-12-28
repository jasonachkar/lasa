package windows

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

type extMockProvider struct {
	*winplat.MemoryProvider
	sigStatus  winplat.SignatureStatus
	sigErr     error
	secCleared int
	sysCleared int
	evtErr     error
	members    []winplat.LocalGroupMember
	groupErr   error
	blVolumes  []winplat.BitLockerVolumeStatus
	blErr      error
	wmiSubs    winplat.WMISubscriptionSummary
	wmiErr     error
}

func (m *extMockProvider) VerifyFileSignature(path string) (winplat.SignatureStatus, error) {
	if m.sigErr != nil {
		return winplat.SignatureStatus{}, m.sigErr
	}
	st := m.sigStatus
	st.Path = path
	return st, nil
}

func (m *extMockProvider) CountLogClearEvents(_ int) (int, int, error) {
	return m.secCleared, m.sysCleared, m.evtErr
}

func (m *extMockProvider) ListLocalGroupMembers(_ string) ([]winplat.LocalGroupMember, error) {
	return m.members, m.groupErr
}

func (m *extMockProvider) QueryBitLockerVolumes() ([]winplat.BitLockerVolumeStatus, error) {
	return m.blVolumes, m.blErr
}

func (m *extMockProvider) QueryWMISubscriptions() (winplat.WMISubscriptionSummary, error) {
	return m.wmiSubs, m.wmiErr
}

func TestWindowsExtendedNativeAPIsObservedAndHonestFallback(t *testing.T) {
	base := winplat.NewMemoryProvider()
	base.Services = []winplat.ServiceInfo{
		{Name: "Svc1", Account: "LocalSystem", BinaryPath: `"C:\Windows\System32\svchost.exe" -k netsvcs`},
	}
	base.Apps = []winplat.InstalledApp{
		{Name: "App1", UninstallString: `"C:\Program Files\App1\uninstall.exe"`},
	}

	ext := &extMockProvider{
		MemoryProvider: base,
		sigStatus: winplat.SignatureStatus{
			Signed: true, CatalogSigned: true, CryptographicValid: true, SignerTrusted: true,
			VerificationMethod: "winverifytrust_catalog",
		},
		secCleared: 1,
		sysCleared: 2,
		members: []winplat.LocalGroupMember{
			{SID: "S-1-5-21-1-500", Name: "Administrator", Resolved: true},
			{SID: "S-1-5-21-1-1099", Resolved: false},
		},
		blVolumes: []winplat.BitLockerVolumeStatus{
			{DriveLetter: "C:", IsOSVolume: true, ProtectionStatus: 1, HasTPMProtector: true, TPMProtectorObserved: true},
			{DriveLetter: "D:", IsOSVolume: false, ProtectionStatus: 0},
		},
		wmiSubs: winplat.WMISubscriptionSummary{FilterCount: 1, ConsumerCount: 1, BindingCount: 1},
	}

	byKey := map[string]domain.Observation{}
	for _, c := range []interface {
		Collect(context.Context) domain.Batch
	}{
		WorkstationPolicyStorageCollector{Provider: ext},
		PersistenceIntegritySSHCollector{Provider: ext},
		WorkloadsVirtAccountsCollector{Provider: ext},
	} {
		b := c.Collect(context.Background())
		for _, o := range b.Observations {
			byKey[o.Key] = o
		}
	}

	want := map[string]string{
		"win.exec.unsigned_privileged_exes_count":     "0",
		"win.pkg.unsigned_program_files_count":        "0",
		"win.int.unsigned_system32_binaries_count":    "0",
		"win.int.security_log_cleared_count":          "3",
		"win.int.orphaned_privileged_sids_count":      "1",
		"win.acct.local_admin_count":                  "2",
		"win.pers.wmi_suspicious_subscriptions_count": "1",
		"win.stor.bitlocker_os_protected":             "true",
		"win.stor.bitlocker_fixed_protected":          "false",
		"win.stor.bitlocker_tpm_protector":            "true",
	}
	for k, w := range want {
		o, ok := byKey[k]
		if !ok || o.State != domain.Observed || o.Value != w {
			t.Errorf("%s: got state=%s value=%q, want Observed %q", k, o.State, o.Value, w)
		}
	}

	// Verify API unavailability and access denial produce honest Unknown (never 0/PASS).
	deniedBase := winplat.NewMemoryProvider()
	deniedBase.Services = base.Services
	deniedBase.Apps = base.Apps
	denied := &extMockProvider{
		MemoryProvider: deniedBase,
		sigErr:         winplat.ErrAPIUnavailable,
		evtErr:         winplat.ErrAccessDenied,
		groupErr:       winplat.ErrAccessDenied,
		blErr:          winplat.ErrAPIUnavailable,
		wmiErr:         winplat.ErrAccessDenied,
	}

	b := (PersistenceIntegritySSHCollector{Provider: denied}).Collect(context.Background())
	for _, o := range b.Observations {
		switch o.Key {
		case "win.int.unsigned_system32_binaries_count", "win.int.security_log_cleared_count", "win.int.orphaned_privileged_sids_count", "win.pers.wmi_suspicious_subscriptions_count":
			if o.State != domain.Unknown {
				t.Errorf("denied %s expected Unknown, got %s (%q)", o.Key, o.State, o.Value)
			}
		}
	}
}

type partialSigMockProvider struct {
	*extMockProvider
	failPaths     map[string]error
	unsigned      map[string]bool
	completeTrust bool
}

func (m *partialSigMockProvider) VerifyFileSignature(path string) (winplat.SignatureStatus, error) {
	if err, ok := m.failPaths[path]; ok {
		return winplat.SignatureStatus{}, err
	}
	signed := !m.unsigned[path]
	st := winplat.SignatureStatus{
		Path:               path,
		Signed:             signed,
		EmbeddedSigned:     signed,
		VerificationMethod: "winverifytrust_embedded",
	}
	if signed && m.completeTrust {
		st.CryptographicValid = true
		st.SignerTrusted = true
	}
	return st, nil
}

func TestWindowsPartialAuthenticodeCannotEstablishSignedPass(t *testing.T) {
	base := winplat.NewMemoryProvider()
	p := &partialSigMockProvider{
		extMockProvider: &extMockProvider{MemoryProvider: base},
		failPaths:       map[string]error{},
		unsigned:        map[string]bool{},
	}
	b := (PersistenceIntegritySSHCollector{Provider: p}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "win.int.unsigned_system32_binaries_count" {
			if o.State == domain.Observed && o.Value == "0" {
				t.Fatalf("partial Authenticode information must not produce a fully verified signature PASS: %+v", o)
			}
			if o.State != domain.Unknown {
				t.Fatalf("incomplete Authenticode verification must remain UNKNOWN, got %+v", o)
			}
			return
		}
	}
	t.Fatal("missing win.int.unsigned_system32_binaries_count observation")
}

func TestWindowsPartialSignatureCoverageNeverReportsZeroPass(t *testing.T) {
	base := winplat.NewMemoryProvider()
	p := &partialSigMockProvider{
		extMockProvider: &extMockProvider{
			MemoryProvider: base,
			wmiSubs:        winplat.WMISubscriptionSummary{BindingCount: 0, Truncated: true},
		},
		failPaths:     map[string]error{`C:\Windows\System32\lsass.exe`: winplat.ErrAccessDenied},
		unsigned:      map[string]bool{},
		completeTrust: true,
	}
	b := (PersistenceIntegritySSHCollector{Provider: p}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["win.int.unsigned_system32_binaries_count"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPartialEvidence {
		t.Fatalf("partial scan with 0 failures MUST return Unknown(PARTIAL_EVIDENCE), got %+v", o)
	}
	if o := byKey["win.pers.wmi_suspicious_subscriptions_count"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPartialEvidence {
		t.Fatalf("truncated WMI scan with 0 bindings MUST return Unknown(PARTIAL_EVIDENCE), got %+v", o)
	}

	// Now one verified unsigned binary establishes FAIL even when another binary is unavailable.
	p.unsigned[`C:\Windows\System32\cmd.exe`] = true
	b2 := (PersistenceIntegritySSHCollector{Provider: p}).Collect(context.Background())
	for _, o := range b2.Observations {
		if o.Key == "win.int.unsigned_system32_binaries_count" {
			if o.State != domain.Observed || o.Value != "1" || o.Completeness != "partial" {
				t.Fatalf("verified unsigned binary must report Observed=1 partial, got %+v", o)
			}
		}
	}
}
