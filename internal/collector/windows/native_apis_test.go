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
		sigStatus:      winplat.SignatureStatus{Signed: true, CatalogSigned: true, VerificationMethod: "winverifytrust_catalog"},
		secCleared:     1,
		sysCleared:     2,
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
