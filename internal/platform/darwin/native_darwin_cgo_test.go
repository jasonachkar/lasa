//go:build darwin && cgo

package darwin

import (
	"errors"
	"os"
	"testing"
)

func TestLiveHostNativeCGOSmoke(t *testing.T) {
	h, err := NewLiveHost()
	if err != nil {
		t.Fatalf("NewLiveHost: %v", err)
	}

	sip, err := h.SIPStatus()
	if err != nil {
		t.Fatalf("SIPStatus: %v", err)
	}
	if got := DecodeSIPConfig(sip.Config); got != sip {
		t.Errorf("DecodeSIPConfig(0x%x) = %+v, want %+v", sip.Config, got, sip)
	}

	if boot, err := h.BootSecurity(); err != nil && !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("BootSecurity unexpected error: %v", err)
	} else if err == nil && !boot.PolicyKnown && !boot.BootArgsObserved {
		t.Errorf("BootSecurity returned empty struct with nil error: %+v", boot)
	}

	if fv, err := h.FileVaultStatus(); err != nil && !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("FileVaultStatus unexpected error: %v", err)
	} else if err == nil && fv.DataVolumesChecked <= 0 {
		t.Errorf("FileVaultStatus DataVolumesChecked = %d, want > 0", fv.DataVolumesChecked)
	}

	if _, err := h.PFStatus(); err == nil {
		t.Errorf("PFStatus unexpectedly succeeded without private pfvar definitions")
	}

	if socks, _, err := h.ListeningSockets(32); err != nil && !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("ListeningSockets(32) unexpected error: %v", err)
	} else if len(socks) > 32 {
		t.Errorf("ListeningSockets(32) returned %d entries", len(socks))
	}

	if _, err := h.VerifyAppCodeSeal("/Users/alice/Library/Keychains/login.keychain-db"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Errorf("VerifyAppCodeSeal privacy path = %v, want ErrPrivacyBlocked", err)
	}
	if _, statErr := os.Stat("/bin/ls"); statErr == nil {
		if seal, err := h.VerifyAppCodeSeal("/bin/ls"); err != nil {
			t.Errorf("VerifyAppCodeSeal(/bin/ls): %v", err)
		} else if !seal.SealChecked || !seal.SealValid {
			t.Errorf("VerifyAppCodeSeal(/bin/ls) = %+v, want SealChecked && SealValid", seal)
		}
	}

	audit, err := h.TrustStoreAudit()
	if err != nil {
		t.Fatalf("TrustStoreAudit: %v", err)
	}
	if audit.UnexpectedCustomRoots < 0 || audit.ExpiredTrusted < 0 || audit.WeakSigAlg < 0 ||
		audit.WeakKeySize < 0 || audit.UnmanagedMITMRoots < 0 || audit.CodeSignTrustOverrides < 0 {
		t.Errorf("TrustStoreAudit returned negative count: %+v", audit)
	}

	for _, dom := range []string{"com.apple.keychainaccess", "com.apple.mail"} {
		if _, _, err := h.ReadPreference(dom, "k"); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("ReadPreference(%q) = %v, want ErrPrivacyBlocked", dom, err)
		}
	}
	if v, ok, err := h.ReadPreference("", "k"); err != nil || ok || v != "" {
		t.Errorf("ReadPreference empty domain = (%q, %v, %v)", v, ok, err)
	}
	if v, ok, err := h.ReadPreference("com.apple.loginwindow", ""); err != nil || ok || v != "" {
		t.Errorf("ReadPreference empty key = (%q, %v, %v)", v, ok, err)
	}
	if _, _, err := h.ReadPreference("com.apple.loginwindow", "__lasa_nonexistent_test_key__"); err != nil {
		t.Errorf("ReadPreference non-existent key unexpected error: %v", err)
	}

	if gk, err := h.InspectGatekeeperDB(); err != nil {
		if !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("InspectGatekeeperDB unexpected error: %v", err)
		}
	} else if gk.Overrides < 0 {
		t.Errorf("InspectGatekeeperDB negative count: %+v", gk)
	}

	if auth, err := h.InspectAuthDB(); err != nil {
		if !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("InspectAuthDB unexpected error: %v", err)
		}
	} else if auth.UnexpectedHooks < 0 {
		t.Errorf("InspectAuthDB negative count: %+v", auth)
	}

	if tcc, err := h.InspectTCCDB(); err != nil {
		if !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("InspectTCCDB unexpected error: %v", err)
		}
	} else if tcc.FDAUntrusted < 0 || tcc.AccessibilityUntrusted < 0 || tcc.InputMonitoringUntrusted < 0 ||
		tcc.ScreenRecordingUntrusted < 0 || tcc.AutomationUntrusted < 0 || tcc.AVUntrusted < 0 {
		t.Errorf("InspectTCCDB negative count: %+v", tcc)
	}
}
