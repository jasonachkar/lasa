//go:build darwin && !cgo

package darwin

// NativeCGOEnabled reports whether native macOS framework probes are compiled in.
const NativeCGOEnabled = false

// SIPStatus returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) SIPStatus() (SIPInfo, error) {
	return SIPInfo{}, ErrNativeUnavailable
}

// BootSecurity returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) BootSecurity() (BootSecurityInfo, error) {
	return BootSecurityInfo{}, ErrNativeUnavailable
}

// FileVaultStatus returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) FileVaultStatus() (FileVaultInfo, error) {
	return FileVaultInfo{}, ErrNativeUnavailable
}

// PFStatus returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) PFStatus() (PFInfo, error) {
	return PFInfo{}, ErrNativeUnavailable
}

// ListeningSockets returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) ListeningSockets(maxEntries int) ([]SocketEntry, bool, error) {
	return nil, false, ErrNativeUnavailable
}

// VerifyAppCodeSeal returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) VerifyAppCodeSeal(appPath string) (CodeSealInfo, error) {
	return CodeSealInfo{}, ErrNativeUnavailable
}

// TrustStoreAudit returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) TrustStoreAudit() (TrustStoreInfo, error) {
	return TrustStoreInfo{}, ErrNativeUnavailable
}

// InspectGatekeeperDB returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) InspectGatekeeperDB() (GatekeeperDBInfo, error) {
	return GatekeeperDBInfo{}, ErrNativeUnavailable
}

// InspectAuthDB returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) InspectAuthDB() (AuthDBInfo, error) {
	return AuthDBInfo{}, ErrNativeUnavailable
}

// InspectTCCDB returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) InspectTCCDB() (TCCAuditInfo, error) {
	return TCCAuditInfo{}, ErrNativeUnavailable
}

// ReadPreference returns ErrNativeUnavailable when built without CGo.
func (h *LiveHost) ReadPreference(domain, key string) (string, bool, error) {
	return "", false, ErrNativeUnavailable
}
