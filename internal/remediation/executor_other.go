//go:build !linux

package remediation

import (
	"fmt"
	"time"
)

// RollbackOptions governs explicitly authorized, host-bound rollback execution.
type RollbackOptions struct {
	LocalHost                             *HostBinding
	RecoveryDir                           string
	Policy                                TrustedOperationPolicy
	Force                                 bool
	SigningKeyDir                         string
	TrustStoreDir                         string
	TrustedKeyPath                        string
	SuccessorAuthorizationPath            string
	AllowEmergencyUnauthenticatedRecovery bool
	Now                                   func() time.Time
}

// ApplyPlan requires native Linux openat2/descriptor enforcement on non-Linux hosts.
func ApplyPlan(p Plan, opts ApplyOptions) ([]ExecutionRecord, error) {
	if err := ValidatePlan(p, opts); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("HOST_UNSUPPORTED: controlled Linux remediation requires a native Linux host")
}

// Rollback requires native Linux descriptor enforcement on non-Linux hosts.
func Rollback(bundlePath string) (ExecutionRecord, error) {
	return ExecutionRecord{}, fmt.Errorf("HOST_UNSUPPORTED: controlled Linux remediation rollback requires a native Linux host")
}

// RollbackWithOptions requires native Linux descriptor enforcement on non-Linux hosts.
func RollbackWithOptions(bundlePath string, opts RollbackOptions) (ExecutionRecord, error) {
	return ExecutionRecord{}, fmt.Errorf("HOST_UNSUPPORTED: controlled Linux remediation rollback requires a native Linux host")
}
