//go:build !linux

package remediation

import "fmt"

// ApplyPlan requires native Linux descriptor enforcement on non-Linux hosts.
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
