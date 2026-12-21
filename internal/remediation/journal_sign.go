package remediation

import (
	"fmt"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

// signJournalEnvelope signs the typed canonical journal body without re-parsing
// through encoding/json into any (which would risk float64 integer loss).
// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func signJournalEnvelope(kp *evidence.KeyPair, journal ExecutionJournal, hostID string, now time.Time, seq uint64, prev string) (evidence.Envelope, error) {
	if kp == nil {
		return evidence.Envelope{}, fmt.Errorf("signing identity unavailable")
	}
	unsigned := journal
	unsigned.EvidenceEnvelope = nil
	if len(unsigned.Events) > 0 {
		stripped := make([]ExecutionLifecycleEvent, len(unsigned.Events))
		copy(stripped, unsigned.Events)
		for i := range stripped {
			stripped[i].EvidenceEnvelope = nil
		}
		unsigned.Events = stripped
	}
	return evidence.SignPayload(kp, evidence.PayloadJournal, unsigned, hostID, now, seq, prev)
}
