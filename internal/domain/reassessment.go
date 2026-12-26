package domain

import "time"

// Reassessment records the latest independent receipt for a targeted control.
// The enclosing snapshot's scan ID, completed time and coverage remain those
// of the full assessment. A new receipt replaces the last, bounding history.
type Reassessment struct {
	OriginalAt     time.Time          `json:"original_at"`
	LatestAt       time.Time          `json:"latest_at"`
	ScanID         string             `json:"scan_id"`
	ScannerVersion string             `json:"scanner_version"`
	BootID         string             `json:"boot_id,omitempty"`
	Profile        string             `json:"profile"`
	OriginalStatus ControlStatus      `json:"original_status"`
	PreviousStatus ControlStatus      `json:"previous_status"`
	UpdatedStatus  ControlStatus      `json:"updated_status"`
	Collectors     []CollectorReceipt `json:"collectors"`
	EvidenceIDs    []string           `json:"evidence_ids"`
	ResourceIDs    []string           `json:"resource_ids"`
}

type CollectorReceipt struct {
	ID        string    `json:"id"`
	Version   string    `json:"version"`
	Completed time.Time `json:"completed"`
	Complete  bool      `json:"complete"`
}

func (s Snapshot) Reassessed() bool {
	for _, c := range s.ControlResults {
		if c.Reassessment != nil {
			return true
		}
	}
	return false
}
