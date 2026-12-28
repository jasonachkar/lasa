package explain_test

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
)

func fullCatalog() domain.Snapshot {
	snap := fixture("windows", nil)
	results, assessed, _ := assessment.Evaluate(&snap, assessment.Options{})
	snap.ControlResults, snap.Assessment = results, &assessed
	return snap
}

func BenchmarkColdIndexAndFirstDetail(b *testing.B) {
	snap := fullCatalog()
	b.ReportAllocs()
	for b.Loop() {
		explain.New(snap).Control(snap.ControlResults[0].ID)
	}
}

func BenchmarkRepeatedSelection(b *testing.B) {
	snap := fullCatalog()
	service := explain.New(snap)
	service.Control(snap.ControlResults[0].ID)
	b.ReportAllocs()
	for b.Loop() {
		service.Control(snap.ControlResults[0].ID)
	}
}

func BenchmarkEveryControl(b *testing.B) {
	snap := fullCatalog()
	b.ReportAllocs()
	for b.Loop() {
		service := explain.New(snap)
		for _, r := range snap.ControlResults {
			service.Control(r.ID)
		}
	}
}
