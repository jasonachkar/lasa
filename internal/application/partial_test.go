package application

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestUnreadInputsMarkOnlyTheObservationsDrawnFromThem(t *testing.T) {
	obs := []domain.Observation{{Key: "priv.polkit_writable_rules"}, {Key: "sudo.installed"}, {Key: "workload.nginx.legacy_tls"}, {Key: "svc.writable_unit_files"}}
	markPartial(obs, []string{"etc/polkit-1/rules.d", "etc/nginx/conf.d/x.conf"})
	want := []string{domain.CompletenessPartial, "", domain.CompletenessPartial, ""}
	for i, o := range obs {
		if o.Completeness != want[i] {
			t.Errorf("%s: completeness %q, want %q", o.Key, o.Completeness, want[i])
		}
	}
}
