package firewall

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error)           { return "", fs.ErrNotExist }
func (m memReader) Names(string, int) ([]string, bool, error) { return nil, false, fs.ErrNotExist }

func TestFirewallUFWActiveAndDefaultDeny(t *testing.T) {
	root := memReader{files: map[string]string{
		"etc/ufw/ufw.conf": "ENABLED=yes\n",
		"etc/default/ufw":  "DEFAULT_INPUT_POLICY=\"DROP\"\n",
	}}
	failRun := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no bin") }
	b := (Collector{Root: root, Run: failRun, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["firewall.active"].Value != "true" || obs["firewall.default_input_deny"].Value != "true" {
		t.Fatalf("expected active UFW with DROP policy, got %+v", obs)
	}
}

func TestFirewallNftablesLiveRuleset(t *testing.T) {
	nftRun := func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if bin == "/usr/sbin/nft" {
			return []byte("table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    ct state established,related accept\n  }\n}\n"), nil
		}
		return nil, errors.New("not found")
	}
	b := (Collector{Root: memReader{}, Run: nftRun, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["firewall.active"].Value != "true" || obs["firewall.backend"].Value != "nftables" || obs["firewall.default_input_deny"].Value != "true" {
		t.Fatalf("expected active nftables policy drop, got %+v", obs)
	}
}
