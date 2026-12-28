package deviceprovider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestUniFiScopeAndPagination(t *testing.T) {
	const site = "12345678-1234-1234-1234-123456789abc"
	const broadcast = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const another = "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff"
	path := "/proxy/network/integration/v1/sites/" + site + "/wifi/broadcasts"
	for _, mode := range []string{"over budget", "inconsistent counts", "bad ID", "conflicting detail", "two pages", "missing enabled", "missing detail", "missing count"} {
		t.Run(mode, func(t *testing.T) {
			server, roots, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-API-KEY") == "" || r.Method != "GET" {
					t.Error("unauthorized request")
				}
				if r.URL.Path == "/proxy/network/integration/v1/info" {
					_, _ = w.Write([]byte(`{"applicationVersion":"10.6.109"}`))
					return
				}
				if !strings.HasPrefix(r.URL.Path, path) {
					t.Errorf("unexpected controller scope %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				first := `{"id":"` + broadcast + `","enabled":true,"securityConfiguration":{"type":"WPA3_PERSONAL"}}`
				second := `{"id":"` + another + `","enabled":true,"securityConfiguration":{"type":"OPEN"}}`
				if r.URL.Path == path {
					switch mode {
					case "over budget":
						fmt.Fprintf(w, `{"offset":0,"count":1,"totalCount":10000,"data":[%s]}`, first)
					case "inconsistent counts":
						fmt.Fprintf(w, `{"offset":0,"count":2,"totalCount":2,"data":[%s]}`, first)
					case "missing count":
						fmt.Fprintf(w, `{"data":[%s]}`, first)
					case "missing enabled":
						fmt.Fprintf(w, `{"offset":0,"count":1,"totalCount":1,"data":[%s]}`, strings.Replace(first, `"enabled":true,`, "", 1))
					case "two pages":
						if r.URL.Query().Get("offset") == "1" {
							fmt.Fprintf(w, `{"offset":1,"count":1,"totalCount":2,"data":[%s]}`, second)
						} else {
							fmt.Fprintf(w, `{"offset":0,"count":1,"totalCount":2,"data":[%s]}`, first)
						}
					default:
						fmt.Fprintf(w, `{"offset":0,"count":1,"totalCount":1,"data":[%s]}`, first)
					}
					return
				}
				switch {
				case mode == "missing detail":
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				case mode == "conflicting detail":
					_, _ = w.Write([]byte(strings.Replace(first, "WPA3_PERSONAL", "OPEN", 1)))
				case mode == "bad ID" || strings.HasSuffix(r.URL.Path, another):
					_, _ = w.Write([]byte(second))
				default:
					_, _ = w.Write([]byte(first))
				}
			})
			defer server.Close()
			t.Setenv("UNIFI_SITE_TOKEN", "fixture")
			r, err := (UniFi{}).Collect(t.Context(), Target{
				AssetID: "ap", Scope: "lab", Class: netsec.AssetWirelessAP, Origin: origin, Authorized: true, SiteID: site,
				CredentialEnv: "UNIFI_SITE_TOKEN", TLSRootCAs: roots, AllowedCIDRs: []string{"127.0.0.1/32"}, AllowLoopback: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, ok := evidenceMap(r)["dev.wifi.strong_security"]
			if mode == "two pages" {
				if !ok || got {
					t.Fatalf("missed weak second page %+v", r)
				}
			} else if ok {
				t.Errorf("accepted incomplete settings %v", got)
			}
		})
	}
}
