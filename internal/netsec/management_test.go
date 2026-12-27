package netsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDestinationScopeIsNotExpandedByPublicDNSOrMetadata(t *testing.T) {
	for _, tc := range []struct {
		ip, scope string
		allowed   bool
	}{
		{"203.0.113.4", "192.0.2.0/24", false},
		{"::ffff:203.0.113.4", "192.0.2.0/24", false},
		{"203.0.113.4", "203.0.113.0/24", true},
		{"10.0.0.8", "0.0.0.0/0", false},
		{"fd00::2", "::/0", false},
		{"fd00:ec2::254", "fd00:ec2::/64", false},
		{"169.254.169.254", "169.254.0.0/16", false},
		{"100.100.100.200", "100.100.100.0/24", false},
		{"168.63.129.16", "168.63.129.16/32", false},
		{"0.0.0.1", "0.0.0.0/8", false},
		{"255.255.255.255", "255.255.255.255/32", false},
		{"::ffff:127.0.0.1", "127.0.0.1/32", false},
		{"10.1.2.3", "10.0.0.0/8", true},
	} {
		c := SafeAPIClient{AllowedCIDRs: []string{tc.scope}}
		if err := c.validateIP(net.ParseIP(tc.ip)); (err == nil) != tc.allowed {
			t.Errorf("wrong decision for %s %s (allowed=%v)", tc.ip, tc.scope, err == nil)
		}
	}
	client := SafeAPIClient{AllowedOrigins: map[string]bool{"https://device.test:8443": true}, AllowedHosts: map[string]bool{"device.test": true}}
	if client.originAllowed("https://device.test:443", "device.test", "443") {
		t.Error("legacy hostname widened the approved port")
	}
}

func TestManagementPinRejectsChangedAddressEvenWithinScope(t *testing.T) {
	var reads atomic.Int32
	srv, roots, port := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reads.Add(1) }))
	defer srv.Close()
	resolver := &staticResolver{answers: map[string][]net.IP{"device.test": {net.ParseIP("127.0.0.2")}}, flip: []net.IP{net.ParseIP("127.0.0.1")}}
	base := "https://device.test:" + port
	c := SafeAPIClient{AllowedOrigins: map[string]bool{base: true}, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.0/8"}, Resolver: resolver, TLSRootCAs: roots}
	if _, err := c.FetchReadOnly(t.Context(), base+"/info"); err == nil || reads.Load() != 0 {
		t.Fatal("DNS change sent a request to an address outside the original answer")
	}
}

func TestApprovedOperationCannotRedirectOrSmuggleHeaders(t *testing.T) {
	var reads atomic.Int32
	srv, roots, port := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/not-authorized", http.StatusFound)
		case "/partial":
			w.WriteHeader(http.StatusPartialContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	base := "https://device.test:" + port
	c := SafeAPIClient{AllowedOrigins: map[string]bool{base: true}, AllowLoopback: true, TLSRootCAs: roots, MinInterval: time.Millisecond,
		Resolver: &staticResolver{answers: map[string][]net.IP{"device.test": {net.ParseIP("127.0.0.1")}}}}
	for _, tc := range []struct {
		path   string
		header http.Header
		body   []byte
		reads  int32
	}{
		{"/redirect", nil, nil, 1}, {"/partial", nil, nil, 1}, {"/api?token=Orchid033", nil, nil, 0},
		{"/api?offset=0&offset=2", nil, nil, 0}, {"/api#Orchid033", nil, nil, 0},
		{"/api/%2e%2e/other", nil, nil, 0}, {"/api/../other", nil, nil, 0},
		{"/info", http.Header{"X-HTTP-Method-Override": {"DELETE"}}, nil, 0},
		{"/info", http.Header{"Authorization": {strings.Repeat("X", 70<<10)}}, nil, 0},
		{"/info", http.Header{"Authorization": {"Orchid033\n"}}, nil, 0},
		{"/info", nil, []byte("ignored"), 0},
	} {
		reads.Store(0)
		_, err := c.FetchAuthorized(t.Context(), http.MethodGet, base+tc.path, tc.header, tc.body)
		if err == nil || reads.Load() != tc.reads {
			t.Errorf("unexpected authorization for %s (%d requests)", tc.path, reads.Load())
		}
		if err != nil && (strings.Contains(err.Error(), "device.test") || strings.Contains(err.Error(), "Orchid033")) {
			t.Error("diagnostic contained a destination or a credential")
		}
	}
}

type deadlineResolver struct{}

func (deadlineResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, fmt.Errorf("not covered by request timeout: private-site-407")
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestManagementTimeoutIncludesLookup(t *testing.T) {
	c := SafeAPIClient{AllowedHosts: map[string]bool{"device.test": true}, Resolver: deadlineResolver{}, Timeout: 10 * time.Millisecond}
	_, err := c.FetchReadOnly(context.Background(), "https://device.test/status")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DNS did not share the request deadline: %v", err)
	}
}

func TestRateLimitSerializesConcurrentAdmissions(t *testing.T) {
	const count = 4
	c := SafeAPIClient{MinInterval: 40 * time.Millisecond, MaxConcurrent: count}
	var wg sync.WaitGroup
	times := make([]time.Time, count)
	for i := range times {
		wg.Go(func() {
			if err := c.acquire(t.Context()); err != nil {
				t.Error(err)
				return
			}
			defer c.release()
			times[i] = time.Now()
		})
	}
	wg.Wait()
	slices.SortFunc(times, time.Time.Compare)
	if times[count-1].Sub(times[0]) < 2*c.MinInterval {
		t.Error("concurrent requests bypassed the minimum interval")
	}
}
