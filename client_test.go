package ipdatum

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "fixtures", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestClientAllEndpointsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-RateLimit-Limit", "1000")
		w.Header().Set("X-RateLimit-Remaining", "996")
		w.Header().Set("X-Lookup-Ms", "2")

		switch r.URL.RequestURI() {
		case "/v1/ip", "/v1/ip/88.198.47.21":
			_, _ = w.Write(loadFixture(t, "ip_city.json"))
		case "/v1/ip/192.168.1.1":
			_, _ = w.Write(loadFixture(t, "ip_bogon.json"))
		case "/v1/ip/2606:4700:4700::1111", "/v1/ip/2606%3A4700%3A4700%3A%3A1111":
			_, _ = w.Write(loadFixture(t, "ip_v6.json"))
		case "/v1/ip/batch":
			_, _ = w.Write(loadFixture(t, "batch_mixed.json"))
		case "/v1/asn/AS15169":
			_, _ = w.Write(loadFixture(t, "asn_15169.json"))
		case "/v1/dns?q=8.8.8.8":
			_, _ = w.Write(loadFixture(t, "dns_reverse.json"))
		case "/v1/dns?q=ipdatum.com":
			_, _ = w.Write(loadFixture(t, "dns_forward.json"))
		case "/v1/whois/8.8.8.8":
			_, _ = w.Write(loadFixture(t, "whois_ip.json"))
		case "/v1/health":
			_, _ = w.Write(loadFixture(t, "health.json"))
		case "/v1/ip/4.2.9.0":
			w.Header().Set("Retry-After", "90")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited","message":"Quota exceeded"}`))
		case "/v1/ip/5.0.2.0":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html>502 Bad Gateway</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer srv.Close()

	client := NewClient(WithBaseURL(srv.URL), WithAPIKey("ipd_go_key"))
	ctx := context.Background()

	selfRes, err := client.Lookup(ctx, "")
	if err != nil {
		t.Fatalf("Lookup empty: %v", err)
	}
	if selfRes.Location.City == nil || *selfRes.Location.City != "Falkenstein" {
		t.Fatalf("unexpected city: %+v", selfRes.Location)
	}
	if rl := client.LastRateLimit(); rl == nil || rl.Remaining == nil || *rl.Remaining != 996 {
		t.Fatalf("unexpected rate limit: %+v", rl)
	}

	bogon, err := client.Lookup(ctx, "192.168.1.1")
	if err != nil || !bogon.Bogon || bogon.Location.City != nil || bogon.Network.ASN != nil {
		t.Fatalf("bogon decode failed: res=%+v err=%v", bogon, err)
	}

	v6, err := client.Lookup(ctx, "2606:4700:4700::1111")
	if err != nil || v6.IPVersion != 6 || !v6.Security.IsAnycast {
		t.Fatalf("ipv6 lookup failed: res=%+v err=%v", v6, err)
	}

	batch, err := client.Batch(ctx, []string{"8.8.8.8", "1.1.1.0/24"})
	if err != nil || batch.Count != 2 || batch.Results[0].IsError() || !batch.Results[1].IsError() {
		t.Fatalf("batch failed: res=%+v err=%v", batch, err)
	}

	asnRes, err := client.ASN(ctx, "AS15169")
	if err != nil || asnRes.ASN != 15169 || len(asnRes.RDAP) == 0 {
		t.Fatalf("asn failed: res=%+v err=%v", asnRes, err)
	}

	if r, err := client.DNS(ctx, "8.8.8.8"); err != nil || r.Mode != "reverse_ptr" {
		t.Fatalf("dns reverse failed: res=%+v err=%v", r, err)
	}
	if r, err := client.DNS(ctx, "ipdatum.com"); err != nil || r.Mode != "forward_host" {
		t.Fatalf("dns forward failed: res=%+v err=%v", r, err)
	}
	if r, err := client.WHOIS(ctx, "8.8.8.8"); err != nil || r.QueryType != "ip" || len(r.RDAP) == 0 {
		t.Fatalf("whois failed: res=%+v err=%v", r, err)
	}
	if r, err := client.Health(ctx); err != nil || r.Status != "ok" {
		t.Fatalf("health failed: res=%+v err=%v", r, err)
	}

	if _, err := client.Lookup(ctx, "../health"); err == nil {
		t.Fatal("expected traversal error")
	}
	if _, err := client.WHOIS(ctx, "8.8.8.0/24"); err == nil {
		t.Fatal("expected CIDR path error")
	}
	if _, err := client.Batch(ctx, nil); err == nil {
		t.Fatal("expected empty batch error")
	}

	_, err = client.Lookup(ctx, "4.2.9.0")
	if !IsRateLimited(err) {
		t.Fatalf("expected rate limited error, got %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.RetryAfter == nil || *apiErr.RetryAfter != 90 {
		t.Fatalf("expected RetryAfter=90, got %+v", apiErr)
	}

	_, err = client.Lookup(ctx, "5.0.2.0")
	if !errors.As(err, &apiErr) || apiErr.Status != 502 || !strings.Contains(apiErr.Body, "Bad Gateway") {
		t.Fatalf("expected 502 HTML body preserved, got %+v", apiErr)
	}
}
