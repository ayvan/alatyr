package router

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"alatyr/internal/dns"
	"alatyr/internal/rules"
	"alatyr/internal/store"
)

func TestProbeHTTPDirectAndLANBlock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, strings.Repeat("x", 5<<10))
	}))
	defer server.Close()
	target, err := ParseProbeURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{DNS: dns.New(nil, nil, dns.Config{})})
	cfg := store.DefaultRouting(nil)
	cfg.AllowLAN = true
	r.Configure(cfg, nil)
	got := r.ProbeHTTP(context.Background(), target)
	if got.Error != "" || got.Status != http.StatusOK || got.BytesRead != 4<<10 ||
		len(got.Routes) != 1 || got.Routes[0].Decision.Action != rules.Direct {
		t.Fatalf("direct HTTP probe: %+v", got)
	}

	cfg.AllowLAN = false
	r.Configure(cfg, nil)
	got = r.ProbeHTTP(context.Background(), target)
	if got.Error == "" || got.Status != 0 || len(got.Routes) != 1 || got.Routes[0].Decision.Action != rules.Block {
		t.Fatalf("blocked HTTP probe: %+v", got)
	}
}
