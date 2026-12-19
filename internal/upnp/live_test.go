package upnp

import (
	"context"
	"os"
	"testing"
	"time"
)

// Against the real router on this network:
//
//	UPNP_LIVE=1 go test -run Live -v ./internal/upnp            (read-only)
//	UPNP_LIVE=map go test -run Live -v ./internal/upnp          (also opens and closes a test port)
func TestLiveRouter(t *testing.T) {
	mode := os.Getenv("UPNP_LIVE")
	if mode == "" {
		t.Skip("set UPNP_LIVE=1 (read-only) or UPNP_LIVE=map")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	gw, err := Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := gw.ExternalIP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("router %s, service %s, our address %s, WAN address %s (%s)", gw.Host, gw.ServiceType, gw.LocalIP, ip, NATKind(ip))
	if mode != "map" {
		return
	}
	const port = 47913
	if err := gw.AddPortMapping(ctx, "UDP", port, port, "alatyr test", time.Minute); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Logf("opened UDP %d -> %s:%d", port, gw.LocalIP, port)
	if err := gw.DeletePortMapping(ctx, "UDP", port); err != nil {
		t.Fatalf("delete: %v", err)
	}
	t.Logf("closed UDP %d", port)
}
