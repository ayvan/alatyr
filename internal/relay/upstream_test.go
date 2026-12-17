package relay

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/net/dns/dnsmessage"

	"alatyr/internal/awgconf"
	"alatyr/internal/router"
	"alatyr/internal/rules"
	"alatyr/internal/store"
)

func TestUpstreamHandshakesWithoutTraffic(t *testing.T) {
	serverKey, serverPub, err := awgconf.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, clientPub, err := awgconf.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverHex, _ := awgconf.KeyToHex(serverKey)
	clientPubHex, _ := awgconf.KeyToHex(clientPub)
	serverIP := netip.MustParseAddr("10.8.0.1")
	dnsIPs := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	serverTun, serverNet, err := netstack.CreateNetTUN(append([]netip.Addr{serverIP}, dnsIPs...), nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, "server: "))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=10.8.0.2/32\n", serverHex, clientPubHex)); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	raw, err := server.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var port string
	for line := range strings.SplitSeq(raw, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
			break
		}
	}
	if port == "" {
		t.Fatal("server has no UDP listen port")
	}
	for _, ip := range dnsIPs {
		sock, err := serverNet.ListenUDPAddrPort(netip.AddrPortFrom(ip, 53))
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		go func() {
			var packet [512]byte
			n, from, err := sock.ReadFrom(packet[:])
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(packet[:n]); err != nil || len(query.Questions) != 1 {
				return
			}
			query.Response = true
			query.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}}
			if answer, err := query.Pack(); err == nil {
				sock.WriteTo(answer, from)
			}
		}()
	}

	subnet := netip.MustParsePrefix("10.66.66.0/24")
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"), subnet, store.Settings{}, store.DefaultRouting(nil))
	if err != nil {
		t.Fatal(err)
	}
	relay, err := New(Options{
		Upstream: &awgconf.Config{
			Interface: awgconf.Interface{
				PrivateKey: clientKey,
				Addresses:  []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")},
			},
			Peers: []awgconf.Peer{{
				PublicKey:  serverPub,
				Endpoint:   "127.0.0.1:" + port,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			}},
		},
		Subnet: subnet, Gateway: subnet.Addr().Next(), MTU: 1280, Store: st,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		state, stats := relay.UpstreamStatus()
		if state == "connected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no handshake after startup: state=%s, stats=%+v", state, stats)
		}
		time.Sleep(25 * time.Millisecond)
	}

	t.Run("ping", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := relay.Ping(ctx, serverIP); err != nil {
			t.Fatalf("ping through tunnel: %v", err)
		}
	})
	t.Run("page", func(t *testing.T) {
		listener, err := serverNet.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, 0))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/page", http.StatusFound)
				return
			}
			fmt.Fprint(w, "<h1>Alatyr</h1>")
		})}
		defer srv.Close()
		go srv.Serve(listener)
		target := &url.URL{Scheme: "http", Host: listener.Addr().String()}
		rt := router.New(router.Options{Tunnel: relay, Gateway: subnet.Addr().Next()})
		got := rt.ProbeHTTP(context.Background(), target)
		if got.Error != "" || got.Status != http.StatusOK || got.BytesRead == 0 || len(got.Routes) != 2 {
			t.Fatalf("page through tunnel: %+v", got)
		}
		for _, route := range got.Routes {
			if route.Decision.Action != rules.Tunnel {
				t.Fatalf("wrong route: %+v", route)
			}
		}
	})
	t.Run("internet", func(t *testing.T) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if report := relay.UpstreamInternet(); report != nil {
				for _, target := range report.Targets {
					if target.Error != "" {
						t.Errorf("DNS through tunnel to %s: %s", target.Address, target.Error)
					}
				}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("automatic internet check did not run")
	})
}
