package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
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
	t.Run("openconnect", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ocPort := probe.Addr().(*net.TCPAddr).Port
		probe.Close()
		settings := st.Settings()
		settings.Listeners = map[string]store.Listener{awgconf.ProtoOC: {Port: ocPort}}
		if err := st.SetSettings(settings); err != nil {
			t.Fatal(err)
		}
		if err := relay.ApplyListeners(settings.Listeners); err != nil {
			t.Fatal(err)
		}
		pin := relay.OpenConnectPin()
		if !strings.HasPrefix(pin, "pin-sha256:") {
			t.Fatalf("pin: %q", pin)
		}
		user, err := st.AddUser("Телек", awgconf.ProtoOC)
		if err != nil {
			t.Fatal(err)
		}
		if user.Login != "telek" || len(user.Password) != 16 {
			t.Fatalf("credentials: %q %q", user.Login, user.Password)
		}

		dialTLS := func() *tls.Conn {
			c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ocPort), &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c
		}
		c := dialTLS()
		body := `<config-auth client="vpn" type="auth-reply"><auth><username>` + user.Login +
			`</username><password>` + user.Password + `</password></auth></config-auth>`
		req, _ := http.NewRequest(http.MethodPost, "https://vpn/", strings.NewReader(body))
		req.Write(c)
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			t.Fatal(err)
		}
		var cookie string
		for _, ck := range resp.Cookies() {
			if ck.Name == "webvpn" {
				cookie = ck.Value
			}
		}
		if cookie == "" {
			t.Fatalf("login failed: %d", resp.StatusCode)
		}

		c = dialTLS()
		fmt.Fprintf(c, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn\r\nCookie: webvpn=%s\r\n\r\n", cookie)
		br := bufio.NewReader(c)
		resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != 200 || resp.Header.Get("X-CSTP-Address") != user.Address {
			t.Fatalf("CONNECT: %v %+v", err, resp)
		}

		// ICMP echo from the user to the server behind the upstream tunnel.
		pkt := make([]byte, 36)
		pkt[0], pkt[8], pkt[9] = 0x45, 64, 1
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		copy(pkt[12:16], netip.MustParseAddr(user.Address).AsSlice())
		copy(pkt[16:20], serverIP.AsSlice())
		binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[:20]))
		pkt[20] = 8 // echo request
		binary.BigEndian.PutUint16(pkt[24:26], 0x4242)
		binary.BigEndian.PutUint16(pkt[26:28], 1)
		copy(pkt[28:], "alatyr!!")
		binary.BigEndian.PutUint16(pkt[22:24], inetChecksum(pkt[20:]))
		frame := append([]byte{'S', 'T', 'F', 1, 0, byte(len(pkt)), 0, 0}, pkt...)
		if _, err := c.Write(frame); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			var hdr [8]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				t.Fatalf("no echo reply through OpenConnect: %v", err)
			}
			p := make([]byte, binary.BigEndian.Uint16(hdr[4:6]))
			if _, err := io.ReadFull(br, p); err != nil {
				t.Fatal(err)
			}
			if hdr[6] == 0 && len(p) >= 28 && p[9] == 1 && p[20] == 0 &&
				netip.AddrFrom4([4]byte(p[16:20])).String() == user.Address && string(p[28:]) == "alatyr!!" {
				break
			}
		}
		if stats := relay.UserStats()[user.PublicKey]; stats.RxBytes == 0 || stats.TxBytes == 0 {
			t.Fatalf("user stats: %+v", stats)
		}
	})
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
