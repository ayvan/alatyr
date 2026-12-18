package openconnect

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	certPEM, keyPEM, err := GenerateCert()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := Pin(cert)
	if err != nil {
		t.Fatal(err)
	}
	acc := Account{Key: "k1", Name: "tv", Addr: netip.MustParseAddr("10.66.66.5")}
	opts := Options{
		Cert: cert, MTU: 1280, Subnet: netip.MustParsePrefix("10.66.66.0/24"), DNS: []string{"10.66.66.1"},
		Login: func(u, p string) (Account, bool) {
			return acc, u == "tv" && CheckPassword("secret", p)
		},
		Lookup: func(key string) (Account, bool) { return acc, key == acc.Key },
		Packet: func(pkt []byte, sink Sink) {
			// Echo: swap source and destination.
			out := append([]byte(nil), pkt...)
			copy(out[12:16], pkt[16:20])
			copy(out[16:20], pkt[12:16])
			sink.Deliver(out)
		},
	}
	// Port 0 picks a free TCP port; the UDP port with the same number may be
	// taken by a parallel test, then DTLS is off: retry for a port with both.
	var s *Server
	for i := 0; ; i++ {
		if s, err = Listen(opts); err != nil {
			t.Fatal(err)
		}
		if s.DTLS() || i == 20 {
			break
		}
		s.Close()
	}
	t.Cleanup(s.Close)
	return s, pin
}

// dial opens a TLS connection that only trusts the pinned key.
func dial(t *testing.T, s *Server, pin string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port()), &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			got, err := Pin(tls.Certificate{Certificate: [][]byte{cs.PeerCertificates[0].Raw}})
			if err != nil || got != pin {
				return errors.New("pin mismatch")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func post(t *testing.T, c *tls.Conn, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "https://vpn/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Aggregate-Auth", "1")
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(raw)
}

const initXML = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="init" aggregate-auth-version="2"><version who="vpn">v9.12</version><device-id>linux-64</device-id><group-access>https://vpn</group-access></config-auth>`

func replyXML(user, pass string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2"><version who="vpn">v9.12</version><device-id>linux-64</device-id><auth><username>` +
		user + `</username><password>` + pass + `</password></auth></config-auth>`
}

func login(t *testing.T, s *Server, pin string) string {
	t.Helper()
	c := dial(t, s, pin)
	if _, body := post(t, c, initXML); !strings.Contains(body, `type="auth-request"`) || !strings.Contains(body, `name="password"`) {
		t.Fatalf("init: want auth form, got %s", body)
	}
	resp, body := post(t, c, replyXML("tv", "secret"))
	if !strings.Contains(body, `type="complete"`) {
		t.Fatalf("login: %s", body)
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "webvpn" {
			return ck.Value
		}
	}
	t.Fatal("no webvpn cookie")
	return ""
}

func writeFrame(t *testing.T, w io.Writer, typ byte, payload []byte) {
	t.Helper()
	hdr := []byte{'S', 'T', 'F', 1, 0, 0, typ, 0}
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload)))
	if _, err := w.Write(append(hdr, payload...)); err != nil {
		t.Fatal(err)
	}
}

func readFrame(t *testing.T, c net.Conn, r *bufio.Reader) (byte, []byte) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if string(hdr[:4]) != "STF\x01" {
		t.Fatalf("bad header %x", hdr)
	}
	p := make([]byte, binary.BigEndian.Uint16(hdr[4:6]))
	if _, err := io.ReadFull(r, p); err != nil {
		t.Fatal(err)
	}
	return hdr[6], p
}

func ipv4(src string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 28)
	p[9] = 17
	copy(p[12:16], netip.MustParseAddr(src).AsSlice())
	copy(p[16:20], netip.MustParseAddr("1.1.1.1").AsSlice())
	copy(p[20:], "payload!")
	return p
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	s, pin := testServer(t)
	c := dial(t, s, pin)
	resp, body := post(t, c, replyXML("tv", "nope"))
	if !strings.Contains(body, "Login failed") || len(resp.Cookies()) != 0 {
		t.Fatalf("wrong password accepted: %s", body)
	}
	// Legacy form post with the right password works.
	c2 := dial(t, s, pin)
	_, body = post(t, c2, "username=tv&password=secret")
	if !strings.Contains(body, `type="complete"`) {
		t.Fatalf("form login: %s", body)
	}
}

func TestTunnel(t *testing.T) {
	s, pin := testServer(t)
	tok := login(t, s, pin)

	c := dial(t, s, pin)
	fmt.Fprintf(c, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn\r\nCookie: webvpn=%s\r\nX-CSTP-MTU: 1400\r\nX-CSTP-Version: 1\r\n\r\n", tok)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("X-CSTP-Address") != "10.66.66.5" ||
		resp.Header.Get("X-CSTP-Netmask") != "255.255.255.0" || resp.Header.Get("X-CSTP-DNS") != "10.66.66.1" ||
		resp.Header.Get("X-CSTP-MTU") != "1280" {
		t.Fatalf("CONNECT response: %d %v", resp.StatusCode, resp.Header)
	}

	// A spoofed source address is dropped; the DPD answer proves the
	// server already processed it.
	writeFrame(t, c, pktData, ipv4("10.66.66.9"))
	writeFrame(t, c, pktDPDReq, []byte("ping"))
	if typ, p := readFrame(t, c, r); typ != pktDPDResp || string(p) != "ping" {
		t.Fatalf("DPD: type %d payload %q", typ, p)
	}

	writeFrame(t, c, pktData, ipv4("10.66.66.5"))
	typ, p := readFrame(t, c, r)
	if typ != pktData || netip.AddrFrom4([4]byte(p[16:20])).String() != "10.66.66.5" || string(p[20:]) != "payload!" {
		t.Fatalf("echo: type %d packet %x", typ, p)
	}
	st := s.Stats()["k1"]
	if st.RxBytes != 28 || st.TxBytes != 28 || st.Last.IsZero() || st.Since.IsZero() || st.Endpoint == "" {
		t.Fatalf("stats: %+v", st)
	}

	// Kick closes the session and revokes the cookie.
	s.Kick("k1")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("session still open after Kick")
	}
	for deadline := time.Now().Add(3 * time.Second); !s.Stats()["k1"].Since.IsZero(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("session still online in stats after Kick")
		}
	}
	c2 := dial(t, s, pin)
	fmt.Fprintf(c2, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn\r\nCookie: webvpn=%s\r\n\r\n", tok)
	resp, err = http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked cookie: %v %v", resp, err)
	}
}
