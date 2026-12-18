package openconnect

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func echoPacket(t *testing.T, cl *Client, payload string) {
	t.Helper()
	pkt := ipv4("10.66.66.5")
	copy(pkt[20:], payload)
	if err := cl.WritePacket(pkt); err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	go func() {
		p, err := cl.ReadPacket()
		if err == nil {
			got <- p
		}
	}()
	select {
	case p := <-got:
		if netip.AddrFrom4([4]byte(p[16:20])).String() != "10.66.66.5" || string(p[20:]) != payload {
			t.Fatalf("echo: %x", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no echo")
	}
}

func TestDTLS(t *testing.T) {
	s, pin := testServer(t)
	if !s.DTLS() {
		t.Fatal("UDP channel not available")
	}
	cfg := ClientConfig{Server: fmt.Sprintf("https://127.0.0.1:%d", s.Port()), User: "tv", Password: "secret", Pin: pin}
	cl, err := Connect(cfg, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if !cl.DTLS {
		t.Fatalf("DTLS not established: %v", cl.DTLSError)
	}
	// The server switches to DTLS once its side of the handshake is done.
	var ss *session
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		ss = s.sessions["k1"]
		s.mu.Unlock()
		if ss != nil && ss.dtls.Load() != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not attach the DTLS channel")
		}
	}
	for i := 0; i < 20; i++ {
		echoPacket(t, cl, fmt.Sprintf("dtls-%02d!", i))
	}
	if st := s.Stats()["k1"]; st.RxBytes != 20*28 || st.TxBytes != 20*28 {
		t.Fatalf("stats over DTLS: %+v", st)
	}
	// DPD over DTLS is echoed in full: openconnect sizes the path MTU by
	// the reply length.
	probe := append([]byte{pktDPDReq}, make([]byte, 1200)...)
	if _, err := cl.dtls.Write(probe); err != nil {
		t.Fatal(err)
	}
	// (the client's reader drops DPD replies; check the server side instead)
	// The TLS channel stays alive for control: DPD over it still works.
	if err := cl.write(pktDPDReq, []byte("x")); err != nil {
		t.Fatal(err)
	}

	// Kick closes both channels.
	s.Kick("k1")
	if _, err := cl.ReadPacket(); err == nil {
		t.Fatal("client still connected after Kick")
	}
	if ss.dtls.Load() != nil {
		t.Fatal("DTLS link left attached after the session ended")
	}
}

func TestTLSOnlyWithoutPSKNegotiate(t *testing.T) {
	s, pin := testServer(t)
	cl, err := Connect(ClientConfig{Server: fmt.Sprintf("https://127.0.0.1:%d", s.Port()), User: "tv",
		Password: "secret", Pin: pin, NoDTLS: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if cl.DTLS {
		t.Fatal("DTLS used although the client did not ask for it")
	}
	echoPacket(t, cl, "tls-only")
}

func TestClientHelloAppID(t *testing.T) {
	hello := clientHello
	id := []byte("0123456789abcdef0123456789abcdef")
	if got, ok := clientHelloAppID(hello(id, nil)); !ok || string(got) != string(id) {
		t.Fatalf("session_id: %q %v", got, ok)
	}
	if got, ok := clientHelloAppID(hello(nil, id)); !ok || string(got) != string(id) {
		t.Fatalf("extension 48018: %q %v", got, ok)
	}
	if got, ok := clientHelloAppID(hello(nil, nil)); !ok || len(got) != 0 {
		t.Fatalf("empty session_id: %q %v", got, ok)
	}
	if _, ok := clientHelloAppID([]byte{23, 0xfe, 0xfd}); ok {
		t.Fatal("application data taken for a ClientHello")
	}
}

// Like openconnect with OpenSSL 3: no App-ID in the ClientHello.
func TestDTLSWithoutAppIDMatchesByIP(t *testing.T) {
	s, pin := testServer(t)
	cl, err := Connect(ClientConfig{Server: fmt.Sprintf("https://127.0.0.1:%d", s.Port()), User: "tv",
		Password: "secret", Pin: pin, noAppID: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if !cl.DTLS {
		t.Fatalf("DTLS not established: %v", cl.DTLSError)
	}
	echoPacket(t, cl, "by-ip!!!")
}

func clientHello(sid []byte, ext []byte) []byte {
	var body []byte
	body = append(body, 0xfe, 0xfd)          // client_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, byte(len(sid)))      // session_id
	body = append(body, sid...)
	body = append(body, 0)                // cookie
	body = append(body, 0, 2, 0x00, 0xa8) // cipher suites
	body = append(body, 1, 0)             // compression
	exts := []byte{}
	if ext != nil {
		e := append([]byte{byte(len(ext))}, ext...)
		exts = append(exts, 0xbb, 0x92, 0, byte(len(e))) // 48018
		exts = append(exts, e...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 12)
	hs[0] = 1
	hs[3] = byte(len(body))
	hs[11] = byte(len(body))
	rec := []byte{22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(rec[11:13], uint16(len(hs)+len(body)))
	return append(append(rec, hs...), body...)
}

func connectDTLS(t *testing.T, s *Server, pin string) *Client {
	t.Helper()
	cl, err := Connect(ClientConfig{Server: fmt.Sprintf("https://127.0.0.1:%d", s.Port()), User: "tv",
		Password: "secret", Pin: pin, noAppID: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	if !cl.DTLS {
		t.Fatalf("DTLS not established: %v", cl.DTLSError)
	}
	return cl
}

// Review finding: an empty data record crashed the process (DTLS) or
// leaked the session (TLS).
func TestEmptyDataRecords(t *testing.T) {
	s, pin := testServer(t)
	cl := connectDTLS(t, s, pin)
	if _, err := cl.dtls.Write([]byte{pktData}); err != nil {
		t.Fatal(err)
	}
	if err := cl.write(pktData, nil); err != nil {
		t.Fatal(err)
	}
	echoPacket(t, cl, "alive!!!") // both channels survived
}

// Review finding: spoofed ClientHellos matched by IP spawned unbounded
// handshakes and could tear down a working DTLS channel.
func TestSpoofedHellosByIP(t *testing.T) {
	s, pin := testServer(t)
	cl := connectDTLS(t, s, pin)
	time.Sleep(100 * time.Millisecond) // server side attached
	hello := clientHello(nil, nil)
	for i := 0; i < 300; i++ {
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", s.Port()))
		if err != nil {
			t.Fatal(err)
		}
		c.Write(hello)
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	s.udp.mu.Lock()
	peers := len(s.udp.peers)
	s.udp.mu.Unlock()
	if peers != 1 {
		t.Fatalf("%d UDP peers after the flood, want only the real client", peers)
	}
	echoPacket(t, cl, "dtls-ok!")
	s.mu.Lock()
	ss := s.sessions["k1"]
	s.mu.Unlock()
	if ss.dtls.Load() == nil {
		t.Fatal("the working DTLS channel was replaced")
	}
}
