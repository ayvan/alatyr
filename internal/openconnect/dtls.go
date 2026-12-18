package openconnect

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"
)

// DTLS data channel, "PSK-NEGOTIATE" flavour of ocserv/openconnect:
//
//   - the client lists PSK-NEGOTIATE in X-DTLS-CipherSuite;
//   - the server answers X-DTLS-CipherSuite: PSK-NEGOTIATE, X-DTLS-App-ID
//     (32 random bytes) and X-DTLS-Port;
//   - both derive the PSK from the TLS session: exporter label
//     "EXPORTER-openconnect-psk", no context, 32 bytes;
//   - the client's DTLS 1.2 ClientHello carries the App-ID in the session_id
//     field (newer clients) or in TLS extension 48018 (older ones), which is
//     how the server finds the session before the handshake;
//   - each DTLS record is one byte of packet type followed by the payload.
//
// Packets then go over UDP: a lost or late packet no longer holds up all
// the others as in the TCP (CSTP) channel, which stays for control and as a
// fallback.

const (
	pskLabel      = "EXPORTER-openconnect-psk"
	extAppID      = 48018
	dtlsHandshake = 10 * time.Second
)

// offerDTLS reports whether the client asked for PSK-NEGOTIATE.
func offerDTLS(cipherSuites string) bool {
	for _, c := range strings.Split(cipherSuites, ":") {
		if strings.TrimSpace(c) == "PSK-NEGOTIATE" {
			return true
		}
	}
	return false
}

// udpServer demultiplexes datagrams of all DTLS clients on one socket.
type udpServer struct {
	s  *Server
	pc net.PacketConn

	mu    sync.Mutex
	peers map[string]*udpPeer // by remote address
}

func (u *udpServer) serve() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := u.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		key := addr.String()
		u.mu.Lock()
		peer := u.peers[key]
		id, hello := clientHelloAppID(pkt)
		if !hello && peer == nil && u.s.o.Debug {
			log.Printf("openconnect: DTLS: %d-byte datagram from unknown %s is not a ClientHello (% x)", n, addr, pkt[:min(len(pkt), 120)])
		}
		if hello {
			var ss *session
			if len(id) > 0 {
				ss = u.s.sessionByAppID(id)
			} else {
				// openconnect built with OpenSSL 3 cannot put the App-ID
				// into the session_id (OpenSSL refuses the fake session it
				// uses for that): fall back to the only DTLS-capable session
				// from this IP. The PSK handshake still proves the client
				// holds that session's key.
				ss = u.s.sessionByIP(addrIP(addr))
			}
			drop := ""
			switch {
			case ss == nil:
				drop = "matches no session"
			case peer != nil && peer.ss == ss && !peer.established.Load():
				// Retransmission or the cookie round of the handshake
				// already running for this address.
			case len(id) == 0 && ss.dtls.Load() != nil:
				// A hello matched by IP only (spoofable) never replaces a
				// working channel.
				drop = "matched by IP only while DTLS is up"
			case ss.pending != nil && ss.pending != peer && !ss.pending.closed():
				drop = "another DTLS handshake of this session is running"
			case peer == nil && len(u.peers) >= maxUDPPeers:
				drop = "too many DTLS clients"
			default:
				// A new DTLS handshake: the first one, another session from
				// the same address, or a client re-establishing DTLS.
				if peer != nil {
					peer.closeLocked()
				}
				peer = newUDPPeer(u, addr, ss)
				u.peers[key] = peer
				ss.pending = peer
				go u.handshake(peer)
			}
			if drop != "" {
				u.mu.Unlock()
				if u.s.o.Debug {
					log.Printf("openconnect: DTLS: ClientHello from %s dropped: %s (App-ID %x)", addr, drop, id)
				}
				continue
			}
		}
		u.mu.Unlock()
		if peer != nil {
			peer.deliver(pkt)
		}
	}
}

func (u *udpServer) forget(p *udpPeer) {
	u.mu.Lock()
	if u.peers[p.addr.String()] == p {
		delete(u.peers, p.addr.String())
	}
	u.mu.Unlock()
}

func (u *udpServer) handshake(p *udpPeer) {
	ss := p.ss
	conn, err := dtls.Server(p, p.addr, &dtls.Config{
		PSK: func([]byte) ([]byte, error) { return ss.psk, nil },
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_PSK_WITH_AES_128_GCM_SHA256,
			dtls.TLS_PSK_WITH_AES_128_CBC_SHA256,
		},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), dtlsHandshake)
		err = conn.HandshakeContext(ctx)
		cancel()
	}
	u.mu.Lock()
	if ss.pending == p {
		ss.pending = nil
	}
	u.mu.Unlock()
	if err != nil {
		// Unauthenticated datagrams can trigger this: log at most once a
		// minute per session.
		if now := time.Now().UnixNano(); now-ss.failLog.Load() > int64(time.Minute) {
			ss.failLog.Store(now)
			log.Printf("openconnect: %s: DTLS handshake from %s failed: %v (staying on TLS)", ss.acc.Name, p.addr, err)
		}
		if conn != nil {
			conn.Close()
		}
		p.close()
		return
	}
	p.established.Store(true)
	ss.attachDTLS(&dtlsLink{conn: conn, peer: p})
	log.Printf("openconnect: %s: DTLS (UDP) channel up from %s", ss.acc.Name, p.addr)
}

func addrIP(a net.Addr) netip.Addr {
	if ua, ok := a.(*net.UDPAddr); ok {
		ip, _ := netip.AddrFromSlice(ua.IP)
		return ip.Unmap()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}

// clientHelloAppID reports whether b is a DTLS ClientHello and extracts its
// App-ID: TLS extension 48018 if present, else the session_id field (may be
// empty).
func clientHelloAppID(b []byte) ([]byte, bool) {
	const record, hsHeader = 13, 12
	// content type handshake, DTLS version major 0xfe, epoch 0, client_hello
	if len(b) < record+hsHeader+2+32+1 || b[0] != 22 || b[1] != 0xfe || b[3] != 0 || b[4] != 0 || b[record] != 1 {
		return nil, false
	}
	pos := record + hsHeader + 2 + 32
	sidLen := int(b[pos])
	if pos+1+sidLen > len(b) {
		return nil, false
	}
	sid := b[pos+1 : pos+1+sidLen]
	pos += 1 + sidLen
	skip := func(width int) bool {
		if pos+width > len(b) {
			return false
		}
		n := int(b[pos])
		if width == 2 {
			n = int(binary.BigEndian.Uint16(b[pos:]))
		}
		pos += width + n
		return pos <= len(b)
	}
	if skip(1) && skip(2) && skip(1) && pos+2 <= len(b) { // cookie, suites, compression
		pos += 2
		for pos+4 <= len(b) {
			typ := binary.BigEndian.Uint16(b[pos:])
			n := int(binary.BigEndian.Uint16(b[pos+2:]))
			data := b[pos+4:]
			if n > len(data) {
				break
			}
			data = data[:n]
			if typ == extAppID && len(data) >= 1 && int(data[0])+1 <= len(data) {
				return data[1 : 1+int(data[0])], true
			}
			pos += 4 + n
		}
	}
	return sid, true
}

// --- the DTLS link of a session ---

type dtlsLink struct {
	conn *dtls.Conn
	peer *udpPeer
}

func (ss *session) attachDTLS(l *dtlsLink) {
	if old := ss.dtls.Swap(l); old != nil {
		old.close()
	}
	select {
	case <-ss.done:
		l.close()
		return
	default:
	}
	// The TCP channel goes quiet while DTLS carries the traffic; its
	// liveness is now TCP keepalive's job.
	ss.conn.SetReadDeadline(time.Time{})
	go ss.dtlsReader(l)
}

func (ss *session) detachDTLS(l *dtlsLink, why error) {
	if !ss.dtls.CompareAndSwap(l, nil) {
		return
	}
	l.close()
	select {
	case <-ss.done:
	default:
		ss.conn.SetReadDeadline(time.Now().Add(readTimeout))
		log.Printf("openconnect: %s: DTLS channel closed (%v), traffic goes over TLS", ss.acc.Name, why)
	}
}

func (l *dtlsLink) close() {
	l.conn.Close()
	l.peer.close()
}

func (ss *session) dtlsReader(l *dtlsLink) {
	defer func() {
		// A bug here must not take the whole relay down.
		if v := recover(); v != nil {
			log.Printf("openconnect: %s: DTLS reader panic: %v", ss.acc.Name, v)
			ss.detachDTLS(l, errors.New("internal error"))
		}
	}()
	buf := make([]byte, 65535)
	for {
		l.conn.SetReadDeadline(time.Now().Add(readTimeout))
		n, err := l.conn.Read(buf)
		if err != nil {
			ss.detachDTLS(l, err)
			return
		}
		if n == 0 {
			continue
		}
		ss.stats.last.Store(time.Now().UnixNano())
		switch buf[0] {
		case pktData:
			ss.fromClient(append([]byte(nil), buf[1:n]...))
		case pktDPDReq:
			// Echo the whole request: openconnect probes the DTLS path MTU
			// with padded DPD requests and checks the reply length.
			resp := append([]byte(nil), buf[:n]...)
			resp[0] = pktDPDResp
			l.conn.Write(resp)
		case pktDisconnect, pktTerminate:
			ss.detachDTLS(l, errors.New("client disconnected DTLS"))
			return
		}
	}
}

// --- per-client virtual packet conn for pion ---

type udpPeer struct {
	u           *udpServer
	addr        net.Addr
	ss          *session
	in          chan []byte
	done        chan struct{}
	once        sync.Once
	established atomic.Bool
	rd          deadline
}

func newUDPPeer(u *udpServer, addr net.Addr, ss *session) *udpPeer {
	p := &udpPeer{u: u, addr: addr, ss: ss, in: make(chan []byte, 512), done: make(chan struct{})}
	p.rd.ch = make(chan struct{})
	return p
}

func (p *udpPeer) deliver(pkt []byte) {
	select {
	case p.in <- pkt:
	default: // reader behind: drop like a full socket buffer
	}
}

func (p *udpPeer) close() {
	p.once.Do(func() {
		close(p.done)
		p.u.forget(p)
	})
}

// closeLocked is close for callers holding udpServer.mu.
func (p *udpPeer) closeLocked() {
	p.once.Do(func() {
		close(p.done)
		if p.u.peers[p.addr.String()] == p {
			delete(p.u.peers, p.addr.String())
		}
	})
}

func (p *udpPeer) closed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// deadline is a read deadline that wakes blocked readers when it changes
// (pion interrupts reads by moving the deadline into the past).
type deadline struct {
	mu sync.Mutex
	t  time.Time
	ch chan struct{} // closed on change
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	d.t = t
	close(d.ch)
	d.ch = make(chan struct{})
	d.mu.Unlock()
}

func (d *deadline) get() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.t, d.ch
}

func (p *udpPeer) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		t, changed := p.rd.get()
		var expired <-chan time.Time
		var timer *time.Timer
		if !t.IsZero() {
			d := time.Until(t)
			if d <= 0 {
				return 0, nil, timeoutError{}
			}
			timer = time.NewTimer(d)
			expired = timer.C
		}
		select {
		case pkt := <-p.in:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, pkt), p.addr, nil
		case <-p.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-expired:
			return 0, nil, timeoutError{}
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (p *udpPeer) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	default:
	}
	return p.u.pc.WriteTo(b, p.addr)
}

func (p *udpPeer) Close() error                      { p.close(); return nil }
func (p *udpPeer) LocalAddr() net.Addr               { return p.u.pc.LocalAddr() }
func (p *udpPeer) SetDeadline(t time.Time) error     { p.rd.set(t); return nil }
func (p *udpPeer) SetReadDeadline(t time.Time) error { p.rd.set(t); return nil }
func (p *udpPeer) SetWriteDeadline(time.Time) error  { return nil }
