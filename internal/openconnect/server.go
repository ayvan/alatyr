// Package openconnect implements the server side of the OpenConnect /
// Cisco AnyConnect SSL VPN protocol (CSTP over TLS), as understood by the
// openconnect client and routers built on it. DTLS is not offered, so all
// traffic goes over the TLS connection.
package openconnect

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"
)

// Account is a user allowed to connect.
type Account struct {
	Key  string // stable identity, also the key of Stats
	Name string
	Addr netip.Addr
}

// Sink receives packets addressed to a client.
type Sink interface{ Deliver(pkt []byte) }

// Options configure a Server.
type Options struct {
	Port int // TCP port; 0 picks a free one
	// DTLSPort returns the UDP port announced to clients (the external one
	// behind port forwarding); nil or 0 = Port.
	DTLSPort func() int
	Cert     tls.Certificate
	MTU      int
	// Subnet is the client network, announced as X-CSTP-Netmask.
	Subnet netip.Prefix
	DNS    []string
	// Login checks credentials.
	Login func(user, password string) (Account, bool)
	// Lookup re-checks an account when its session connects.
	Lookup func(key string) (Account, bool)
	// Packet receives an IPv4 packet sent by a client; replies go to sink.
	// The packet is owned by the callee.
	Packet func(pkt []byte, sink Sink)
	Debug  bool
}

// Stats are counters of one account.
type Stats struct {
	Endpoint string
	Last     time.Time // last frame received from the client
	Since    time.Time // start of the current session; zero when offline
	RxBytes  uint64    // from the client
	TxBytes  uint64    // to the client
}

const (
	cookieTTL   = 24 * time.Hour
	dpdInterval = 30 // seconds, announced to clients
	keepalive   = 20 // seconds, announced to clients
	readTimeout = 3 * dpdInterval * time.Second
	// The tunnel is one TCP stream: anything queued in front of a packet
	// delays it. Packets that waited longer than maxQueueDelay are dropped
	// (inner TCP flows see loss and slow down, like on a congested link) and
	// little unsent data may wait in the socket, so a download cannot add
	// seconds of latency to everything else.
	maxConns      = 512 // TCP connections, tunnels included
	maxUDPPeers   = 1024
	sendQueue     = 256
	maxQueueDelay = 50 * time.Millisecond
	sockUnsent    = 64 << 10 // see limitUnsent
)

// CSTP packet types.
const (
	pktData       = 0x00
	pktDPDReq     = 0x03
	pktDPDResp    = 0x04
	pktDisconnect = 0x05
	pktKeepalive  = 0x07
	pktTerminate  = 0x09
)

type cookie struct {
	key     string
	expires time.Time
}

type counters struct {
	rx, tx   atomic.Uint64
	last     atomic.Int64 // unix nanoseconds
	since    atomic.Int64 // start of the current session, 0 = offline
	endpoint atomic.Pointer[string]
}

// Server is a running OpenConnect listener.
type Server struct {
	o    Options
	ln   net.Listener
	srv  *http.Server
	port int

	mu       sync.Mutex
	closed   bool
	cookies  map[string]cookie
	sessions map[string]*session // by account key
	appIDs   map[string]*session // by DTLS App-ID
	counters map[string]*counters
	sinks    map[netip.Addr]*addrSink

	udp *udpServer // DTLS on the same port number; nil if UDP is unavailable
}

// Listen starts the server on TCP Options.Port.
func Listen(o Options) (*Server, error) {
	if o.Login == nil || o.Lookup == nil || o.Packet == nil {
		return nil, errors.New("openconnect: Login, Lookup and Packet are required")
	}
	if o.MTU == 0 {
		o.MTU = 1280
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(o.Port))
	if err != nil {
		return nil, err
	}
	s := &Server{
		o: o, ln: ln, port: ln.Addr().(*net.TCPAddr).Port,
		cookies:  map[string]cookie{},
		sessions: map[string]*session{},
		appIDs:   map[string]*session{},
		counters: map[string]*counters{},
		sinks:    map[netip.Addr]*addrSink{},
	}
	if pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(s.port)); err != nil {
		log.Printf("openconnect: UDP port %d unavailable, DTLS off (traffic over TLS only): %v", s.port, err)
	} else {
		s.udp = &udpServer{s: s, pc: pc, peers: map[string]*udpPeer{}}
		go s.udp.serve()
	}
	// TLS handshake failures (e.g. a client rejecting the certificate) are
	// logged: without them a failing client leaves no trace.
	errLog := log.New(handshakeLog{debug: o.Debug}, "", 0)
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second, // tunnels clear it after hijacking
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          errLog,
		// No HTTP/2: the tunnel is an HTTP/1.1 CONNECT taken over by us.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{o.Cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	go s.srv.Serve(tls.NewListener(netutil.LimitListener(ln, maxConns), tlsCfg))
	return s, nil
}

// DTLS reports whether the UDP (DTLS) channel is available.
func (s *Server) DTLS() bool { return s.udp != nil }

// sessionByIP returns the only DTLS-capable session from ip, if exactly one.
func (s *Server) sessionByIP(ip netip.Addr) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *session
	for _, ss := range s.appIDs {
		if ss.remoteIP == ip {
			if found != nil {
				return nil
			}
			found = ss
		}
	}
	return found
}

func (s *Server) sessionByAppID(id []byte) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appIDs[string(id)]
}

// Port returns the TCP port the server listens on.
func (s *Server) Port() int { return s.port }

// Close stops the listener and disconnects everyone.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	sessions := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	s.srv.Close()
	if s.udp != nil {
		s.udp.pc.Close()
	}
	for _, ss := range sessions {
		ss.close()
	}
}

// Kick disconnects an account and invalidates its cookies.
func (s *Server) Kick(key string) {
	s.mu.Lock()
	for tok, c := range s.cookies {
		if c.key == key {
			delete(s.cookies, tok)
		}
	}
	ss := s.sessions[key]
	s.mu.Unlock()
	if ss != nil {
		ss.close()
	}
}

// Stats returns counters per account key.
func (s *Server) Stats() map[string]Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Stats, len(s.counters))
	for k, c := range s.counters {
		st := Stats{RxBytes: c.rx.Load(), TxBytes: c.tx.Load()}
		if n := c.last.Load(); n != 0 {
			st.Last = time.Unix(0, n)
		}
		if n := c.since.Load(); n != 0 {
			st.Since = time.Unix(0, n)
		}
		if ep := c.endpoint.Load(); ep != nil {
			st.Endpoint = *ep
		}
		out[k] = st
	}
	return out
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodConnect:
		s.tunnel(w, r)
	case http.MethodGet, http.MethodPost:
		s.auth(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- authentication ---

type configAuth struct {
	XMLName xml.Name `xml:"config-auth"`
	Type    string   `xml:"type,attr"`
	Auth    struct {
		Username string `xml:"username"`
		Password string `xml:"password"`
	} `xml:"auth"`
}

// credentials extracts a login from an XML auth-reply (openconnect's
// default) or a legacy urlencoded form post.
func credentials(r *http.Request, body []byte) (user, pass string, ok bool) {
	if r.Method != http.MethodPost {
		return "", "", false
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "<") {
		var ca configAuth
		if xml.Unmarshal(body, &ca) != nil || ca.Type != "auth-reply" || ca.Auth.Username == "" {
			return "", "", false
		}
		return ca.Auth.Username, ca.Auth.Password, true
	}
	q, err := url.ParseQuery(trimmed)
	if err != nil || q.Get("username") == "" {
		return "", "", false
	}
	return q.Get("username"), q.Get("password"), true
}

func (s *Server) auth(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return
	}
	user, pass, ok := credentials(r, body)
	if !ok {
		writeAuthForm(w, "")
		return
	}
	acc, ok := s.o.Login(user, pass)
	if !ok {
		log.Printf("openconnect: login failed for %q from %s", user, r.RemoteAddr)
		time.Sleep(time.Second) // slows down password guessing
		writeAuthForm(w, "Login failed.")
		return
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tok := hex.EncodeToString(raw[:])
	now := time.Now()
	s.mu.Lock()
	for t, c := range s.cookies {
		if now.After(c.expires) {
			delete(s.cookies, t)
		}
	}
	s.cookies[tok] = cookie{key: acc.Key, expires: now.Add(cookieTTL)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: tok, Path: "/", Secure: true})
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
<session-token>%s</session-token>
<auth id="success">
<title>Alatyr</title>
<message>Success</message>
</auth>
</config-auth>
`, tok)
}

func writeAuthForm(w http.ResponseWriter, errMsg string) {
	var e string
	if errMsg != "" {
		e = fmt.Sprintf("\n<error id=\"main\" param1=\"\" param2=\"\">%s</error>", html.EscapeString(errMsg))
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<auth id="main">
<title>Alatyr</title>
<message>Enter your username and password.</message>%s
<form method="post" action="/">
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
</form>
</auth>
</config-auth>
`, e)
}

// --- tunnel ---

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/CSCOSSLC/tunnel" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var key string
	if c, err := r.Cookie("webvpn"); err == nil {
		s.mu.Lock()
		if ck, ok := s.cookies[c.Value]; ok && time.Now().Before(ck.expires) {
			key = ck.key
			// A client reconnecting after a network change reuses the cookie.
			ck.expires = time.Now().Add(cookieTTL)
			s.cookies[c.Value] = ck
		}
		s.mu.Unlock()
	}
	if key == "" {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	acc, ok := s.o.Lookup(key)
	if !ok || !acc.Addr.Is4() {
		s.Kick(key)
		http.Error(w, "account disabled", http.StatusUnauthorized)
		return
	}
	mtu := s.o.MTU
	if m, err := strconv.Atoi(r.Header.Get("X-CSTP-MTU")); err == nil && m >= 576 && m < mtu {
		mtu = m
	}
	baseMTU := 1500
	if m, err := strconv.Atoi(r.Header.Get("X-CSTP-Base-MTU")); err == nil && m >= 576 && m <= 9000 {
		baseMTU = m
	}
	// DTLS (UDP data channel) when the client supports PSK-NEGOTIATE.
	var psk []byte
	var appID [32]byte
	clientSuites := r.Header.Get("X-DTLS-CipherSuite")
	switch {
	case s.udp == nil || r.TLS == nil:
	case !offerDTLS(clientSuites):
		log.Printf("openconnect: %s: client offers no PSK-NEGOTIATE DTLS (X-DTLS-CipherSuite: %q), traffic over TLS", acc.Name, clientSuites)
	default:
		k, err := r.TLS.ExportKeyingMaterial(pskLabel, nil, 32)
		if err != nil {
			log.Printf("openconnect: %s: no DTLS key from TLS session: %v", acc.Name, err)
			break
		}
		if _, err := rand.Read(appID[:]); err == nil {
			psk = k
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	if tc, ok := conn.(*tls.Conn); ok {
		if tcp, ok := tc.NetConn().(*net.TCPConn); ok {
			limitUnsent(tcp, sockUnsent)
		}
	}

	var b strings.Builder
	b.WriteString("HTTP/1.1 200 CONNECTED\r\n")
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("X-CSTP-Version", "1")
	hdr("X-CSTP-Server-Name", "Alatyr")
	hdr("X-CSTP-Address", acc.Addr.String())
	hdr("X-CSTP-Netmask", netmask(s.o.Subnet))
	for _, d := range s.o.DNS {
		hdr("X-CSTP-DNS", d)
	}
	hdr("X-CSTP-Base-MTU", strconv.Itoa(baseMTU))
	hdr("X-CSTP-MTU", strconv.Itoa(mtu))
	if psk != nil {
		hdr("X-DTLS-App-ID", hex.EncodeToString(appID[:]))
		hdr("X-DTLS-CipherSuite", "PSK-NEGOTIATE")
		port := s.port
		if s.o.DTLSPort != nil && s.o.DTLSPort() > 0 {
			port = s.o.DTLSPort()
		}
		hdr("X-DTLS-Port", strconv.Itoa(port))
		hdr("X-DTLS-DPD", strconv.Itoa(dpdInterval))
		hdr("X-DTLS-Keepalive", strconv.Itoa(keepalive))
	}
	hdr("X-CSTP-DPD", strconv.Itoa(dpdInterval))
	hdr("X-CSTP-Keepalive", strconv.Itoa(keepalive))
	hdr("X-CSTP-Idle-Timeout", "none")
	hdr("X-CSTP-Session-Timeout", "none")
	hdr("X-CSTP-Disconnected-Timeout", "none")
	hdr("X-CSTP-Keep", "true")
	hdr("X-CSTP-Tunnel-All-DNS", "true")
	hdr("X-CSTP-Rekey-Method", "none")
	hdr("X-CSTP-Lease-Duration", "1209600")
	hdr("X-CSTP-License", "accept")
	b.WriteString("\r\n")
	conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := brw.WriteString(b.String()); err != nil || brw.Flush() != nil {
		conn.Close()
		return
	}
	s.run(acc, conn, brw.Reader, psk, string(appID[:]))
}

func netmask(p netip.Prefix) string {
	if !p.IsValid() || !p.Addr().Is4() {
		return "255.255.255.255"
	}
	m := net.CIDRMask(p.Bits(), 32)
	return net.IP(m).String()
}

// --- sessions ---

// addrSink is the stable delivery target for one client address; it
// forwards to whatever session currently owns the address, so NAT entries
// survive reconnects.
type addrSink struct {
	cur atomic.Pointer[session]
}

func (a *addrSink) Deliver(pkt []byte) {
	if ss := a.cur.Load(); ss != nil {
		ss.send(pkt)
	}
}

type queued struct {
	pkt []byte
	at  time.Time
}

type frame struct {
	typ     byte
	payload []byte
}

type session struct {
	s     *Server
	acc   Account
	conn  net.Conn
	sink  *addrSink
	out   chan queued
	ctrl  chan frame
	done  chan struct{}
	once  sync.Once
	stats *counters

	psk      []byte // DTLS key, nil when DTLS is not offered
	appID    string
	remoteIP netip.Addr
	pending  *udpPeer     // DTLS handshake in progress; guarded by udpServer.mu
	failLog  atomic.Int64 // last logged DTLS failure, unix nanoseconds
	dtls     atomic.Pointer[dtlsLink]

	drops   atomic.Int32
	unknown int // TLS reader goroutine only
}

// fromClient accepts a data packet from either channel.
func (ss *session) fromClient(payload []byte) {
	if len(payload) == 0 {
		return
	}
	if reason := dropReason(payload, ss.acc.Addr); reason != "" {
		// Clients emit IPv6 link-local chatter (router solicitations,
		// MLD) on any new interface: expected, not worth a warning.
		if payload[0]>>4 == 6 && !ss.s.o.Debug {
			return
		}
		if ss.drops.Add(1) <= 5 {
			log.Printf("openconnect: %s: dropped a packet from the client: %s", ss.acc.Name, reason)
		}
		return
	}
	ss.stats.rx.Add(uint64(len(payload)))
	ss.s.o.Packet(payload, ss.sink)
}

// dropReason explains why a client packet is not accepted ("" = accepted):
// only IPv4 from the client's own address, like WireGuard's allowed_ips.
func dropReason(pkt []byte, want netip.Addr) string {
	switch {
	case len(pkt) == 0:
		return "empty"
	case pkt[0]>>4 == 6:
		return "IPv6 is not supported"
	case pkt[0]>>4 != 4 || len(pkt) < 20:
		return fmt.Sprintf("not an IPv4 packet (%d bytes, first byte 0x%02x)", len(pkt), pkt[0])
	}
	if src := netip.AddrFrom4([4]byte(pkt[12:16])); src != want {
		return fmt.Sprintf("source %s, but the client was given %s", src, want)
	}
	return ""
}

// handshakeLog passes TLS handshake errors of the HTTP server to the log;
// other server messages only in debug mode.
type handshakeLog struct{ debug bool }

func (h handshakeLog) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		// Plain probes that drop the connection are noise.
		if !strings.HasSuffix(msg, "EOF") || h.debug {
			log.Printf("openconnect: %s", strings.TrimPrefix(msg, "http: "))
		}
	} else if h.debug {
		log.Printf("openconnect http: %s", msg)
	}
	return len(p), nil
}

func (ss *session) close() {
	ss.once.Do(func() {
		close(ss.done)
		ss.conn.Close()
		if l := ss.dtls.Swap(nil); l != nil {
			l.close()
		}
	})
}

func (ss *session) send(pkt []byte) {
	select {
	case ss.out <- queued{pkt, time.Now()}:
	default: // queue full: drop like a congested link
	}
}

func (s *Server) run(acc Account, conn net.Conn, br *bufio.Reader, psk []byte, appID string) {
	ss := &session{
		s: s, acc: acc, conn: conn, psk: psk, appID: appID,
		out:  make(chan queued, sendQueue),
		ctrl: make(chan frame, 8),
		done: make(chan struct{}),
	}
	endpoint := conn.RemoteAddr().String()
	if ap, err := netip.ParseAddrPort(endpoint); err == nil {
		ss.remoteIP = ap.Addr().Unmap()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		conn.Close()
		return
	}
	old := s.sessions[acc.Key]
	s.sessions[acc.Key] = ss
	if psk != nil {
		s.appIDs[appID] = ss
	}
	c := s.counters[acc.Key]
	if c == nil {
		c = &counters{}
		s.counters[acc.Key] = c
	}
	c.endpoint.Store(&endpoint)
	c.last.Store(time.Now().UnixNano())
	c.since.Store(time.Now().UnixNano())
	ss.stats = c
	sink := s.sinks[acc.Addr]
	if sink == nil {
		sink = &addrSink{}
		s.sinks[acc.Addr] = sink
	}
	ss.sink = sink
	s.mu.Unlock()
	if old != nil {
		old.close() // one session per account, the newest wins
	}
	sink.cur.Store(ss)
	log.Printf("openconnect: %s connected from %s as %s", acc.Name, endpoint, acc.Addr)

	var err error
	// Deferred so that the session is torn down even if the reader panics.
	defer func() {
		ss.close()
		sink.cur.CompareAndSwap(ss, nil)
		s.mu.Lock()
		if s.appIDs[appID] == ss {
			delete(s.appIDs, appID)
		}
		if s.sessions[acc.Key] == ss {
			delete(s.sessions, acc.Key)
			c.since.Store(0)
		}
		s.mu.Unlock()
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			log.Printf("openconnect: %s disconnected: %v", acc.Name, err)
		} else {
			log.Printf("openconnect: %s disconnected", acc.Name)
		}
	}()
	// The account may have been disabled between the cookie check and the
	// registration above (Kick found no session then): check again.
	if _, ok := s.o.Lookup(acc.Key); !ok {
		err = errors.New("account disabled")
		return
	}
	go ss.writer()
	err = s.reader(ss, br)
}

func (s *Server) reader(ss *session, br *bufio.Reader) error {
	var hdr [8]byte
	for {
		if ss.dtls.Load() == nil {
			ss.conn.SetReadDeadline(time.Now().Add(readTimeout))
		}
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return err
		}
		if hdr[0] != 'S' || hdr[1] != 'T' || hdr[2] != 'F' || hdr[3] != 1 {
			return errors.New("bad CSTP frame header")
		}
		payload := make([]byte, binary.BigEndian.Uint16(hdr[4:6]))
		if _, err := io.ReadFull(br, payload); err != nil {
			return err
		}
		ss.stats.last.Store(time.Now().UnixNano())
		switch hdr[6] {
		case pktData:
			ss.fromClient(payload)
		case pktDPDReq:
			select {
			case ss.ctrl <- frame{pktDPDResp, payload}:
			default:
			}
		case pktDisconnect, pktTerminate:
			return nil
		case pktDPDResp, pktKeepalive:
		default:
			ss.unknown++
			if ss.unknown <= 5 {
				log.Printf("openconnect: %s: ignored CSTP frame type 0x%02x (%d bytes)", ss.acc.Name, hdr[6], len(payload))
			}
		}
	}
}

func (ss *session) writer() {
	defer ss.close()
	w := bufio.NewWriterSize(ss.conn, 16<<10)
	var hdr = [8]byte{'S', 'T', 'F', 1}
	write := func(typ byte, payload []byte) error {
		binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload)))
		hdr[6] = typ
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		_, err := w.Write(payload)
		return err
	}
	for {
		var err error
		select {
		case <-ss.done:
			return
		case f := <-ss.ctrl:
			ss.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			err = write(f.typ, f.payload)
		case q := <-ss.out:
			if len(q.pkt) > 0xffff || time.Since(q.at) > maxQueueDelay {
				continue
			}
			if l := ss.dtls.Load(); l != nil {
				rec := make([]byte, 1+len(q.pkt))
				copy(rec[1:], q.pkt) // rec[0] = pktData
				if _, werr := l.conn.Write(rec); werr != nil {
					ss.detachDTLS(l, werr)
				} else {
					ss.stats.tx.Add(uint64(len(q.pkt)))
				}
				break
			}
			ss.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			ss.stats.tx.Add(uint64(len(q.pkt)))
			err = write(pktData, q.pkt)
		}
		// Flush the TCP channel when nothing else is about to be written to
		// it (with DTLS up, data never goes there, so do not wait for it).
		if err == nil && w.Buffered() > 0 && len(ss.ctrl) == 0 && (len(ss.out) == 0 || ss.dtls.Load() != nil) {
			err = w.Flush()
		}
		if err != nil {
			return
		}
	}
}

// constantTimeEqual compares secrets without leaking their length via timing
// of the comparison loop.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// CheckPassword is a helper for Options.Login implementations.
func CheckPassword(want, got string) bool { return want != "" && constantTimeEqual(want, got) }
