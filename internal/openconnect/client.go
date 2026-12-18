package openconnect

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
)

// ClientConfig describes an OpenConnect server to connect to.
type ClientConfig struct {
	Server   string // https://host:port
	User     string
	Password string
	Pin      string // pin-sha256:... ; empty = verify against system roots
	NoDTLS   bool   // do not try the UDP (DTLS) channel

	noAppID bool // tests: send no App-ID, like openconnect with OpenSSL 3
}

// Client is an established tunnel (TLS only, as served by Alatyr or ocserv
// without DTLS). It is meant for testing tools, not as a full VPN client.
type Client struct {
	Addr netip.Addr
	DNS  []netip.Addr
	MTU  int
	// DTLS is set when the UDP channel is up; DTLSError says why it is not.
	DTLS      bool
	DTLSError error

	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
	dtls *dtls.Conn
	pkts chan []byte
	done chan struct{}
	once sync.Once
	rerr error
}

func (c ClientConfig) tlsConfig(host string) *tls.Config {
	cfg := &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}}
	if c.Pin != "" {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			got, err := Pin(tls.Certificate{Certificate: [][]byte{cs.PeerCertificates[0].Raw}})
			if err != nil || got != c.Pin {
				return fmt.Errorf("server certificate %s does not match %s", got, c.Pin)
			}
			return nil
		}
	}
	return cfg
}

// Connect logs in and opens the CSTP tunnel.
func Connect(cfg ClientConfig, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("server must be https://host[:port], got %q", cfg.Server)
	}
	hostport := u.Host
	if u.Port() == "" {
		hostport = net.JoinHostPort(u.Hostname(), "443")
	}
	dialer := &net.Dialer{Timeout: timeout}
	dial := func() (*tls.Conn, error) {
		c, err := tls.DialWithDialer(dialer, "tcp", hostport, cfg.tlsConfig(u.Hostname()))
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(timeout))
		return c, nil
	}

	// Login (aggregate XML auth, as openconnect does).
	c, err := dial()
	if err != nil {
		return nil, err
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2"><version who="vpn">v9.12</version><device-id>alatyr-tester</device-id><auth><username>%s</username><password>%s</password></auth></config-auth>`,
		xmlEscape(cfg.User), xmlEscape(cfg.Password))
	req, _ := http.NewRequest(http.MethodPost, cfg.Server+"/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("X-Transcend-Version", "1")
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("login: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	c.Close()
	var cookie string
	for _, ck := range resp.Cookies() {
		if ck.Name == "webvpn" && ck.Value != "" {
			cookie = ck.Value
		}
	}
	if cookie == "" {
		var ca struct {
			Type string `xml:"type,attr"`
			Err  string `xml:"auth>error"`
		}
		xml.Unmarshal(raw, &ca)
		if ca.Err != "" {
			return nil, fmt.Errorf("login rejected: %s", ca.Err)
		}
		return nil, fmt.Errorf("login: HTTP %d, no session cookie (type %q)", resp.StatusCode, ca.Type)
	}

	// Tunnel.
	tc, err := dial()
	if err != nil {
		return nil, err
	}
	dtlsHdr := ""
	if !cfg.NoDTLS {
		dtlsHdr = "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\n"
	}
	fmt.Fprintf(tc, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: %s\r\nUser-Agent: Open AnyConnect VPN Agent v9.12\r\nCookie: webvpn=%s\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: alatyr-tester\r\nX-CSTP-MTU: 1406\r\nX-CSTP-Base-MTU: 1500\r\nX-CSTP-Address-Type: IPv4\r\n%s\r\n", u.Host, cookie, dtlsHdr)
	br := bufio.NewReader(tc)
	resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		tc.Close()
		return nil, fmt.Errorf("CONNECT: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		tc.Close()
		return nil, fmt.Errorf("CONNECT: HTTP %d", resp.StatusCode)
	}
	cl := &Client{conn: tc, r: br, MTU: 1280, pkts: make(chan []byte, 1024), done: make(chan struct{})}
	if cl.Addr, err = netip.ParseAddr(resp.Header.Get("X-CSTP-Address")); err != nil {
		tc.Close()
		return nil, fmt.Errorf("CONNECT: no X-CSTP-Address")
	}
	for _, d := range resp.Header.Values("X-CSTP-DNS") {
		if a, err := netip.ParseAddr(d); err == nil {
			cl.DNS = append(cl.DNS, a)
		}
	}
	if m, err := strconv.Atoi(resp.Header.Get("X-CSTP-MTU")); err == nil && m >= 576 {
		cl.MTU = m
	}
	tc.SetDeadline(time.Time{})
	go cl.tlsReader()
	switch {
	case cfg.NoDTLS:
	case resp.Header.Get("X-DTLS-CipherSuite") != "PSK-NEGOTIATE":
		cl.DTLSError = errors.New("the server did not offer PSK-NEGOTIATE DTLS")
	default:
		cl.DTLSError = cl.startDTLS(tc, resp.Header, u.Hostname(), timeout, cfg.noAppID)
		cl.DTLS = cl.DTLSError == nil
	}
	return cl, nil
}

// fixedSession makes pion put the App-ID into the ClientHello session_id
// field, as openconnect does; the server never resumes it.
type fixedSession struct{ s dtls.Session }

func (f fixedSession) Get([]byte) (dtls.Session, error) { return f.s, nil }
func (fixedSession) Set([]byte, dtls.Session) error     { return nil }
func (fixedSession) Del([]byte) error                   { return nil }

func (c *Client) sessionStore(sess dtls.Session, none bool) dtls.SessionStore {
	if none {
		return nil
	}
	return fixedSession{sess}
}

func (c *Client) startDTLS(tc *tls.Conn, h http.Header, host string, timeout time.Duration, noAppID bool) error {
	appID, err := hex.DecodeString(h.Get("X-DTLS-App-ID"))
	if err != nil || len(appID) == 0 || len(appID) > 32 {
		return fmt.Errorf("bad X-DTLS-App-ID %q", h.Get("X-DTLS-App-ID"))
	}
	port, err := strconv.Atoi(h.Get("X-DTLS-Port"))
	if err != nil {
		return fmt.Errorf("bad X-DTLS-Port %q", h.Get("X-DTLS-Port"))
	}
	st := tc.ConnectionState()
	psk, err := st.ExportKeyingMaterial("EXPORTER-openconnect-psk", nil, 32)
	if err != nil {
		return err
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	secret := make([]byte, 48)
	rand.Read(secret)
	suite := dtls.TLS_PSK_WITH_AES_128_GCM_SHA256
	conn, err := dtls.Client(pc, raddr, &dtls.Config{
		PSK:                  func([]byte) ([]byte, error) { return psk, nil },
		PSKIdentityHint:      []byte("psk"),
		CipherSuites:         []dtls.CipherSuiteID{suite},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
		SessionStore: c.sessionStore(dtls.Session{
			ID: appID, Secret: secret, Version: 1, IsClient: true, CipherSuiteID: suite,
			IdentityHint: []byte("psk"), PSKHash: sha256.Sum256(psk), ExtendedMasterSecret: true,
		}, noAppID),
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		err = conn.HandshakeContext(ctx)
		cancel()
	}
	if err != nil {
		pc.Close()
		return fmt.Errorf("DTLS handshake: %w", err)
	}
	c.dtls = conn
	go c.dtlsReader()
	return nil
}

func (c *Client) push(p []byte) {
	select {
	case c.pkts <- p:
	case <-c.done:
	}
}

func (c *Client) fail(err error) {
	c.once.Do(func() {
		c.rerr = err
		close(c.done)
	})
}

func (c *Client) tlsReader() {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
			c.fail(err)
			return
		}
		if string(hdr[:4]) != "STF\x01" {
			c.fail(errors.New("bad CSTP frame"))
			return
		}
		p := make([]byte, binary.BigEndian.Uint16(hdr[4:6]))
		if _, err := io.ReadFull(c.r, p); err != nil {
			c.fail(err)
			return
		}
		switch hdr[6] {
		case pktData:
			c.push(p)
		case pktDPDReq:
			c.write(pktDPDResp, p)
		case pktDisconnect, pktTerminate:
			c.fail(io.EOF)
			return
		}
	}
}

func (c *Client) dtlsReader() {
	buf := make([]byte, 65535)
	for {
		n, err := c.dtls.Read(buf)
		if err != nil {
			return // the TLS channel stays
		}
		if n > 0 && buf[0] == pktData {
			c.push(append([]byte(nil), buf[1:n]...))
		} else if n > 0 && buf[0] == pktDPDReq {
			resp := append([]byte(nil), buf[:n]...)
			resp[0] = pktDPDResp
			c.dtls.Write(resp)
		}
	}
}

func xmlEscape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// ReadPacket returns the next IP packet from the server (either channel).
func (c *Client) ReadPacket() ([]byte, error) {
	select {
	case p := <-c.pkts:
		return p, nil
	case <-c.done:
		return nil, c.rerr
	}
}

// WritePacket sends an IP packet, over DTLS when it is up.
func (c *Client) WritePacket(p []byte) error {
	if c.dtls != nil {
		rec := make([]byte, 1+len(p))
		copy(rec[1:], p)
		_, err := c.dtls.Write(rec)
		return err
	}
	return c.write(pktData, p)
}

func (c *Client) write(typ byte, p []byte) error {
	frame := make([]byte, 8+len(p))
	copy(frame, "STF\x01")
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(p)))
	frame[6] = typ
	copy(frame[8:], p)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.conn.Write(frame)
	return err
}

// Close sends a disconnect and closes the connection.
func (c *Client) Close() error {
	if c.dtls != nil {
		c.dtls.Close()
	}
	c.write(pktDisconnect, []byte{0xb0})
	c.fail(net.ErrClosed)
	return c.conn.Close()
}
