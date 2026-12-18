package relay

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/netip"

	"alatyr/internal/awgconf"
	"alatyr/internal/openconnect"
	"alatyr/internal/store"
)

// openConnectCert returns the TLS identity: the files from config.yaml when
// set, otherwise the self-signed certificate kept in the store.
func (r *Relay) openConnectCert(srv *store.Server) (tls.Certificate, error) {
	if r.opts.OCCertFile != "" || r.opts.OCKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(r.opts.OCCertFile, r.opts.OCKeyFile)
		if err != nil {
			return cert, fmt.Errorf("OpenConnect: сертификат из config.yaml: %w", err)
		}
		return cert, nil
	}
	return tls.X509KeyPair([]byte(srv.CertPEM), []byte(srv.KeyPEM))
}

func (r *Relay) startOpenConnect(port int) error {
	srv, err := r.opts.Store.EnsureServer(awgconf.ProtoOC)
	if err != nil {
		return err
	}
	if srv.CertPEM == "" && r.opts.OCCertFile == "" {
		return fmt.Errorf("OpenConnect: нет сертификата сервера")
	}
	cert, err := r.openConnectCert(srv)
	if err != nil {
		return err
	}
	pin, err := openconnect.Pin(cert)
	if err != nil {
		return fmt.Errorf("OpenConnect: сертификат: %w", err)
	}
	oc, err := openconnect.Listen(openconnect.Options{
		Port: port,
		// Behind port forwarding clients must send DTLS to the external port.
		DTLSPort: func() int { return r.opts.Store.Settings().Listeners[awgconf.ProtoOC].Endpoint() },
		Cert:     cert,
		MTU:      r.opts.MTU,
		Subnet:   r.opts.Subnet,
		DNS:      []string{r.opts.Gateway.String()},
		Login:    r.openConnectLogin,
		Lookup:   r.openConnectLookup,
		Packet:   func(pkt []byte, sink openconnect.Sink) { r.fromUser(pkt, sink) },
		Debug:    r.opts.Debug,
	})
	if err != nil {
		log.Printf("OpenConnect listener on TCP %d: %v", port, err)
		return fmt.Errorf("OpenConnect: не удалось занять TCP-порт %d (занят?)", port)
	}
	r.mu.Lock()
	r.inbound[awgconf.ProtoOC] = &inbound{proto: awgconf.ProtoOC, port: port, oc: oc, pin: pin}
	r.mu.Unlock()
	log.Printf("listening OpenConnect on TCP 0.0.0.0:%d (server certificate %s)", port, pin)
	return nil
}

func ocAccount(u store.User) (openconnect.Account, bool) {
	a, err := netip.ParseAddr(u.Address)
	if err != nil || u.Disabled || u.Protocol != awgconf.ProtoOC {
		return openconnect.Account{}, false
	}
	return openconnect.Account{Key: u.PublicKey, Name: u.Name, Addr: a}, true
}

func (r *Relay) openConnectLogin(login, password string) (openconnect.Account, bool) {
	for _, u := range r.opts.Store.Users() {
		if u.Protocol == awgconf.ProtoOC && u.Login == login {
			if acc, ok := ocAccount(u); ok && openconnect.CheckPassword(u.Password, password) {
				return acc, true
			}
			return openconnect.Account{}, false
		}
	}
	return openconnect.Account{}, false
}

func (r *Relay) openConnectLookup(key string) (openconnect.Account, bool) {
	for _, u := range r.opts.Store.Users() {
		if u.PublicKey == key {
			return ocAccount(u)
		}
	}
	return openconnect.Account{}, false
}

// OpenConnectPin returns the pin-sha256 of the running OpenConnect server
// certificate ("" when the protocol is off).
func (r *Relay) OpenConnectPin() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ib := r.inbound[awgconf.ProtoOC]; ib != nil {
		return ib.pin
	}
	return ""
}
