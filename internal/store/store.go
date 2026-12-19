// Package store keeps relay state (server keys, obfuscation profiles, users,
// admin password hash) in a single JSON file.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"alatyr/internal/awgconf"
	"alatyr/internal/openconnect"
)

// Server is the listening identity of one inbound protocol.
type Server struct {
	PrivateKey string            `json:"private_key"`
	PublicKey  string            `json:"public_key"`
	Params     map[string]string `json:"params"`
	// CertPEM and KeyPEM are the self-signed TLS identity of OpenConnect.
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
}

// User is a relay client.
type User struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Protocol     string `json:"protocol"`
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
	Address      string `json:"address"`
	// Login and Password authenticate OpenConnect users.
	Login     string    `json:"login,omitempty"`
	Password  string    `json:"password,omitempty"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// Listener holds the ports of one inbound protocol.
type Listener struct {
	// Port is the UDP port the relay listens on; 0 disables the protocol.
	Port int `json:"port"`
	// Disabled turns the protocol off while keeping its port.
	Disabled bool `json:"disabled,omitempty"`
	// ExternalPort is written into user configs (router port forwarding);
	// 0 means "same as Port".
	ExternalPort int `json:"external_port,omitempty"`
}

// Active returns the port to listen on, 0 when the protocol is off.
func (l Listener) Active() int {
	if l.Disabled {
		return 0
	}
	return l.Port
}

// Endpoint returns the port users should connect to.
func (l Listener) Endpoint() int {
	if l.ExternalPort > 0 {
		return l.ExternalPort
	}
	return l.Port
}

// Settings are relay options editable from the web UI.
type Settings struct {
	// PublicHost is the host/IP written into user configs; empty means the
	// host used to open the web UI.
	PublicHost string              `json:"public_host"`
	Listeners  map[string]Listener `json:"listeners"`
	// UPnP opens the listener ports on the home router automatically.
	UPnP bool `json:"upnp,omitempty"`
	// Language of the web UI: "ru", "en" or empty (browser default).
	Language string `json:"language,omitempty"`
}

func (st Settings) clone() Settings {
	out := Settings{PublicHost: st.PublicHost, Listeners: map[string]Listener{}, UPnP: st.UPnP, Language: st.Language}
	for k, v := range st.Listeners {
		out.Listeners[k] = v
	}
	return out
}

type data struct {
	AdminPasswordHash string             `json:"admin_password_hash,omitempty"`
	Settings          *Settings          `json:"settings,omitempty"`
	Routing           *Routing           `json:"routing,omitempty"`
	Servers           map[string]*Server `json:"servers"`
	Users             []*User            `json:"users"`
}

// Store is a concurrency-safe JSON-backed store.
type Store struct {
	mu       sync.Mutex
	path     string
	subnet   netip.Prefix
	d        data
	migrated bool
}

// legacyFile is the state file name used before the rename to Alatyr.
const legacyFile = "relay-data.json"

// Migrated reports whether the state was imported from re-vpnator.
func (s *Store) Migrated() bool { return s.migrated }

// ErrNotFound is returned for unknown users.
var ErrNotFound = errors.New("user not found")

// Open loads (or initialises) the store file. defaults and routing are used
// until they are saved from the web UI.
func Open(path string, subnet netip.Prefix, defaults Settings, routing Routing) (*Store, error) {
	s := &Store{path: path, subnet: subnet.Masked()}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// Migration from re-vpnator: pick up its state file next to ours.
		// The old file is left in place.
		if old, oerr := os.ReadFile(filepath.Join(filepath.Dir(path), legacyFile)); oerr == nil {
			raw, err = old, nil
			s.migrated = true
		}
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s.d); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if s.d.Servers == nil {
		s.d.Servers = map[string]*Server{}
	}
	save := s.migrated
	if s.d.Settings == nil {
		// Saved right away so that random default ports survive restarts.
		d := defaults.clone()
		s.d.Settings = &d
		save = true
	} else {
		// Protocols added in newer versions get their default listener.
		if s.d.Settings.Listeners == nil {
			s.d.Settings.Listeners = map[string]Listener{}
		}
		for proto, l := range defaults.Listeners {
			if _, ok := s.d.Settings.Listeners[proto]; !ok {
				s.d.Settings.Listeners[proto] = l
				save = true
			}
		}
	}
	if s.d.Routing == nil {
		r := routing.clone()
		s.d.Routing = &r
	}
	if save {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Settings returns a copy of the current settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Settings.clone()
}

// SetSettings replaces and persists the settings.
func (s *Store) SetSettings(st Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := st.clone()
	s.d.Settings = &c
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(&s.d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// EnsureServer returns the server identity for a protocol, creating it on
// first use.
func (s *Store) EnsureServer(proto string) (*Server, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if srv, ok := s.d.Servers[proto]; ok {
		return srv, nil
	}
	priv, pub, err := awgconf.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	params, err := awgconf.GenerateParams(proto)
	if err != nil {
		return nil, err
	}
	srv := &Server{PrivateKey: priv, PublicKey: pub, Params: params}
	if proto == awgconf.ProtoOC {
		if srv.CertPEM, srv.KeyPEM, err = openconnect.GenerateCert(); err != nil {
			return nil, err
		}
	}
	s.d.Servers[proto] = srv
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return srv, nil
}

// Server returns the server identity for a protocol (nil if missing).
func (s *Store) Server(proto string) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Servers[proto]
}

// HasPassword reports whether the admin password was set.
func (s *Store) HasPassword() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.AdminPasswordHash != ""
}

// SetPassword stores a bcrypt hash (salt is embedded in the hash string).
func (s *Store) SetPassword(pw string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.AdminPasswordHash = string(h)
	return s.saveLocked()
}

// CheckPassword verifies the admin password.
func (s *Store) CheckPassword(pw string) bool {
	s.mu.Lock()
	h := s.d.AdminPasswordHash
	s.mu.Unlock()
	return h != "" && bcrypt.CompareHashAndPassword([]byte(h), []byte(pw)) == nil
}

// Users returns a copy of all users sorted by creation time.
func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]User, 0, len(s.d.Users))
	for _, u := range s.d.Users {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// User returns a user by ID.
func (s *Store) User(id string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.d.Users {
		if u.ID == id {
			return *u, nil
		}
	}
	return User{}, ErrNotFound
}

// AddUser creates a user with fresh keys and the next free address.
func (s *Store) AddUser(name, proto string) (User, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return User{}, errors.New("name must be 1..64 characters")
	}
	priv, pub, err := awgconf.GenerateKeyPair()
	if err != nil {
		return User{}, err
	}
	psk, err := awgconf.GenerateSymmetricKey()
	if err != nil {
		return User{}, err
	}
	var idb [8]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	addr, err := s.nextAddrLocked()
	if err != nil {
		return User{}, err
	}
	var login, password string
	if proto == awgconf.ProtoOC {
		login = s.freeLoginLocked(name)
		if password, err = randomPassword(); err != nil {
			return User{}, err
		}
	}
	u := &User{
		ID:           hex.EncodeToString(idb[:]),
		Name:         name,
		Protocol:     proto,
		PrivateKey:   priv,
		PublicKey:    pub,
		PresharedKey: psk,
		Address:      addr.String(),
		Login:        login,
		Password:     password,
		CreatedAt:    time.Now().UTC(),
	}
	s.d.Users = append(s.d.Users, u)
	if err := s.saveLocked(); err != nil {
		s.d.Users = s.d.Users[:len(s.d.Users)-1]
		return User{}, err
	}
	return *u, nil
}

func (s *Store) nextAddrLocked() (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, u := range s.d.Users {
		if a, err := netip.ParseAddr(u.Address); err == nil {
			used[a] = true
		}
	}
	// .0 is the network, .1 is the relay itself.
	a := s.subnet.Addr().Next().Next()
	for s.subnet.Contains(a) {
		next := a.Next()
		if !s.subnet.Contains(next) { // broadcast address
			break
		}
		if !used[a] {
			return a, nil
		}
		a = next
	}
	return netip.Addr{}, errors.New("no free addresses left in subnet")
}

// DeleteUser removes a user.
func (s *Store) DeleteUser(id string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, u := range s.d.Users {
		if u.ID == id {
			s.d.Users = append(s.d.Users[:i], s.d.Users[i+1:]...)
			return *u, s.saveLocked()
		}
	}
	return User{}, ErrNotFound
}

// SetDisabled enables or disables a user.
func (s *Store) SetDisabled(id string, disabled bool) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.d.Users {
		if u.ID == id {
			u.Disabled = disabled
			return *u, s.saveLocked()
		}
	}
	return User{}, ErrNotFound
}

// ClientConfig renders the user's AmneziaWG config. endpoint is host:port of
// the relay as seen by the user.
func (u User) ClientConfig(srv *Server, endpoint string, dns []string, mtu int) (string, error) {
	addr, err := netip.ParseAddr(u.Address)
	if err != nil {
		return "", err
	}
	cfg := &awgconf.Config{
		Interface: awgconf.Interface{
			PrivateKey: u.PrivateKey,
			Addresses:  []netip.Prefix{netip.PrefixFrom(addr, 32)},
			DNS:        dns,
			MTU:        mtu,
			Params:     srv.Params,
		},
		Peers: []awgconf.Peer{{
			PublicKey:    srv.PublicKey,
			PresharedKey: u.PresharedKey,
			// ::/0 keeps IPv6 from leaking around the tunnel; the relay
			// itself forwards IPv4 only.
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			Endpoint:            endpoint,
			PersistentKeepalive: "25",
		}},
	}
	return cfg.Render(), nil
}

var translit = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d", 'е': "e", 'ё': "e", 'ж': "zh", 'з': "z", 'и': "i",
	'й': "y", 'к': "k", 'л': "l", 'м': "m", 'н': "n", 'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t",
	'у': "u", 'ф': "f", 'х': "h", 'ц': "ts", 'ч': "ch", 'ш': "sh", 'щ': "sch", 'ъ': "", 'ы': "y", 'ь': "",
	'э': "e", 'ю': "yu", 'я': "ya", 'і': "i", 'ї': "yi", 'є': "ye", 'ґ': "g",
}

var unsafeName = regexp.MustCompile(`[^a-z0-9_.-]+`)

// Slug turns a user name into lowercase ASCII [a-z0-9_.-] (Cyrillic is
// transliterated); the result may be empty.
func Slug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if t, ok := translit[r]; ok {
			b.WriteString(t)
		} else {
			b.WriteRune(r)
		}
	}
	return strings.Trim(unsafeName.ReplaceAllString(b.String(), "_"), "_.-")
}

// freeLoginLocked derives a unique OpenConnect login from a user name.
func (s *Store) freeLoginLocked(name string) string {
	base := Slug(name)
	if len(base) > 32 {
		base = base[:32]
	}
	if base == "" {
		base = "user"
	}
	taken := map[string]bool{}
	for _, u := range s.d.Users {
		taken[u.Login] = true
	}
	login := base
	for i := 2; taken[login]; i++ {
		login = base + "-" + strconv.Itoa(i)
	}
	return login
}

// randomPassword returns 16 characters without look-alikes (easy to type
// into a router or TV).
func randomPassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	out := make([]byte, 16)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
