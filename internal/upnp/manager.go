package upnp

import (
	"context"
	"errors"
	"log"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Mapping is a forwarding the relay wants on the router.
type Mapping struct {
	Proto    string `json:"proto"` // "TCP" or "UDP"
	External int    `json:"external"`
	Internal int    `json:"internal"`
	Name     string `json:"name"` // protocol title, for the UI and the router's list
}

func (m Mapping) key() string { return m.Proto + "/" + strconv.Itoa(m.External) }

// MappingStatus is the result of the last attempt for a mapping.
type MappingStatus struct {
	Mapping
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Status is what the web UI shows.
type Status struct {
	Enabled    bool            `json:"enabled"`
	Router     string          `json:"router,omitempty"` // empty: no UPnP router found
	ExternalIP string          `json:"external_ip,omitempty"`
	NAT        string          `json:"nat,omitempty"` // see NATKind
	Mappings   []MappingStatus `json:"mappings,omitempty"`
	Error      string          `json:"error,omitempty"`
	CheckedAt  time.Time       `json:"checked_at"`
}

const (
	checkInterval = 10 * time.Minute
	leaseTime     = time.Hour // renewed every checkInterval
	opTimeout     = 10 * time.Second
)

// Manager keeps the wanted forwardings open and watches the router's WAN
// address. Reading the address is always on (it changes nothing); opening
// ports only when enabled.
type Manager struct {
	discover func(context.Context) (*Gateway, error)

	mu        sync.Mutex
	enabled   bool
	want      []Mapping
	applied   map[string]Mapping // opened by us, by key
	permanent bool               // the router only accepts lease 0
	gw        *Gateway
	status    Status

	kick chan struct{}
	stop chan struct{}
	done chan struct{}
}

// NewManager creates a manager; call Run to start it.
func NewManager() *Manager {
	return &Manager{
		discover: Discover,
		applied:  map[string]Mapping{},
		kick:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// Set changes the wanted state and reconciles soon.
func (m *Manager) Set(enabled bool, want []Mapping) {
	m.mu.Lock()
	m.enabled = enabled
	m.want = append([]Mapping(nil), want...)
	m.mu.Unlock()
	m.Refresh()
}

// Refresh asks for a check now (e.g. the "check" button).
func (m *Manager) Refresh() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Status returns the last known state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status
	st.Mappings = append([]MappingStatus(nil), m.status.Mappings...)
	return st
}

// Run reconciles until Close.
func (m *Manager) Run() {
	defer close(m.done)
	t := time.NewTicker(checkInterval)
	defer t.Stop()
	m.reconcile()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
		case <-m.kick:
		}
		m.reconcile()
	}
}

// Close removes the forwardings we opened (best effort) and stops.
func (m *Manager) Close() {
	select {
	case <-m.stop:
		return
	default:
		close(m.stop)
	}
	<-m.done
	m.mu.Lock()
	gw, applied := m.gw, m.applied
	m.applied = map[string]Mapping{}
	m.mu.Unlock()
	if gw == nil {
		return
	}
	for _, mp := range applied {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		gw.DeletePortMapping(ctx, mp.Proto, mp.External)
		cancel()
	}
}

func (m *Manager) reconcile() {
	m.mu.Lock()
	enabled, want, gw := m.enabled, append([]Mapping(nil), m.want...), m.gw
	m.mu.Unlock()

	st := Status{Enabled: enabled, CheckedAt: time.Now()}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	if gw == nil {
		var err error
		if gw, err = m.discover(ctx); err != nil {
			st.Error = err.Error()
			m.setStatus(st, nil)
			return
		}
		log.Printf("upnp: router %s (%s), our address %s", gw.Host, gw.ServiceType, gw.LocalIP)
	}
	st.Router = gw.Host
	ip, err := gw.ExternalIP(ctx)
	if err != nil {
		// The router may have changed: rediscover next time.
		st.Error = err.Error()
		m.setStatus(st, nil)
		return
	}
	st.ExternalIP, st.NAT = ip.String(), NATKind(ip)
	m.mu.Lock()
	prevNAT := m.status.NAT
	m.mu.Unlock()
	if st.NAT != prevNAT && st.NAT != "public" {
		log.Printf("upnp: router WAN address %s is behind provider NAT (%s): forwarded ports are not reachable from the internet", ip, st.NAT)
	}

	if !enabled {
		want = nil
	}
	wanted := map[string]Mapping{}
	for _, mp := range want {
		wanted[mp.key()] = mp
	}
	// Remove ours that are no longer wanted (port changed, protocol off).
	m.mu.Lock()
	var stale []Mapping
	for k, mp := range m.applied {
		if w, ok := wanted[k]; !ok || w.Internal != mp.Internal {
			stale = append(stale, mp)
			delete(m.applied, k)
		}
	}
	permanent := m.permanent
	m.mu.Unlock()
	for _, mp := range stale {
		if err := gw.DeletePortMapping(ctx, mp.Proto, mp.External); err == nil {
			log.Printf("upnp: closed %s %d", mp.Proto, mp.External)
		}
	}
	for _, mp := range want {
		lease := leaseTime
		if permanent {
			lease = 0
		}
		desc := "alatyr " + mp.Name
		err := gw.AddPortMapping(ctx, mp.Proto, mp.External, mp.Internal, desc, lease)
		var se *SOAPError
		if errors.As(err, &se) && se.Code == errOnlyPermanentLease && lease != 0 {
			permanent = true
			err = gw.AddPortMapping(ctx, mp.Proto, mp.External, mp.Internal, desc, 0)
		}
		ms := MappingStatus{Mapping: mp, OK: err == nil}
		if err != nil {
			ms.Error = err.Error()
			if errors.As(err, &se) && se.Code == errConflict {
				ms.Error = "the router already forwards this port to another device"
			}
		}
		st.Mappings = append(st.Mappings, ms)
		m.mu.Lock()
		_, had := m.applied[mp.key()]
		if err == nil {
			m.applied[mp.key()] = mp
		}
		m.mu.Unlock()
		if err == nil && !had {
			log.Printf("upnp: opened %s %d -> %s:%d", mp.Proto, mp.External, gw.LocalIP, mp.Internal)
		} else if err != nil {
			log.Printf("upnp: %s %d: %v", mp.Proto, mp.External, err)
		}
	}
	sort.Slice(st.Mappings, func(i, j int) bool { return st.Mappings[i].key() < st.Mappings[j].key() })
	m.mu.Lock()
	m.permanent = permanent
	m.mu.Unlock()
	m.setStatus(st, gw)
}

func (m *Manager) setStatus(st Status, gw *Gateway) {
	m.mu.Lock()
	m.status = st
	m.gw = gw
	m.mu.Unlock()
}
