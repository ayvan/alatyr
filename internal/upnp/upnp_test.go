package upnp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIGD is a minimal WANIPConnection control endpoint.
type fakeIGD struct {
	mu            sync.Mutex
	externalIP    string
	onlyPermanent bool
	mappings      map[string]string // "UDP/51821" -> "internalClient:port lease"
	calls         []string
}

func (f *fakeIGD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	action := r.Header.Get("SOAPAction")
	arg := func(name string) string {
		m := regexp.MustCompile(`<` + name + `>([^<]*)</` + name + `>`).FindSubmatch(body)
		if m == nil {
			return ""
		}
		return string(m[1])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, action)
	fault := func(code, desc string) {
		w.WriteHeader(500)
		io.WriteString(w, `<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>`+code+`</errorCode><errorDescription>`+desc+`</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
	}
	switch {
	case strings.HasSuffix(action, `#GetExternalIPAddress"`):
		io.WriteString(w, `<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>`+f.externalIP+`</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
	case strings.HasSuffix(action, `#AddPortMapping"`):
		if f.onlyPermanent && arg("NewLeaseDuration") != "0" {
			fault("725", "OnlyPermanentLeasesSupported")
			return
		}
		f.mappings[arg("NewProtocol")+"/"+arg("NewExternalPort")] = arg("NewInternalClient") + ":" + arg("NewInternalPort") + " " + arg("NewLeaseDuration")
		io.WriteString(w, `<s:Envelope><s:Body/></s:Envelope>`)
	case strings.HasSuffix(action, `#DeletePortMapping"`):
		delete(f.mappings, arg("NewProtocol")+"/"+arg("NewExternalPort"))
		io.WriteString(w, `<s:Envelope><s:Body/></s:Envelope>`)
	default:
		fault("401", "Invalid Action")
	}
}

func newFake(t *testing.T, ip string) (*fakeIGD, *Gateway) {
	f := &fakeIGD{externalIP: ip, mappings: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Gateway{Host: "127.0.0.1", ServiceType: wanServices[1], ControlURL: srv.URL,
		LocalIP: netip.MustParseAddr("192.168.1.20"), client: srv.Client()}
}

func TestNATKind(t *testing.T) {
	for ip, want := range map[string]string{"100.67.99.215": "cgnat", "192.168.0.5": "private", "10.1.2.3": "private", "23.111.23.154": "public"} {
		if got := NATKind(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

func TestManagerOpensRenewsAndCloses(t *testing.T) {
	f, gw := newFake(t, "100.67.99.215")
	m := NewManager()
	m.discover = func(context.Context) (*Gateway, error) { return gw, nil }
	m.Set(true, []Mapping{{Proto: "UDP", External: 51821, Internal: 51821, Name: "AmneziaWG 1.0"}, {Proto: "TCP", External: 4443, Internal: 44443, Name: "OpenConnect"}})
	m.reconcile()
	st := m.Status()
	if st.ExternalIP != "100.67.99.215" || st.NAT != "cgnat" || len(st.Mappings) != 2 || !st.Mappings[0].OK || !st.Mappings[1].OK {
		t.Fatalf("status: %+v", st)
	}
	if f.mappings["TCP/4443"] != "192.168.1.20:44443 3600" {
		t.Fatalf("mappings: %v", f.mappings)
	}
	// Port change: the old forwarding is removed, the new one added.
	m.Set(true, []Mapping{{Proto: "UDP", External: 51900, Internal: 51821, Name: "AmneziaWG 1.0"}})
	m.reconcile()
	if _, ok := f.mappings["UDP/51821"]; ok || f.mappings["UDP/51900"] == "" || f.mappings["TCP/4443"] != "" {
		t.Fatalf("after change: %v", f.mappings)
	}
	// Disabled: everything of ours is closed, the address is still read.
	m.Set(false, nil)
	m.reconcile()
	if len(f.mappings) != 0 || m.Status().ExternalIP == "" {
		t.Fatalf("after disable: %v %+v", f.mappings, m.Status())
	}
}

func TestPermanentLeaseFallbackAndCloseCleansUp(t *testing.T) {
	f, gw := newFake(t, "31.172.74.179")
	f.onlyPermanent = true
	m := NewManager()
	m.discover = func(context.Context) (*Gateway, error) { return gw, nil }
	m.Set(true, []Mapping{{Proto: "UDP", External: 51820, Internal: 51820, Name: "WireGuard"}})
	go m.Run()
	for i := 0; i < 200 && len(m.Status().Mappings) == 0; i++ {
		m.Refresh()
		waitABit()
	}
	if st := m.Status(); st.NAT != "public" || len(st.Mappings) != 1 || !st.Mappings[0].OK {
		t.Fatalf("status: %+v", st)
	}
	f.mu.Lock()
	lease := f.mappings["UDP/51820"]
	f.mu.Unlock()
	if !strings.HasSuffix(lease, " 0") {
		t.Fatalf("lease fallback: %q", lease)
	}
	m.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.mappings) != 0 {
		t.Fatalf("Close left mappings: %v", f.mappings)
	}
}

func waitABit() { <-time.After(10 * time.Millisecond) }
