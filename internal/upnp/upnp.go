// Package upnp talks to the home router over UPnP IGD: it finds the router,
// reads its WAN address (to tell a public IP from carrier-grade NAT) and
// opens port forwardings for the relay.
package upnp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Gateway is a router's WAN connection service.
type Gateway struct {
	Host        string // router address
	ServiceType string
	ControlURL  string
	LocalIP     netip.Addr // our address as seen by the router
	client      *http.Client
}

var searchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
}

// wanServices in order of preference.
var wanServices = []string{
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
}

// noProxy: the router is on the LAN; never go through HTTP(S)_PROXY.
var noProxy = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}

// Discover finds an Internet Gateway Device on the local network.
func Discover(ctx context.Context) (*Gateway, error) {
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range searchTargets {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	pc.SetReadDeadline(deadline)
	seen := map[string]bool{}
	buf := make([]byte, 4096)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, errors.New("no UPnP router answered (UPnP is off on the router or blocked)")
		}
		loc := headerValue(buf[:n], "location")
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		if gw, err := fromDescription(ctx, loc); err == nil {
			return gw, nil
		}
	}
}

func headerValue(resp []byte, name string) string {
	for _, line := range strings.Split(string(resp), "\r\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var serviceRe = regexp.MustCompile(`(?s)<service>(.*?)</service>`)
var tagRe = func(tag string) *regexp.Regexp {
	return regexp.MustCompile(`<` + tag + `>\s*([^<]*?)\s*</` + tag + `>`)
}
var serviceTypeRe, controlURLRe, urlBaseRe = tagRe("serviceType"), tagRe("controlURL"), tagRe("URLBase")

func fromDescription(ctx context.Context, loc string) (*Gateway, error) {
	u, err := url.Parse(loc)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("bad location %q", loc)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	resp, err := noProxy.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	base := u
	if m := urlBaseRe.FindSubmatch(raw); m != nil {
		if b, err := url.Parse(string(m[1])); err == nil && b.Host != "" {
			base = b
		}
	}
	found := map[string]string{}
	for _, m := range serviceRe.FindAllSubmatch(raw, -1) {
		st, ctl := serviceTypeRe.FindSubmatch(m[1]), controlURLRe.FindSubmatch(m[1])
		if st != nil && ctl != nil {
			found[string(st[1])] = string(ctl[1])
		}
	}
	for _, st := range wanServices {
		ctl, ok := found[st]
		if !ok {
			continue
		}
		cu, err := base.Parse(ctl)
		if err != nil {
			return nil, err
		}
		gw := &Gateway{Host: u.Hostname(), ServiceType: st, ControlURL: cu.String(), client: noProxy}
		if c, err := net.Dial("udp4", net.JoinHostPort(u.Hostname(), "1900")); err == nil {
			gw.LocalIP, _ = netip.AddrFromSlice(c.LocalAddr().(*net.UDPAddr).IP.To4())
			c.Close()
		}
		return gw, nil
	}
	return nil, errors.New("the router has no WAN connection service")
}

// SOAPError is a UPnP error returned by the router.
type SOAPError struct {
	Code        int
	Description string
}

func (e *SOAPError) Error() string { return fmt.Sprintf("UPnP error %d: %s", e.Code, e.Description) }

const (
	errOnlyPermanentLease = 725
	errConflict           = 718
)

func (g *Gateway) call(ctx context.Context, action string, args [][2]string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&b, `<u:%s xmlns:u="%s">`, action, g.ServiceType)
	for _, a := range args {
		fmt.Fprintf(&b, "<%s>", a[0])
		xml.EscapeText(&b, []byte(a[1]))
		fmt.Fprintf(&b, "</%s>", a[0])
	}
	fmt.Fprintf(&b, `</u:%s></s:Body></s:Envelope>`, action)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.ControlURL, &b)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+g.ServiceType+`#`+action+`"`)
	client := g.client
	if client == nil {
		client = noProxy
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		e := &SOAPError{Description: resp.Status}
		if m := tagRe("errorCode").FindSubmatch(raw); m != nil {
			e.Code, _ = strconv.Atoi(string(m[1]))
		}
		if m := tagRe("errorDescription").FindSubmatch(raw); m != nil {
			e.Description = string(m[1])
		}
		return nil, e
	}
	return raw, nil
}

// ExternalIP returns the router's WAN address.
func (g *Gateway) ExternalIP(ctx context.Context) (netip.Addr, error) {
	raw, err := g.call(ctx, "GetExternalIPAddress", nil)
	if err != nil {
		return netip.Addr{}, err
	}
	m := tagRe("NewExternalIPAddress").FindSubmatch(raw)
	if m == nil {
		return netip.Addr{}, errors.New("no external address in the answer")
	}
	return netip.ParseAddr(string(m[1]))
}

// AddPortMapping forwards proto ("TCP"/"UDP") external port to our
// internal port. A zero lease asks for a permanent mapping.
func (g *Gateway) AddPortMapping(ctx context.Context, proto string, external, internal int, desc string, lease time.Duration) error {
	_, err := g.call(ctx, "AddPortMapping", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(external)},
		{"NewProtocol", proto},
		{"NewInternalPort", strconv.Itoa(internal)},
		{"NewInternalClient", g.LocalIP.String()},
		{"NewEnabled", "1"},
		{"NewPortMappingDescription", desc},
		{"NewLeaseDuration", strconv.Itoa(int(lease / time.Second))},
	})
	return err
}

// DeletePortMapping removes a forwarding.
func (g *Gateway) DeletePortMapping(ctx context.Context, proto string, external int) error {
	_, err := g.call(ctx, "DeletePortMapping", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(external)},
		{"NewProtocol", proto},
	})
	return err
}

// NATKind classifies the router's WAN address: "public", "cgnat" (carrier-
// grade NAT, 100.64.0.0/10) or "private" (the router is itself behind
// another NAT). Forwarding from the internet only works with "public".
func NATKind(a netip.Addr) string {
	switch {
	case !a.IsValid():
		return ""
	case netip.MustParsePrefix("100.64.0.0/10").Contains(a):
		return "cgnat"
	case a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified():
		return "private"
	}
	return "public"
}
