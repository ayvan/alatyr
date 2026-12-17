package router

import (
	"context"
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

	"alatyr/internal/rules"
)

// ProbeRoute records an actual dial and the rule used for it.
type ProbeRoute struct {
	Host        string   `json:"host"`
	Destination string   `json:"destination"`
	Decision    Decision `json:"decision"`
}

type HTTPProbe struct {
	URL         string       `json:"url"`
	Status      int          `json:"status,omitempty"`
	ContentType string       `json:"content_type,omitempty"`
	BytesRead   int64        `json:"bytes_read"`
	ElapsedMS   int64        `json:"elapsed_ms"`
	Routes      []ProbeRoute `json:"routes,omitempty"`
	Error       string       `json:"error,omitempty"`
}

type PingProbe struct {
	IP        string `json:"ip,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Error     string `json:"error,omitempty"`
}

// ParseProbeURL also accepts a bare host or host/path, defaulting to HTTPS.
func ParseProbeURL(input string) (*url.URL, error) {
	input = strings.TrimSpace(input)
	if scheme := strings.Index(input, "://"); scheme < 0 || strings.Contains(input[:scheme], "/") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil {
		return nil, errors.New("нужен домен, IPv4-адрес или URL http(s)://")
	}
	if err := validateProbeURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

func validateProbeURL(u *url.URL) error {
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return errors.New("нужен домен, IPv4-адрес или URL http(s):// без логина и пароля")
	}
	return nil
}

func (r *Router) resolveProbeIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); ip.Is4() {
			return []netip.Addr{ip}, nil
		}
		return nil, errors.New("поддерживается только IPv4")
	}
	name, ok := rules.NormHost(host)
	if !ok {
		return nil, errors.New("некорректное имя сайта")
	}
	return r.opts.DNS.LookupIPv4(ctx, name)
}

// ProbePing uses the same upstream path as ICMP from a relay user.
func (r *Router) ProbePing(ctx context.Context, host string) PingProbe {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	ips, err := r.resolveProbeIPv4(ctx, host)
	if err != nil {
		return PingProbe{Error: err.Error()}
	}
	ip := ips[0]
	if ip == r.opts.Gateway || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return PingProbe{IP: ip.String(), Error: "проверка ICMP доступна для адресов за VPN"}
	}
	pingCtx, cancelPing := context.WithTimeout(ctx, 3*time.Second)
	defer cancelPing()
	rtt, err := r.opts.Tunnel.Ping(pingCtx, ip)
	if errors.Is(err, context.DeadlineExceeded) {
		return PingProbe{IP: ip.String(), Error: "нет ответа ICMP"}
	}
	if err != nil {
		return PingProbe{IP: ip.String(), Error: err.Error()}
	}
	return PingProbe{IP: ip.String(), ElapsedMS: rtt.Milliseconds()}
}

// ProbeHTTP makes a bounded GET using the routing rules on every connection,
// including redirects, and reads a small sample of the response.
func (r *Router) ProbeHTTP(ctx context.Context, target *url.URL) HTTPProbe {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var mu sync.Mutex
	var routes []ProbeRoute
	transport := &http.Transport{
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return r.dialProbeHTTP(ctx, addr, func(route ProbeRoute) {
				mu.Lock()
				routes = append(routes, route)
				mu.Unlock()
			})
		},
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("слишком много перенаправлений")
		}
		return validateProbeURL(req.URL)
	}}
	result := HTTPProbe{URL: target.String()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err == nil {
		req.Header.Set("Accept", "text/html, */*;q=0.8")
		var resp *http.Response
		resp, err = client.Do(req)
		if resp != nil && err == nil {
			defer resp.Body.Close()
			result.URL = resp.Request.URL.String()
			result.Status = resp.StatusCode
			result.ContentType = resp.Header.Get("Content-Type")
			result.BytesRead, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		}
	}
	if err != nil {
		result.Error = err.Error()
	}
	result.ElapsedMS = time.Since(start).Milliseconds()
	mu.Lock()
	result.Routes = append([]ProbeRoute(nil), routes...)
	mu.Unlock()
	return result
}

func (r *Router) dialProbeHTTP(ctx context.Context, addr string, record func(ProbeRoute)) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || port == 53 {
		return nil, errors.New("укажите допустимый порт HTTP(S)")
	}
	ips, err := r.resolveProbeIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	c := r.cfg.Load()
	for _, ip := range ips {
		dst := netip.AddrPortFrom(ip, uint16(port))
		d, decided := r.decideIP(c, dst, false)
		switch {
		case ip == r.opts.Gateway:
			d = Decision{Action: rules.Block, Source: srcLAN}
		case !decided && sniffPorts[dst.Port()]:
			if _, err := netip.ParseAddr(host); err != nil {
				d = r.decideHost(c, host)
			} else {
				d = r.decideCached(c, ip)
			}
		case !decided:
			d = r.decideCached(c, ip)
		}
		d = lanGuard(c, ip, d)
		record(ProbeRoute{Host: host, Destination: dst.String(), Decision: d})
		var out net.Conn
		if d.Action == rules.Block {
			err = fmt.Errorf("соединение заблокировано (%s)", d.Source)
		} else {
			out, err = r.dialTCP(ctx, d.Action, dst)
		}
		if err == nil {
			return out, nil
		}
	}
	return nil, err
}
