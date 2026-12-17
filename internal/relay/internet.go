package relay

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"alatyr/internal/dns"
)

// InternetStatus is the result of the last external DNS check through the VPN.
type InternetStatus struct {
	CheckedAt time.Time        `json:"checked_at"`
	Targets   []InternetTarget `json:"targets"`
}

type InternetTarget struct {
	Address   string `json:"address"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Error     string `json:"error,omitempty"`
}

// UpstreamInternet returns the most recent result, if available.
func (r *Relay) UpstreamInternet() *InternetStatus { return r.internet.Load() }

func (r *Relay) checkUpstreamInternet(ctx context.Context) *InternetStatus {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	exchanger := dns.NetExchanger{Dial: func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
		if network == "tcp" {
			return r.DialTCP(ctx, dst)
		}
		return r.DialUDP(dst)
	}}
	targets := []InternetTarget{{Address: "1.1.1.1"}, {Address: "8.8.8.8"}}
	var workers sync.WaitGroup
	for i := range targets {
		workers.Go(func() {
			target := &targets[i]
			start := time.Now()
			_, err := exchanger.LookupIPv4(ctx, netip.MustParseAddrPort(target.Address+":53"), "example.com")
			target.ElapsedMS = time.Since(start).Milliseconds()
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					target.Error = "таймаут DNS"
				} else {
					target.Error = err.Error()
				}
			}
		})
	}
	workers.Wait()
	return &InternetStatus{CheckedAt: time.Now(), Targets: targets}
}

func (r *Relay) reportUpstreamInternet(result *InternetStatus) {
	previous := r.internet.Swap(result)
	for i, t := range result.Targets {
		if previous != nil && previous.Targets[i].Error == t.Error {
			continue
		}
		if t.Error == "" {
			log.Printf("upstream internet: %s answered DNS through the VPN in %d ms", t.Address, t.ElapsedMS)
		} else {
			log.Printf("upstream internet: DNS check via %s failed: %s", t.Address, t.Error)
		}
	}
}
