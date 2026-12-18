package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"alatyr/internal/openconnect"
)

// loadOpenConnect reads the OpenConnect details exported by Alatyr
// ("Server:", "Login:", "Password:", "Server certificate:" lines).
func loadOpenConnect(arg string) (openconnect.ClientConfig, bool) {
	f, err := os.Open(arg)
	if err != nil {
		return openconnect.ClientConfig{}, false
	}
	defer f.Close()
	var c openconnect.ClientConfig
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Server":
			c.Server = v
		case "Login":
			c.User = v
		case "Password":
			c.Password = v
		case "Server certificate":
			c.Pin = v
		}
	}
	return c, strings.HasPrefix(c.Server, "https://") && c.User != ""
}

func runOpenConnect(r *result, cfg openconnect.ClientConfig) int {
	fmt.Printf("awg-tester: OpenConnect, server %s, login %s\n", cfg.Server, cfg.User)
	start := time.Now()
	cl, err := openconnect.Connect(cfg, *timeout)
	if err != nil {
		r.fail("connect", "%v", err)
		return 1
	}
	defer cl.Close()
	r.ok("connect", "login and tunnel in %v: address %s, DNS %v, MTU %d",
		time.Since(start).Round(time.Millisecond), cl.Addr, cl.DNS, cl.MTU)
	if cl.DTLS {
		r.ok("dtls", "data channel over UDP (DTLS) is up")
	} else {
		r.warn("dtls", "no UDP channel, traffic over TLS/TCP (slower under load): %v", cl.DTLSError)
	}
	dns := cl.DNS
	if len(dns) == 0 {
		r.warn("dns", "the server announced no DNS, using 1.1.1.1")
		dns = append(dns, netip.MustParseAddr("1.1.1.1"))
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cl.Addr}, dns, cl.MTU)
	if err != nil {
		fmt.Println("netstack:", err)
		return 1
	}
	defer tunDev.Close()
	var rx, tx atomic.Uint64
	go func() { // tunnel -> netstack
		for {
			p, err := cl.ReadPacket()
			if err != nil {
				return
			}
			rx.Add(uint64(len(p)))
			tunDev.Write([][]byte{p}, 0)
		}
	}()
	go func() { // netstack -> tunnel
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := tunDev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				tx.Add(uint64(sizes[i]))
				if cl.WritePacket(bufs[i][:sizes[i]]) != nil {
					return
				}
			}
		}
	}()
	return checks(r, tnet, dns, func() (uint64, uint64) { return rx.Load(), tx.Load() })
}
