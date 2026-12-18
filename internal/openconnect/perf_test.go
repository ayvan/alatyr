package openconnect

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// TestPerf measures echo throughput and the delay a DPD probe sees while
// the downlink is saturated by a client that reads at a limited rate (like a
// router doing TLS on a slow CPU). Run with OC_PERF=1.
func TestPerf(t *testing.T) {
	if os.Getenv("OC_PERF") == "" {
		t.Skip("set OC_PERF=1")
	}
	for _, rate := range []int{0, 20 << 20 / 8} { // unlimited, 20 Mbit/s
		t.Run(fmt.Sprintf("read-rate-%d", rate), func(t *testing.T) { perf(t, rate) })
	}
}

func perf(t *testing.T, readRate int) {
	s, pin := testServer(t)
	tok := login(t, s, pin)
	c := dial(t, s, pin)
	c.NetConn().(*net.TCPConn).SetReadBuffer(128 << 10)
	fmt.Fprintf(c, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn\r\nCookie: webvpn=%s\r\n\r\n", tok)
	r := bufio.NewReader(c)
	if _, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect}); err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 1280)
	pkt[0] = 0x45
	copy(pkt[12:16], netip.MustParseAddr("10.66.66.5").AsSlice())
	frame := append([]byte{'S', 'T', 'F', 1, 0, 0, pktData, 0}, pkt...)
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(pkt)))

	var got atomic.Int64
	var dpdDelays []time.Duration
	done := make(chan struct{})
	go func() {
		defer close(done)
		var hdr [8]byte
		start := time.Now()
		for {
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[4:6]))
			body := make([]byte, n)
			if _, err := io.ReadFull(r, body); err != nil {
				return
			}
			total := got.Add(int64(n + 8))
			if n >= 28 {
				sent := int64(binary.BigEndian.Uint64(body[20:28]))
				dpdDelays = append(dpdDelays, time.Duration(time.Now().UnixNano()-sent))
			}
			if readRate > 0 { // pace reading
				if ahead := time.Duration(float64(total)/float64(readRate)*float64(time.Second)) - time.Since(start); ahead > 0 {
					time.Sleep(ahead)
				}
			}
		}
	}()

	const dur = 4 * time.Second
	deadline := time.Now().Add(dur)
	w := bufio.NewWriterSize(c, 64<<10)
	for time.Now().Before(deadline) {
		for i := 0; i < 32; i++ {
			binary.BigEndian.PutUint64(frame[8+20:8+28], uint64(time.Now().UnixNano()))
			w.Write(frame)
		}
		w.Flush()
	}
	time.Sleep(200 * time.Millisecond)
	mbit := float64(got.Load()) * 8 / dur.Seconds() / 1e6
	slices.Sort(dpdDelays)
	pct := func(p float64) time.Duration {
		if len(dpdDelays) == 0 {
			return 0
		}
		return dpdDelays[int(p*float64(len(dpdDelays)-1))].Round(time.Millisecond)
	}
	t.Logf("downlink %.0f Mbit/s, packet delay p50 %v, p99 %v, max %v", mbit, pct(0.5), pct(0.99), pct(1))
	c.Close()
	<-done
}
