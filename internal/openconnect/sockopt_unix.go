//go:build linux || darwin

package openconnect

import (
	"net"

	"golang.org/x/sys/unix"
)

// limitUnsent caps the data waiting unsent in the socket (TCP_NOTSENT_LOWAT)
// without limiting the congestion window, so long-RTT clients keep their
// speed while a slow reader does not build up a deep queue.
func limitUnsent(c *net.TCPConn, n int) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
	})
}
