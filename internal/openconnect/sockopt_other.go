//go:build !linux && !darwin

package openconnect

import "net"

// limitUnsent is a no-op: Windows sizes the send backlog to the measured
// bandwidth-delay product by itself (setting SO_SNDBUF would disable that).
func limitUnsent(*net.TCPConn, int) {}
