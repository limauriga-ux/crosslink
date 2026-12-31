package netroute

import "net"

// IPv4Interface is the adapter state needed for TUN ownership and hand-offs.
// Flags reports only whether the adapter is up or loopback.
type IPv4Interface struct {
	Name  string
	Flags net.Flags
	IPv4  []net.IP
}
