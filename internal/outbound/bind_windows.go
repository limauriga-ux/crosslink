//go:build windows

package outbound

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF (IPv4 expects network byte order)
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF (IPv6 expects host byte order)
)

func bindToInterface(ifIndex int, ifName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var innerErr error
		err := c.Control(func(fd uintptr) {
			handle := windows.Handle(fd)
			switch network {
			case "tcp6", "udp6", "ip6":
				innerErr = windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIndex)
			default:
				// Windows IP_UNICAST_IF requires the interface index in network byte order (htonl).
				var bytes [4]byte
				binary.BigEndian.PutUint32(bytes[:], uint32(ifIndex))
				networkOrder := *(*int32)(unsafe.Pointer(&bytes[0]))
				innerErr = windows.SetsockoptInt(handle, windows.IPPROTO_IP, ipUnicastIf, int(networkOrder))
			}
		})
		if err != nil {
			return err
		}
		return innerErr
	}
}

// defaultRouteIfaceName queries the Windows IPv4 forwarding table (IP Helper API)
// and returns the physical interface owning the lowest-metric default route (0.0.0.0/0),
// skipping VPN/virtual adapters such as CrossLink/Wintun/Hyper-V/WSL.
func defaultRouteIfaceName() string {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return ""
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	bestName := ""
	var bestMetric uint32 = ^uint32(0)
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		iface, err := net.InterfaceByIndex(int(row.InterfaceIndex))
		if err != nil || !isPhysical(*iface) {
			continue
		}
		metric := row.Metric
		if bestName == "" || metric < bestMetric {
			bestName = iface.Name
			bestMetric = metric
		}
	}
	return bestName
}
