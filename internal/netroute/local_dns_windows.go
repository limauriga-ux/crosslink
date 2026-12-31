//go:build windows

package netroute

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// One IP Helper call yields addresses for all adapters. Interface.Addrs would
// repeat this enumeration for every interface in each status request.
func IPv4Interfaces() ([]IPv4Interface, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	head, err := adapterAddresses(windows.AF_INET, flags)
	if err != nil {
		return nil, err
	}
	var interfaces []IPv4Interface
	for a := head; a != nil; a = a.Next {
		iface := IPv4Interface{Name: windows.UTF16PtrToString(a.FriendlyName)}
		if a.OperStatus == windows.IfOperStatusUp {
			iface.Flags |= net.FlagUp
		}
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			iface.Flags |= net.FlagLoopback
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip := u.Address.IP().To4(); ip != nil {
				iface.IPv4 = append(iface.IPv4, ip)
			}
		}
		interfaces = append(interfaces, iface)
	}
	return interfaces, nil
}

func adapterAddresses(family, flags uint32) (*windows.IpAdapterAddresses, error) {
	size := uint32(16 * 1024)
	for range 3 {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(family, flags, 0, head, &size)
		if err == nil {
			return head, nil
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, err
		}
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

// CurrentLocalDNSServers returns the DNS servers configured on the Windows
// network adapter named interfaceName (either static or DHCP-assigned) via
// GetAdaptersAddresses. Loopback, unspecified, and link-local addresses are
// skipped so queries never loop back into the host or fail on unroutable IPs.
func CurrentLocalDNSServers(interfaceName string) ([]netip.Addr, error) {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" {
		return nil, fmt.Errorf("invalid network interface %q", interfaceName)
	}
	target, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("find interface %q: %w", interfaceName, err)
	}

	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_UNICAST
	head, err := adapterAddresses(windows.AF_UNSPEC, flags)
	if err != nil {
		return nil, fmt.Errorf("query adapter DNS servers: %w", err)
	}

	seen := make(map[netip.Addr]struct{})
	var servers []netip.Addr
	for aa := head; aa != nil; aa = aa.Next {
		if int(aa.IfIndex) != target.Index && int(aa.Ipv6IfIndex) != target.Index {
			continue
		}
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			addr, ok := sockaddrToNetip(dns.Address.Sockaddr)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
				continue
			}
			// Prefer IPv4 first because CrossLink's DNS strategy is ipv4_only
			// and site-local IPv6 fec0:0:0:ffff::* placeholders are Windows
			// legacy stateless DNS defaults that do not answer queries.
			if addr.Is6() && isWindowsLegacySiteLocalDNS(addr) {
				continue
			}
			if _, exists := seen[addr]; exists {
				continue
			}
			seen[addr] = struct{}{}
			servers = append(servers, addr)
		}
		break
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("no DNS servers configured on %s", interfaceName)
	}
	return servers, nil
}

func sockaddrToNetip(raw *syscall.RawSockaddrAny) (netip.Addr, bool) {
	if raw == nil {
		return netip.Addr{}, false
	}
	sa, err := raw.Sockaddr()
	if err != nil {
		return netip.Addr{}, false
	}
	switch v := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(v.Addr), true
	case *syscall.SockaddrInet6:
		return netip.AddrFrom16(v.Addr), true
	default:
		return netip.Addr{}, false
	}
}

// isWindowsLegacySiteLocalDNS reports whether addr is one of Windows' legacy
// fec0:0:0:ffff::1..3 placeholder resolvers.
func isWindowsLegacySiteLocalDNS(addr netip.Addr) bool {
	if !addr.Is6() {
		return false
	}
	b := addr.As16()
	return b[0] == 0xfe && b[1] == 0xc0 &&
		b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 &&
		b[6] == 0xff && b[7] == 0xff
}
