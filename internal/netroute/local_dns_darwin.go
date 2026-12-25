//go:build darwin

package netroute

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/limauriga-ux/crosslink/internal/boundedexec"
)

var systemDNSIPConfig = func(args ...string) ([]byte, error) {
	return boundedexec.CombinedOutput("/usr/sbin/ipconfig", args...)
}

// CurrentLocalDNSServers returns the DNS servers of the physical network
// currently attached to interfaceName. It prefers the DNS configuration saved
// before CrossLink pointed the macOS service at the TUN resolver, then the
// service's configured DNS, and finally the DHCP option for the interface.
//
// The DHCP query is deliberate: while the TUN is active the service's DNS is
// overridden with the TUN address, so reading it directly would loop back into
// the DNS graph. `ipconfig getpacket` still exposes the lease's option 6.
func CurrentLocalDNSServers(interfaceName string) ([]netip.Addr, error) {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" || strings.HasPrefix(interfaceName, "-") {
		return nil, fmt.Errorf("invalid network interface %q", interfaceName)
	}

	service := ""
	if services, err := networkServices(); err == nil {
		service = services[interfaceName]
	}
	if service != "" {
		systemDNSStateMu.Lock()
		state, exists, stateErr := loadSystemDNSState()
		systemDNSStateMu.Unlock()
		hasOverride := stateErr == nil && exists && state.Service == service
		if hasOverride {
			if servers := parseDNSAddresses(state.Servers); len(servers) > 0 {
				return servers, nil
			}
			// The original configuration was DHCP (no static servers). The
			// service currently points at the TUN address, so skip it below
			// and read the lease instead.
		} else {
			raw, err := getSystemDNSServers(service)
			if err == nil {
				if servers := parseDNSAddresses(raw); len(servers) > 0 {
					return servers, nil
				}
			}
		}
	}

	out, err := systemDNSIPConfig("getpacket", interfaceName)
	if err != nil {
		return nil, fmt.Errorf("read DHCP DNS for %s: %w", interfaceName, err)
	}
	servers := parseDHCPDNSServers(string(out))
	if len(servers) == 0 {
		return nil, fmt.Errorf("no DHCP DNS servers on %s", interfaceName)
	}
	return servers, nil
}

func parseDNSAddresses(raw []string) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(raw))
	servers := make([]netip.Addr, 0, len(raw))
	for _, value := range raw {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !address.IsValid() {
			continue
		}
		address = address.Unmap()
		if _, exists := seen[address]; exists {
			continue
		}
		seen[address] = struct{}{}
		servers = append(servers, address)
	}
	return servers
}

func parseDHCPDNSServers(output string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	servers := make([]netip.Addr, 0, 2)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "domain_name_server") {
			continue
		}
		_, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.NewReplacer("{", " ", "}", " ", ",", " ", ";", " ").Replace(value)
		for _, field := range strings.Fields(value) {
			address, err := netip.ParseAddr(field)
			if err != nil || !address.IsValid() {
				continue
			}
			address = address.Unmap()
			if _, exists := seen[address]; exists {
				continue
			}
			seen[address] = struct{}{}
			servers = append(servers, address)
		}
	}
	return servers
}
