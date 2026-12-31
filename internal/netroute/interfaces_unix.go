//go:build darwin || linux

package netroute

import "net"

func IPv4Interfaces() ([]IPv4Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]IPv4Interface, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		snapshot := IPv4Interface{Name: iface.Name, Flags: iface.Flags}
		for _, addr := range addrs {
			if network, ok := addr.(*net.IPNet); ok {
				if ip := network.IP.To4(); ip != nil {
					snapshot.IPv4 = append(snapshot.IPv4, ip)
				}
			}
		}
		out = append(out, snapshot)
	}
	return out, nil
}
