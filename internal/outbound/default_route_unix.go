//go:build !windows

package outbound

import (
	"strings"

	"github.com/limauriga-ux/crosslink/internal/boundedexec"
)

// defaultRouteIfaceName returns the name of the interface that owns the IPv4
// default route, skipping TUN/utun interfaces (those are VPN tunnels we
// manage). Returns "" when it can't be determined, in which case the caller
// falls back to first-physical-interface detection.
func defaultRouteIfaceName() string {
	out, err := boundedexec.Output("netstat", "-rn", "-f", "inet")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		iface := fields[len(fields)-1]
		if isVirtualInterfaceName(iface) {
			continue
		}
		return iface
	}
	return ""
}
