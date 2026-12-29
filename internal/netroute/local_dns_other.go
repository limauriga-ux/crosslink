//go:build !darwin && !windows

package netroute

import (
	"errors"
	"net/netip"
)

func CurrentLocalDNSServers(string) ([]netip.Addr, error) {
	return nil, errors.New("local DNS discovery is not supported on this platform")
}
