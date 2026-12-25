//go:build !darwin

package netroute

import (
	"errors"
	"net/netip"
)

func CurrentLocalDNSServers(string) ([]netip.Addr, error) {
	return nil, errors.New("local DNS discovery is only supported on macOS")
}
