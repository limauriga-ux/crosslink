//go:build windows

package netroute

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
)

var (
	dnsapi                    = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = dnsapi.NewProc("DnsFlushResolverCache")
)

// SyncManagedSplitDNS is a no-op on Windows: the TUN adapter carries system
// DNS into sing-box where crosslink-dns performs split-horizon routing.
func SyncManagedSplitDNS(map[string][]netip.Addr) error { return nil }

func SyncManagedSplitDNSWithResult(map[string][]netip.Addr) (bool, error) { return false, nil }

// FlushDNSCache clears the Windows DNS Client service resolver cache so
// freshly connected corporate or OpenVPN domains do not stay pinned to stale
// NXDOMAIN entries.
func FlushDNSCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return fmt.Errorf("locate DnsFlushResolverCache: %w", err)
	}
	r1, _, err := procDnsFlushResolverCache.Call()
	if r1 == 0 {
		return fmt.Errorf("DnsFlushResolverCache failed: %w", err)
	}
	return nil
}

func ConfigureSystemDNSState(string) error { return nil }

func ApplySystemDNS(string) error { return nil }

func RestoreSystemDNS() error { return nil }
