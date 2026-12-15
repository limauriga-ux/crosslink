//go:build !darwin

package netroute

import "net/netip"

// SyncManagedSplitDNS is a no-op outside macOS. Other platforms rely on their
// native TUN DNS integration.
func SyncManagedSplitDNS(map[string][]netip.Addr) error { return nil }

func SyncManagedSplitDNSWithResult(map[string][]netip.Addr) (bool, error) { return false, nil }

func FlushDNSCache() error { return nil }
