package main

import (
	"context"
	"log"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/limauriga-ux/crosslink/internal/netroute"
	"github.com/limauriga-ux/crosslink/internal/routetable"
)

// Keep a small polling route snapshot so physical-network recovery wakes the
// CorpLink reconnect loop without coupling it to the sing-box generation.
// addresses are current; that mixed-age snapshot is intentionally conservative
// and may wake early rather than delay recovery.
const networkPollInterval = 2 * time.Second

// watchPhysicalNetwork emits a coalesced event when the physical network
// identity changes. It excludes tunnel/loopback interfaces and only includes
// default routes, so route changes made by our own TUN or host-route management
// cannot trigger a reconnect loop.
func watchPhysicalNetwork(ctx context.Context, changes chan<- struct{}, configState *daemonConfigState) {
	rt := routetable.New("", networkPollInterval)
	refreshFailed := false

	ticker := time.NewTicker(networkPollInterval)
	defer ticker.Stop()
	snapshot := func() (string, bool) {
		if err := rt.RefreshNow(); err != nil {
			if !refreshFailed {
				log.Printf("[reconnect] physical-network snapshot failed; retaining the last route view: %v", err)
			}
			refreshFailed = true
		} else if refreshFailed {
			log.Printf("[reconnect] physical-network snapshot recovered")
			refreshFailed = false
		}
		ifaces, err := netroute.IPv4Interfaces()
		if err != nil {
			return "", false
		}
		return physicalNetworkSignatureFrom(rt.Entries(), ifaces, configState.Load().TUN.Name), true
	}
	runNetworkWatchLoop(ctx, ticker.C, snapshot, changes)
}

// runNetworkWatchLoop contains the network hand-off state machine. The first
// usable snapshot establishes a baseline; only a later change, or a
// unavailable→available transition, wakes the reconnect loop. A failed
// snapshot is itself remembered as unavailable so a brief interface-enumeration
// error cannot lose the hand-off marker.
func runNetworkWatchLoop(
	ctx context.Context,
	ticks <-chan time.Time,
	snapshot func() (string, bool),
	changes chan<- struct{},
) {
	previous, ok := snapshot()
	initialized := ok && previous != ""
	sawUnavailable := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
		current, ok := snapshot()
		if !ok {
			sawUnavailable = initialized
			continue
		}
		if current == "" {
			// Do not tear down on the "between networks" half of a hand-off.
			// Remember the gap and wake once a usable default path returns,
			// even if DHCP assigns the same address/gateway as before.
			sawUnavailable = initialized
			continue
		}
		if initialized && (sawUnavailable || current != previous) {
			select {
			case changes <- struct{}{}:
			default:
			}
		}
		previous, initialized = current, true
		sawUnavailable = false
	}
}

func physicalNetworkSignatureFrom(entries []routetable.Entry, ifaces []netroute.IPv4Interface, tunName string) string {
	// This daemon's direct endpoint and host-route path is IPv4-only. A
	// v6-only network therefore remains "unavailable" to this watcher until a
	// usable IPv4 default route returns; that is intentional rather than a
	// claim that the host has no IPv6 connectivity.
	usableIfaces := make(map[string][]string)
	parts := make([]string, 0, len(entries)+len(ifaces))
	for _, iface := range ifaces {
		// Windows gives the TUN its own /0. Rebuilding it for OpenVPN or
		// public routing must not be mistaken for a physical hand-off.
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
			strings.EqualFold(iface.Name, tunName) || ignoredNetworkInterface(iface.Name) {
			continue
		}
		ips := make([]string, 0, len(iface.IPv4))
		for _, ip := range iface.IPv4 {
			if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ip.To4().String())
		}
		if len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		usableIfaces[iface.Name] = ips
	}
	addedIface := make(map[string]struct{})
	for _, entry := range entries {
		ones, bits := entry.Dest.Mask.Size()
		ips, usable := usableIfaces[entry.Iface]
		if bits != 32 || ones != 0 || !usable {
			continue
		}
		gateway := ""
		if entry.Gateway != nil {
			gateway = entry.Gateway.String()
		}
		parts = append(parts, "default|"+entry.Iface+"|"+gateway)
		if _, exists := addedIface[entry.Iface]; !exists {
			parts = append(parts, "if|"+entry.Iface+"|"+strings.Join(ips, ","))
			addedIface[entry.Iface] = struct{}{}
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func ignoredNetworkInterface(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{
		"utun", "tun", "wintun", "crosslink", "wg", "wireguard", "tap", "ipsec", "lo",
		"docker", "br-", "veth", "virbr", "awdl", "llw", "anpi", "bridge",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
