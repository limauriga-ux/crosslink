package core

import (
	"net"
	"testing"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/netroute"
	"github.com/limauriga-ux/crosslink/internal/routetable"
)

func BenchmarkInspectTUNOwnership(b *testing.B) {
	tunIP := appconfig.DefaultConfig().TUN.IP
	for b.Loop() {
		inspectTUNOwnership(tunIP)
	}
}

func TestIdentifyTUNsUsesAllIPv4Addresses(t *testing.T) {
	own := "198.18.0.1"
	result, addresses := identifyTUNs(own, []netroute.IPv4Interface{
		{Name: "Work Adapter", IPv4: []net.IP{net.ParseIP("169.254.1.1"), net.ParseIP(own)}},
		{Name: "Wintun 2", IPv4: []net.IP{net.ParseIP("198.18.0.2")}},
		{Name: "WLAN", IPv4: []net.IP{net.ParseIP("192.0.2.20")}},
	})
	if result.ownInterface != "Work Adapter" || addresses["Wintun 2"] != "198.18.0.2" || addresses["WLAN"] != "" {
		t.Fatalf("misclassified adapters: own=%q tunnels=%v", result.ownInterface, addresses)
	}
}

func TestDetectPublicRouteConflictsIgnoresCorporateSplitRoutes(t *testing.T) {
	entries := []routetable.Entry{
		{Dest: mustIPNet(t, "0.0.0.0/1"), Iface: "utun1024"},
		{Dest: mustIPNet(t, "128.0.0.0/1"), Iface: "utun1024"},
		{Dest: mustIPNet(t, "192.0.2.0/24"), Iface: "utun7"},
		{Dest: mustIPNet(t, "0.0.0.0/1"), Iface: "utun9"},
	}
	conflicts := detectPublicRouteConflicts(
		entries,
		map[string]bool{"utun1024": true, "utun7": true},
		map[string]string{"utun1024": "198.18.0.1", "utun7": "198.51.100.7"},
	)
	if len(conflicts) != 1 || conflicts[0] != "utun1024 (198.18.0.1)" {
		t.Fatalf("conflicts = %#v", conflicts)
	}
}

func TestDetectCompatibleSplitTUNsClassifiesOnlyRoutedNonConflicts(t *testing.T) {
	entries := []routetable.Entry{
		{Dest: mustIPNet(t, "192.0.2.0/24"), Iface: "utun7"},
		{Dest: mustIPNet(t, "0.0.0.0/1"), Iface: "utun8"},
		{Dest: mustIPNet(t, "128.0.0.0/1"), Iface: "utun8"},
		{Dest: mustIPNet(t, "203.0.113.0/24"), Iface: "en0"},
	}
	externalSet := map[string]bool{"utun7": true, "utun8": true, "utun10": true}
	addresses := map[string]string{"utun7": "198.51.100.8", "utun8": "198.18.0.1", "utun10": "198.51.100.10"}
	conflicts := detectPublicRouteConflicts(entries, externalSet, addresses)
	compatible := detectCompatibleSplitTUNs(entries, externalSet, addresses, conflicts)
	if len(compatible) != 1 || compatible[0] != "utun7 (198.51.100.8)" {
		t.Fatalf("compatible TUNs = %#v, conflicts = %#v", compatible, conflicts)
	}
}

func mustIPNet(t *testing.T, value string) *net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		t.Fatal(err)
	}
	return network
}
