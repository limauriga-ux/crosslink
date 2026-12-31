package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/limauriga-ux/crosslink/internal/netroute"
	"github.com/limauriga-ux/crosslink/internal/routetable"
)

func TestPhysicalNetworkSignatureIgnoresRebuiltDefaultTUN(t *testing.T) {
	_, dst, _ := net.ParseCIDR("0.0.0.0/0")
	physical := netroute.IPv4Interface{Name: "WLAN", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.9")}}
	route := routetable.Entry{Dest: dst, Iface: physical.Name, Gateway: net.ParseIP("192.0.2.1")}
	for _, name := range []string{"CrossLink", "Wintun 2", "Private Adapter"} {
		tun := netroute.IPv4Interface{Name: name, Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("198.18.0.1")}}
		before := physicalNetworkSignatureFrom([]routetable.Entry{route}, []netroute.IPv4Interface{physical}, "private adapter")
		after := physicalNetworkSignatureFrom([]routetable.Entry{route, {Dest: dst, Iface: name}}, []netroute.IPv4Interface{tun, physical}, "private adapter")
		if before == "" || before != after {
			t.Fatalf("rebuilding %s changed the physical network: %q -> %q", name, before, after)
		}
	}
}

func TestPhysicalNetworkSignatureIgnoresTunnelRoutes(t *testing.T) {
	_, tunNet, _ := net.ParseCIDR("0.0.0.0/1")
	_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
	entries := []routetable.Entry{
		{Dest: tunNet, Iface: "utun7", Gateway: net.ParseIP("198.51.100.1")},
		{Dest: defaultNet, Iface: "en0", Gateway: net.ParseIP("192.0.2.1")},
	}
	got := physicalNetworkSignatureFrom(entries, []netroute.IPv4Interface{
		{Name: "utun7", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("198.51.100.2")}},
		{Name: "en0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.23")}},
	}, "")
	if got == "" {
		t.Fatal("signature is empty")
	}
	if contains := "utun7"; len(got) > 0 && strings.Contains(got, contains) {
		t.Fatalf("signature included tunnel interface %q: %s", contains, got)
	}
	if !strings.Contains(got, "default|en0|192.0.2.1") {
		t.Fatalf("signature omitted physical default route: %s", got)
	}
}

func TestPhysicalNetworkSignatureChangesGateway(t *testing.T) {
	_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
	a := []routetable.Entry{{Dest: defaultNet, Iface: "en0", Gateway: net.ParseIP("192.0.2.1")}}
	b := []routetable.Entry{{Dest: defaultNet, Iface: "en0", Gateway: net.ParseIP("192.0.2.254")}}
	ifaces := []netroute.IPv4Interface{{Name: "en0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.23")}}}
	sa := physicalNetworkSignatureFrom(a, ifaces, "")
	sb := physicalNetworkSignatureFrom(b, ifaces, "")
	if sa == sb {
		t.Fatalf("gateway change did not alter signature: %q", sa)
	}
}

func TestPhysicalNetworkSignatureIgnoresIrrelevantAndLinkLocalInterfaces(t *testing.T) {
	_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
	entries := []routetable.Entry{{Dest: defaultNet, Iface: "en0", Gateway: net.ParseIP("192.0.2.1")}}
	base := []netroute.IPv4Interface{
		{Name: "en0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.23")}},
	}
	withTransient := append(append([]netroute.IPv4Interface(nil), base...),
		netroute.IPv4Interface{Name: "awdl0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("169.254.8.9")}},
		netroute.IPv4Interface{Name: "bridge0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("169.254.10.11")}},
		netroute.IPv4Interface{Name: "en7", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("169.254.12.13")}},
	)
	if a, b := physicalNetworkSignatureFrom(entries, base, ""), physicalNetworkSignatureFrom(entries, withTransient, ""); a != b {
		t.Fatalf("irrelevant/link-local interfaces changed signature:\nbase: %s\nwith: %s", a, b)
	}
}

func TestPhysicalNetworkSignatureTracksDefaultInterfaceAddress(t *testing.T) {
	_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
	entries := []routetable.Entry{{Dest: defaultNet, Iface: "en0", Gateway: net.ParseIP("192.0.2.1")}}
	a := []netroute.IPv4Interface{{Name: "en0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.23")}}}
	b := []netroute.IPv4Interface{{Name: "en0", Flags: net.FlagUp, IPv4: []net.IP{net.ParseIP("192.0.2.24")}}}
	if sa, sb := physicalNetworkSignatureFrom(entries, a, ""), physicalNetworkSignatureFrom(entries, b, ""); sa == sb {
		t.Fatalf("default-interface address change did not alter signature: %q", sa)
	}
}

func TestRunNetworkWatchLoopIgnoresStableSnapshots(t *testing.T) {
	changes := make(chan struct{}, 1)
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	calls := 0
	done := make(chan struct{})
	go func() {
		runNetworkWatchLoop(ctx, ticks, func() (string, bool) {
			calls++
			if calls == 1 {
				close(ready)
			}
			return "same", true
		}, changes)
		close(done)
	}()
	<-ready
	ticks <- time.Now()
	select {
	case <-changes:
		t.Fatal("stable snapshot emitted a change")
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("network watch loop did not stop")
	}
}

func TestRunNetworkWatchLoopWakesAfterUnavailableWithSameSignature(t *testing.T) {
	assertNetworkWatchWake(t, []networkSnapshot{
		{value: "same", ok: true},
		{value: "", ok: true},
		{value: "same", ok: true},
	})
}

func TestRunNetworkWatchLoopKeepsGapAfterSnapshotFailure(t *testing.T) {
	assertNetworkWatchWake(t, []networkSnapshot{
		{value: "same", ok: true},
		{value: "", ok: false},
		{value: "same", ok: true},
	})
}

type networkSnapshot struct {
	value string
	ok    bool
}

func assertNetworkWatchWake(t *testing.T, sequence []networkSnapshot) {
	t.Helper()
	changes := make(chan struct{}, 2)
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan struct{})
	index := 0
	go func() {
		runNetworkWatchLoop(ctx, ticks, func() (string, bool) {
			s := sequence[index]
			index++
			if index == 1 {
				close(ready)
			}
			return s.value, s.ok
		}, changes)
		close(done)
	}()
	<-ready
	ticks <- time.Now()
	ticks <- time.Now()
	select {
	case <-changes:
	case <-time.After(time.Second):
		t.Fatal("network watch loop did not emit a recovery event")
	}
	select {
	case <-changes:
		t.Fatal("network watch loop emitted duplicate recovery events")
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("network watch loop did not stop")
	}
}
