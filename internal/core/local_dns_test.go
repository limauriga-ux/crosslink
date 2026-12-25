package core

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func startFakeUDPDNS(t *testing.T, respond func(*mdns.Msg) *mdns.Msg) (netip.Addr, uint16) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { packetConn.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, address, err := packetConn.ReadFrom(buffer)
			if err != nil {
				return
			}
			query := new(mdns.Msg)
			if err := query.Unpack(buffer[:n]); err != nil {
				continue
			}
			response := respond(query)
			if response == nil {
				continue
			}
			response.SetReply(query)
			packed, err := response.Pack()
			if err != nil {
				continue
			}
			_, _ = packetConn.WriteTo(packed, address)
		}
	}()
	udp := packetConn.LocalAddr().(*net.UDPAddr)
	return netip.MustParseAddr("127.0.0.1"), uint16(udp.Port)
}

func TestLocalDNSResolverExchangeUsesCurrentServer(t *testing.T) {
	server, port := startFakeUDPDNS(t, func(query *mdns.Msg) *mdns.Msg {
		response := new(mdns.Msg)
		response.Answer = append(response.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.148.8.34").To4(),
		})
		return response
	})
	previousLoad := loadLocalDNSState
	loadLocalDNSState = func(configured string) (localDNSState, error) {
		if configured != "" {
			t.Fatalf("configured interface = %q, want auto", configured)
		}
		return localDNSState{
			interfaceName: "en0",
			servers:       []netip.Addr{server},
			dialer:        &net.Dialer{},
			port:          port,
		}, nil
	}
	defer func() { loadLocalDNSState = previousLoad }()

	resolver := newLocalDNSResolver("")
	query := new(mdns.Msg)
	query.SetQuestion("mp.z01.normandyfunc.com.", mdns.TypeA)
	response, err := resolver.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answers = %#v", response.Answer)
	}
	record, ok := response.Answer[0].(*mdns.A)
	if !ok || record.A.String() != "10.148.8.34" {
		t.Fatalf("answer = %#v", response.Answer)
	}
}

func TestLocalDNSResolverCachesAndInvalidatesOnRefresh(t *testing.T) {
	previousLoad := loadLocalDNSState
	loads := 0
	loadLocalDNSState = func(string) (localDNSState, error) {
		loads++
		server := "10.0.0.53"
		if loads > 1 {
			server = "10.0.0.54"
		}
		return localDNSState{interfaceName: "en0", servers: []netip.Addr{netip.MustParseAddr(server)}}, nil
	}
	defer func() { loadLocalDNSState = previousLoad }()

	now := time.Unix(1700000000, 0)
	resolver := &localDNSResolver{
		now:             func() time.Time { return now },
		refreshInterval: 5 * time.Second,
	}
	first := strings.Join(resolver.Environment(), ";")
	second := strings.Join(resolver.Environment(), ";")
	if loads != 1 || first != second {
		t.Fatalf("loads=%d first=%q second=%q", loads, first, second)
	}
	now = now.Add(6 * time.Second)
	third := strings.Join(resolver.Environment(), ";")
	if loads != 2 || !strings.Contains(third, "10.0.0.54") {
		t.Fatalf("loads=%d third=%q", loads, third)
	}
	resolver.Reset()
	_ = resolver.Environment()
	if loads != 3 {
		t.Fatalf("reset did not force reload: loads=%d", loads)
	}
}
