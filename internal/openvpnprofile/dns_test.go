package openvpnprofile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

type staticDNSTestDialer struct {
	mu           sync.Mutex
	destinations []M.Socksaddr
	fail         error
	stall        bool
}

func (d *staticDNSTestDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("connected UDP must not be used")
}

func (d *staticDNSTestDialer) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.mu.Lock()
	d.destinations = append(d.destinations, destination)
	d.mu.Unlock()
	if d.fail != nil {
		return nil, d.fail
	}
	return newStaticDNSTestPacketConn(d.stall), nil
}

type staticDNSTestPacketConn struct {
	stall     bool
	responses chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	access    sync.Mutex
	deadline  time.Time
}

func newStaticDNSTestPacketConn(stall bool) *staticDNSTestPacketConn {
	return &staticDNSTestPacketConn{
		stall:     stall,
		responses: make(chan []byte, 1),
		closed:    make(chan struct{}),
	}
}

func (c *staticDNSTestPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	c.access.Lock()
	deadline := c.deadline
	c.access.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case response := <-c.responses:
		n := copy(buffer, response)
		return n, &net.UDPAddr{IP: net.IPv4(10, 140, 1, 88), Port: 53}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *staticDNSTestPacketConn) WriteTo(buffer []byte, _ net.Addr) (int, error) {
	if c.stall {
		return len(buffer), nil
	}
	var query mdns.Msg
	if err := query.Unpack(buffer); err != nil {
		return 0, err
	}
	response := new(mdns.Msg)
	response.SetReply(&query)
	response.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
		A:   net.IPv4(10, 20, 30, 40),
	}}
	encoded, err := response.Pack()
	if err != nil {
		return 0, err
	}
	select {
	case c.responses <- encoded:
	default:
	}
	return len(buffer), nil
}

func (c *staticDNSTestPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *staticDNSTestPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (c *staticDNSTestPacketConn) SetDeadline(deadline time.Time) error {
	return c.SetReadDeadline(deadline)
}

func (c *staticDNSTestPacketConn) SetReadDeadline(deadline time.Time) error {
	c.access.Lock()
	c.deadline = deadline
	c.access.Unlock()
	return nil
}

func (c *staticDNSTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestStaticDNSTransportPreferredDomainsAreSplitOnly(t *testing.T) {
	raw, err := newStaticDNSTransport(context.Background(), nil, StaticDNSTag, StaticDNSOptions{
		Endpoint: EndpointTag,
		Servers:  []string{"10.140.1.88"},
		Domains:  []string{"Corp.Example."},
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := raw.(*StaticDNSTransport)
	if !transport.PreferredDomain("api.corp.example") || !transport.PreferredDomain("CORP.EXAMPLE.") {
		t.Fatal("configured split domain did not match")
	}
	if transport.PreferredDomain("notcorp.example") || transport.PreferredDomain("public.example") {
		t.Fatal("static OpenVPN DNS matched an unrelated domain")
	}

	rawDefault, err := newStaticDNSTransport(context.Background(), nil, StaticDNSTag, StaticDNSOptions{
		Endpoint: EndpointTag,
		Servers:  []string{"10.140.1.88"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rawDefault.(*StaticDNSTransport).PreferredDomain("anything.example") {
		t.Fatal("no-domain resolver must become default through rule order, not preferred_by")
	}
}

func TestStaticDNSTransportUsesVPNDialerUDPPort53(t *testing.T) {
	dialer := &staticDNSTestDialer{}
	transport := &StaticDNSTransport{
		servers: []netip.Addr{netip.MustParseAddr("10.140.1.88")},
		dialer:  dialer,
	}
	query := new(mdns.Msg)
	query.SetQuestion("internal.example.", mdns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	response, err := transport.Exchange(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 || !strings.Contains(response.Answer[0].String(), "10.20.30.40") {
		t.Fatalf("DNS response = %#v", response.Answer)
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.destinations) != 1 || dialer.destinations[0].Addr != netip.MustParseAddr("10.140.1.88") || dialer.destinations[0].Port != 53 {
		t.Fatalf("packet destinations = %#v", dialer.destinations)
	}
}

func TestStaticDNSTransportFailureDoesNotProducePublicFallback(t *testing.T) {
	transport := &StaticDNSTransport{
		servers: []netip.Addr{netip.MustParseAddr("10.140.1.88")},
		dialer:  &staticDNSTestDialer{fail: errors.New("OpenVPN endpoint disconnected")},
	}
	query := new(mdns.Msg)
	query.SetQuestion("public.example.", mdns.TypeA)
	_, err := transport.Exchange(context.Background(), query)
	if err == nil || !strings.Contains(err.Error(), "OpenVPN endpoint disconnected") {
		t.Fatalf("disconnected resolver error = %v", err)
	}
}

type fakeCorporateDNSFallback struct {
	calls    int
	response *mdns.Msg
	err      error
}

func (f *fakeCorporateDNSFallback) ExchangeCorporateFallback(context.Context, *mdns.Msg) (*mdns.Msg, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.response, nil
}

func TestStaticDNSTransportFallsBackToCorpLinkWhenOpenVPNDNSStalls(t *testing.T) {
	response := new(mdns.Msg)
	response.Response = true
	fallback := &fakeCorporateDNSFallback{response: response}
	transport := &StaticDNSTransport{
		servers:  []netip.Addr{netip.MustParseAddr("10.140.1.88")},
		dialer:   &staticDNSTestDialer{stall: true},
		fallback: fallback,
	}
	query := new(mdns.Msg)
	query.SetQuestion("i-ai-gw.stepx.com.", mdns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := time.Now()
	got, err := transport.Exchange(ctx, query)
	if err != nil || got != response || fallback.calls != 1 {
		t.Fatalf("fallback response=%p calls=%d err=%v", got, fallback.calls, err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("fallback took %s", elapsed)
	}
}

func TestStaticDNSTransportFallbackDoesNotHideBothFailures(t *testing.T) {
	transport := &StaticDNSTransport{
		servers:  []netip.Addr{netip.MustParseAddr("10.140.1.88")},
		dialer:   &staticDNSTestDialer{fail: errors.New("openvpn down")},
		fallback: &fakeCorporateDNSFallback{err: errors.New("corplink down")},
	}
	query := new(mdns.Msg)
	query.SetQuestion("internal.example.", mdns.TypeA)
	_, err := transport.Exchange(context.Background(), query)
	if err == nil || !strings.Contains(err.Error(), "openvpn down") || !strings.Contains(err.Error(), "corplink down") {
		t.Fatalf("combined failure = %v", err)
	}
}

func TestStaticDNSTransportHonorsContextTimeout(t *testing.T) {
	transport := &StaticDNSTransport{
		servers: []netip.Addr{netip.MustParseAddr("10.140.1.88")},
		dialer:  &staticDNSTestDialer{stall: true},
	}
	query := new(mdns.Msg)
	query.SetQuestion("public.example.", mdns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := transport.Exchange(ctx, query)
	if err == nil {
		t.Fatal("stalled DNS exchange unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("context timeout took %s", elapsed)
	}
}
