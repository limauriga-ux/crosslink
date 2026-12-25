package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestGuardSystemCaptureRollsBackTUNOnProbeFailure(t *testing.T) {
	probeErr := errors.New("DNS unavailable")
	closed := false
	err := guardSystemCapture(true, func() error { return probeErr }, func() error {
		closed = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "TUN rolled back") || !errors.Is(err, probeErr) {
		t.Fatalf("guard error = %v", err)
	}
	if !closed {
		t.Fatal("failed startup probe left the core/TUN open")
	}
}

func TestGuardSystemCaptureSkipsProbeWithoutTUN(t *testing.T) {
	probed := false
	closed := false
	err := guardSystemCapture(false, func() error {
		probed = true
		return errors.New("should not run")
	}, func() error {
		closed = true
		return nil
	})
	if err != nil || probed || closed {
		t.Fatalf("guard without TUN: err=%v probed=%v closed=%v", err, probed, closed)
	}
}

type startupProbeTransport struct {
	adapter.DNSTransport
	tag string
}

func (t startupProbeTransport) Tag() string { return t.tag }

type startupProbeTransportManager struct {
	adapter.DNSTransportManager
	defaultTransport adapter.DNSTransport
	transports       map[string]adapter.DNSTransport
}

func (m startupProbeTransportManager) Default() adapter.DNSTransport { return m.defaultTransport }

func (m startupProbeTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	transport, ok := m.transports[tag]
	return transport, ok
}

type startupProbeRouter struct {
	adapter.DNSRouter
	lookup func(context.Context, adapter.DNSTransport) ([]netip.Addr, error)
}

func (r *startupProbeRouter) Lookup(ctx context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(ctx, options.Transport)
}

func newStartupProbeManager() (startupProbeTransportManager, startupProbeTransport) {
	defaultTransport := startupProbeTransport{tag: dnsTransportTag}
	domestic := startupProbeTransport{tag: domesticDNSTag}
	manager := startupProbeTransportManager{
		defaultTransport: defaultTransport,
		transports: map[string]adapter.DNSTransport{
			domesticDNSTag: domestic,
		},
	}
	return manager, domestic
}

// The default public DoH transports ride the proxy egresses. A dead public
// proxy must not prevent core/TUN startup: the direct-bound domestic resolver
// proving DNS works is enough to keep DIRECT, CorpLink and OpenVPN alive.
func TestProbeDNSPathFallsBackToDomesticDNSWhenProxyDoHFails(t *testing.T) {
	manager, domestic := newStartupProbeManager()
	proxyErr := errors.New("proxy DoH exchange: crosslink-public-doh-2-6: failed to create session: dial tcp 192.0.2.9:58063: i/o timeout")
	router := &startupProbeRouter{lookup: func(_ context.Context, transport adapter.DNSTransport) ([]netip.Addr, error) {
		if transport.Tag() == dnsTransportTag {
			return nil, proxyErr
		}
		if transport.Tag() != domestic.Tag() {
			return nil, fmt.Errorf("unexpected lookup transport %q", transport.Tag())
		}
		return []netip.Addr{netip.MustParseAddr("180.163.151.162")}, nil
	}}
	if err := probeDNSPath(context.Background(), nil, manager, router); err != nil {
		t.Fatalf("startup probe rejected a working direct resolver: %v", err)
	}
}

func TestProbeDNSPathFailsWhenEveryDNSResolverFails(t *testing.T) {
	manager, _ := newStartupProbeManager()
	proxyErr := errors.New("proxy DoH exchange: dial tcp 192.0.2.9:58063: i/o timeout")
	directErr := errors.New("domestic DoH: network is unreachable")
	router := &startupProbeRouter{lookup: func(_ context.Context, transport adapter.DNSTransport) ([]netip.Addr, error) {
		if transport.Tag() == dnsTransportTag {
			return nil, proxyErr
		}
		return nil, directErr
	}}
	err := probeDNSPath(context.Background(), nil, manager, router)
	if err == nil {
		t.Fatal("startup probe accepted a DNS graph with no working resolver")
	}
	if !strings.Contains(err.Error(), "uncached DNS lookup failed") ||
		!errors.Is(err, proxyErr) || !errors.Is(err, directErr) {
		t.Fatalf("startup probe error lost failure details: %v", err)
	}
	if !strings.Contains(err.Error(), dnsTransportTag) || !strings.Contains(err.Error(), domesticDNSTag) {
		t.Fatalf("startup probe error did not name each resolver: %v", err)
	}
}

func TestProbeDNSPathCancelsSlowResolverAfterSuccess(t *testing.T) {
	manager, _ := newStartupProbeManager()
	canceled := make(chan struct{})
	router := &startupProbeRouter{lookup: func(ctx context.Context, transport adapter.DNSTransport) ([]netip.Addr, error) {
		if transport.Tag() == dnsTransportTag {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("180.163.151.162")}, nil
	}}
	if err := probeDNSPath(context.Background(), nil, manager, router); err != nil {
		t.Fatalf("startup probe failed: %v", err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("slow resolver was not cancelled after the other resolver succeeded")
	}
}

func TestProbeDNSPathRejectsEmptyAnswer(t *testing.T) {
	manager, _ := newStartupProbeManager()
	router := &startupProbeRouter{lookup: func(context.Context, adapter.DNSTransport) ([]netip.Addr, error) {
		return nil, nil
	}}
	err := probeDNSPath(context.Background(), nil, manager, router)
	if err == nil || !strings.Contains(err.Error(), "returned no addresses") {
		t.Fatalf("empty DNS answer error = %v", err)
	}
}

func TestProbeDNSPathRejectsPrivateSplitHorizonAnswer(t *testing.T) {
	manager, _ := newStartupProbeManager()
	router := &startupProbeRouter{lookup: func(context.Context, adapter.DNSTransport) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.148.8.34")}, nil
	}}
	err := probeDNSPath(context.Background(), nil, manager, router)
	if err == nil || !strings.Contains(err.Error(), "returned no addresses") {
		t.Fatalf("private DNS answer was accepted by startup probe: %v", err)
	}
}
