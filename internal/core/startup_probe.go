package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	startupProbeHost       = "www.gstatic.com"
	startupProbeURL        = "https://www.gstatic.com/generate_204"
	startupDNSProbeTimeout = 20 * time.Second
)

var (
	runStartupProbe       = probeDNSPath
	runSelectedProxyProbe = probeSelectedPublicPath
)

// startupDNSCandidate is one resolver path the startup probe can use to prove
// that the compiled DNS graph works.
type startupDNSCandidate struct {
	name   string
	lookup func(context.Context) ([]netip.Addr, error)
}

// probeDNSPath proves that the compiled DNS graph can resolve an uncached
// public name. This is the only network condition that gates system capture:
// without DNS, retaining the TUN would black-hole unrelated applications.
//
// The default transport sends non-domestic names through the public proxy's
// DoH egresses. When every public node is unreachable that lookup fails, but
// a dead public proxy must not tear down DIRECT, CorpLink, OpenVPN or system
// capture: the physical-interface domestic DoH transport proves the remaining
// DNS path works. Both candidates are probed concurrently so a dead proxy
// cannot delay startup by the full probe timeout.
func probeDNSPath(
	ctx context.Context,
	_ adapter.OutboundManager,
	transportManager adapter.DNSTransportManager,
	dnsRouter adapter.DNSRouter,
) error {
	if transportManager == nil || dnsRouter == nil || transportManager.Default() == nil {
		return fmt.Errorf("uncached DNS lookup failed: %w", errors.New("DNS graph is unavailable"))
	}
	defaultTransport := transportManager.Default()
	candidates := []startupDNSCandidate{{
		name: defaultTransport.Tag(),
		lookup: func(probeCtx context.Context) ([]netip.Addr, error) {
			return lookupStartupHostWithTransport(probeCtx, dnsRouter, defaultTransport, true, startupDNSProbeTimeout)
		},
	}}
	if domestic, ok := transportManager.Transport(domesticDNSTag); ok && domestic != nil && domestic.Tag() != defaultTransport.Tag() {
		candidates = append(candidates, startupDNSCandidate{
			name: domestic.Tag(),
			lookup: func(probeCtx context.Context) ([]netip.Addr, error) {
				return lookupStartupHostWithTransport(probeCtx, dnsRouter, domestic, true, startupDNSProbeTimeout)
			},
		})
	}
	if err := probeDNSCandidates(ctx, candidates); err != nil {
		return fmt.Errorf("uncached DNS lookup failed: %w", err)
	}
	return nil
}

// probeDNSCandidates returns as soon as one resolver path produces addresses,
// cancelling the rest. If every path fails, the joined error names each one.
func probeDNSCandidates(ctx context.Context, candidates []startupDNSCandidate) error {
	if len(candidates) == 0 {
		return errors.New("DNS graph is unavailable")
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(candidates))
	for _, candidate := range candidates {
		go func(candidate startupDNSCandidate) {
			addresses, err := candidate.lookup(probeCtx)
			if err == nil && len(addresses) == 0 {
				err = errors.New("returned no addresses")
			}
			if err != nil {
				results <- fmt.Errorf("%s: %w", candidate.name, err)
				return
			}
			results <- nil
		}(candidate)
	}
	var errs []error
	for range candidates {
		err := <-results
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// probeSelectedPublicPath checks the user's selected public outbound without
// deciding whether the core/TUN may remain running. A dead selected node is a
// degraded public route, not a failure of DIRECT, CorpLink, OpenVPN, or DNS.
func probeSelectedPublicPath(
	ctx context.Context,
	outboundManager adapter.OutboundManager,
	transportManager adapter.DNSTransportManager,
	dnsRouter adapter.DNSRouter,
) error {
	addresses, err := lookupStartupHost(ctx, transportManager, dnsRouter, false, 5*time.Second)
	if err != nil {
		return fmt.Errorf("public probe DNS lookup failed: %w", err)
	}
	if len(addresses) == 0 {
		return fmt.Errorf("public probe DNS lookup returned no addresses")
	}
	outbound := outboundManager.Default()
	if outbound == nil {
		return fmt.Errorf("public default outbound is unavailable")
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			destination := M.ParseSocksaddr(address)
			if destination.IsDomain() && destination.Fqdn == startupProbeHost {
				destination = M.SocksaddrFrom(addresses[0], destination.Port)
			}
			return outbound.DialContext(ctx, network, destination)
		},
	}
	defer transport.CloseIdleConnections()
	requestCtx, requestCancel := context.WithTimeout(ctx, 10*time.Second)
	defer requestCancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, startupProbeURL, nil)
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return fmt.Errorf("public HTTPS probe failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		return fmt.Errorf("public HTTPS probe returned %s", response.Status)
	}
	return nil
}

func lookupStartupHost(ctx context.Context, transportManager adapter.DNSTransportManager, dnsRouter adapter.DNSRouter, disableCache bool, timeout time.Duration) ([]netip.Addr, error) {
	if transportManager == nil || dnsRouter == nil || transportManager.Default() == nil {
		return nil, fmt.Errorf("DNS graph is unavailable")
	}
	return lookupStartupHostWithTransport(ctx, dnsRouter, transportManager.Default(), disableCache, timeout)
}

func lookupStartupHostWithTransport(ctx context.Context, dnsRouter adapter.DNSRouter, transport adapter.DNSTransport, disableCache bool, timeout time.Duration) ([]netip.Addr, error) {
	if dnsRouter == nil || transport == nil {
		return nil, fmt.Errorf("DNS graph is unavailable")
	}
	lookupCtx, lookupCancel := context.WithTimeout(ctx, timeout)
	defer lookupCancel()
	addresses, err := dnsRouter.Lookup(lookupCtx, startupProbeHost, adapter.DNSQueryOptions{
		Transport:    transport,
		Strategy:     C.DomainStrategyIPv4Only,
		DisableCache: disableCache,
	})
	if err != nil {
		return nil, err
	}
	// The startup probe proves the public DNS path, not a local split-horizon
	// answer. Never let a private fallback satisfy it.
	public := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if !address.IsValid() {
			continue
		}
		address = address.Unmap()
		if !address.IsGlobalUnicast() {
			continue
		}
		if corpendpoint.IsNonPublicSplitPrefix(netip.PrefixFrom(address, address.BitLen())) {
			continue
		}
		public = append(public, address)
	}
	return public, nil
}
