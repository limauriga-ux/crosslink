package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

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

// probeDNSPath proves that the compiled DNS graph can resolve an uncached
// public name. This is the only network condition that gates system capture:
// without DNS, retaining the TUN would black-hole unrelated applications.
func probeDNSPath(
	ctx context.Context,
	_ adapter.OutboundManager,
	transportManager adapter.DNSTransportManager,
	dnsRouter adapter.DNSRouter,
) error {
	addresses, err := lookupStartupHost(ctx, transportManager, dnsRouter, true, startupDNSProbeTimeout)
	if err != nil {
		return fmt.Errorf("uncached DNS lookup failed: %w", err)
	}
	if len(addresses) == 0 {
		return fmt.Errorf("uncached DNS lookup returned no addresses")
	}
	return nil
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
	lookupCtx, lookupCancel := context.WithTimeout(ctx, timeout)
	defer lookupCancel()
	return dnsRouter.Lookup(lookupCtx, startupProbeHost, adapter.DNSQueryOptions{
		Transport:    transportManager.Default(),
		Strategy:     C.DomainStrategyIPv4Only,
		DisableCache: disableCache,
	})
}
