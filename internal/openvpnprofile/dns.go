package openvpnprofile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const StaticDNSType = "crosslink-openvpn-static"

type StaticDNSOptions struct {
	Endpoint string   `json:"endpoint"`
	Servers  []string `json:"servers"`
	Domains  []string `json:"domains"`
	// Fallback optionally names the CorpLink DNS transport. It is queried in
	// parallel and used only when the OpenVPN static resolver fails; its
	// implementation must refuse non-corporate names and never query public DNS.
	Fallback string `json:"fallback,omitempty"`
}

type corporateDNSFallback interface {
	ExchangeCorporateFallback(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error)
}

type StaticDNSTransport struct {
	tag         string
	ctx         context.Context
	endpointTag string
	servers     []netip.Addr
	domains     []string
	fallbackTag string
	fallback    corporateDNSFallback
	dialer      N.Dialer
}

var _ adapter.DNSTransportWithPreferredDomain = (*StaticDNSTransport)(nil)

func RegisterStaticDNSTransport(registry *boxdns.TransportRegistry) {
	boxdns.RegisterTransport[StaticDNSOptions](registry, StaticDNSType, newStaticDNSTransport)
}

func newStaticDNSTransport(ctx context.Context, _ log.ContextLogger, tag string, options StaticDNSOptions) (adapter.DNSTransport, error) {
	if strings.TrimSpace(options.Endpoint) == "" {
		return nil, fmt.Errorf("OpenVPN static DNS endpoint is empty")
	}
	servers := make([]netip.Addr, 0, len(options.Servers))
	for _, raw := range options.Servers {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !address.IsValid() {
			return nil, fmt.Errorf("invalid OpenVPN static DNS server %q", raw)
		}
		servers = append(servers, address)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("OpenVPN static DNS servers are empty")
	}
	domains := make([]string, 0, len(options.Domains))
	for _, raw := range options.Domains {
		domain := normalizeDomain(raw)
		if err := validateDomain(domain); err != nil {
			return nil, fmt.Errorf("invalid OpenVPN static DNS domain %q: %w", raw, err)
		}
		domains = append(domains, domain)
	}
	return &StaticDNSTransport{
		tag:         tag,
		ctx:         ctx,
		endpointTag: options.Endpoint,
		servers:     servers,
		domains:     domains,
		fallbackTag: strings.TrimSpace(options.Fallback),
	}, nil
}

func (t *StaticDNSTransport) Type() string           { return StaticDNSType }
func (t *StaticDNSTransport) Tag() string            { return t.tag }
func (t *StaticDNSTransport) Dependencies() []string { return nil }
func (t *StaticDNSTransport) Reset()                 {}

func (t *StaticDNSTransport) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	manager := service.FromContext[adapter.EndpointManager](t.ctx)
	if manager == nil {
		return fmt.Errorf("OpenVPN endpoint manager is unavailable")
	}
	endpoint, found := manager.Get(t.endpointTag)
	if !found {
		return fmt.Errorf("OpenVPN endpoint %q is unavailable", t.endpointTag)
	}
	t.dialer = endpoint
	return nil
}

func (t *StaticDNSTransport) PreferredDomain(domain string) bool {
	domain = normalizeDomain(domain)
	for _, suffix := range t.domains {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func (t *StaticDNSTransport) corporateFallback() corporateDNSFallback {
	if t.fallback != nil {
		return t.fallback
	}
	if t.fallbackTag == "" {
		return nil
	}
	manager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if manager == nil {
		return nil
	}
	transport, loaded := manager.Transport(t.fallbackTag)
	if !loaded {
		return nil
	}
	fallback, _ := transport.(corporateDNSFallback)
	return fallback
}

func (t *StaticDNSTransport) exchangeStaticServers(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	var lastErr error
	for _, server := range t.servers {
		destination := M.SocksaddrFrom(server, 53)
		conn, err := t.dialer.ListenPacket(ctx, destination)
		if err != nil {
			lastErr = err
			continue
		}
		response, _, exchangeErr := exchangeStaticDNS(ctx, conn, destination, message)
		if exchangeErr == nil {
			return response, nil
		}
		lastErr = exchangeErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no OpenVPN DNS server was attempted")
	}
	return nil, fmt.Errorf("OpenVPN static DNS exchange: %w", lastErr)
}

func (t *StaticDNSTransport) Exchange(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	if t.dialer == nil {
		return nil, fmt.Errorf("OpenVPN static DNS transport is not started")
	}
	if len(message.Question) != 1 {
		return nil, fmt.Errorf("OpenVPN static DNS exchange requires exactly one question")
	}
	fallback := t.corporateFallback()
	if fallback == nil {
		return t.exchangeStaticServers(ctx, message)
	}
	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type lookup struct {
		response *mdns.Msg
		err      error
	}
	primaryCh := make(chan lookup, 1)
	fallbackCh := make(chan lookup, 1)
	go func() {
		response, err := t.exchangeStaticServers(queryCtx, message)
		primaryCh <- lookup{response, err}
	}()
	go func() {
		response, err := fallback.ExchangeCorporateFallback(queryCtx, message)
		fallbackCh <- lookup{response, err}
	}()
	var primaryErr, fallbackErr error
	primaryOpen, fallbackOpen := true, true
	for primaryOpen || fallbackOpen {
		select {
		case result := <-primaryCh:
			primaryOpen = false
			if result.err == nil {
				return result.response, nil
			}
			primaryErr = result.err
		case result := <-fallbackCh:
			fallbackOpen = false
			if result.err == nil {
				if !primaryOpen {
					return result.response, nil
				}
				// Both tunnels can carry the same suffix. Give the OpenVPN
				// resolver a short chance to answer first, then use CorpLink
				// DNS so a dead OpenVPN resolver cannot black-hole names.
				timer := time.NewTimer(200 * time.Millisecond)
				select {
				case primary := <-primaryCh:
					timer.Stop()
					primaryOpen = false
					if primary.err == nil {
						return primary.response, nil
					}
					return result.response, nil
				case <-timer.C:
					return result.response, nil
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
			}
			fallbackErr = result.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if primaryErr == nil {
		primaryErr = errors.New("no OpenVPN DNS result")
	}
	return nil, fmt.Errorf("OpenVPN static DNS exchange: %w (corporate fallback: %v)", primaryErr, fallbackErr)
}

func (t *StaticDNSTransport) ExchangeAsync(ctx context.Context, message *mdns.Msg, callback func(*mdns.Msg, error)) {
	go func() {
		response, err := t.Exchange(ctx, message)
		callback(response, err)
	}()
}

func exchangeStaticDNS(ctx context.Context, conn net.PacketConn, destination M.Socksaddr, message *mdns.Msg) (*mdns.Msg, time.Duration, error) {
	defer conn.Close()
	started := time.Now()
	deadline := started.Add(2 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, time.Since(started), err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()
	encoded, err := message.Pack()
	if err != nil {
		return nil, time.Since(started), err
	}
	if _, err := conn.WriteTo(encoded, destination.UDPAddr()); err != nil {
		return nil, time.Since(started), err
	}
	buffer := make([]byte, 65535)
	for {
		n, _, readErr := conn.ReadFrom(buffer)
		if readErr != nil {
			return nil, time.Since(started), readErr
		}
		response := new(mdns.Msg)
		if unpackErr := response.Unpack(buffer[:n]); unpackErr != nil {
			continue
		}
		if !response.Response || response.Id != message.Id || len(response.Question) != 1 {
			continue
		}
		if !strings.EqualFold(response.Question[0].Name, message.Question[0].Name) ||
			response.Question[0].Qtype != message.Question[0].Qtype {
			continue
		}
		return response, time.Since(started), nil
	}
}
