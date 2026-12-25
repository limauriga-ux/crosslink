package corpendpoint

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

const FallbackDNSType = "corplink-fallback"

// LocalDNSResolver is the physical-network split-horizon resolver consulted
// only after a private/public response is absent. Implementations should be
// fast, honor ctx, and indicate server changes through Environment.
type LocalDNSResolver interface {
	Exchange(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error)
}

type FallbackDNSOptions struct {
	Primary string `json:"primary"`
}

// FallbackDNSTransport wraps one encrypted DNS transport and adds the same
// negative-answer local fallback used by the public mux. It covers the
// domestic/direct DNS path, which otherwise routes around the mux.
type FallbackDNSTransport struct {
	tag           string
	runtime       *Runtime
	ctx           context.Context
	primaryTag    string
	primary       adapter.DNSTransport
	localFallback LocalDNSResolver
}

var _ adapter.DNSTransportWithEnvironment = (*FallbackDNSTransport)(nil)

func RegisterFallbackDNSTransport(registry *boxdns.TransportRegistry, runtime *Runtime) {
	boxdns.RegisterTransport[FallbackDNSOptions](registry, FallbackDNSType, func(ctx context.Context, _ log.ContextLogger, tag string, options FallbackDNSOptions) (adapter.DNSTransport, error) {
		primary := strings.TrimSpace(options.Primary)
		if primary == "" {
			return nil, fmt.Errorf("fallback DNS primary transport is empty")
		}
		return &FallbackDNSTransport{
			tag:        tag,
			runtime:    runtime,
			ctx:        ctx,
			primaryTag: primary,
		}, nil
	})
}

func (t *FallbackDNSTransport) Type() string { return FallbackDNSType }
func (t *FallbackDNSTransport) Tag() string  { return t.tag }

func (t *FallbackDNSTransport) Dependencies() []string {
	return []string{t.primaryTag}
}

func (t *FallbackDNSTransport) Environment() []string {
	var environment []string
	if primary, ok := t.primary.(interface{ Environment() []string }); ok {
		for _, entry := range primary.Environment() {
			environment = append(environment, "primary:"+entry)
		}
	}
	if local := t.localResolver(); local != nil {
		if provider, ok := local.(interface{ Environment() []string }); ok {
			for _, entry := range provider.Environment() {
				environment = append(environment, "local-dns:"+entry)
			}
		}
	}
	return environment
}

func (t *FallbackDNSTransport) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	manager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if manager == nil {
		return fmt.Errorf("DNS transport manager is unavailable")
	}
	primary, loaded := manager.Transport(t.primaryTag)
	if !loaded {
		return fmt.Errorf("fallback primary DNS transport %q is unavailable", t.primaryTag)
	}
	t.primary = primary
	if t.runtime != nil {
		t.localFallback = t.runtime.LocalDNSResolver()
	}
	return nil
}

func (t *FallbackDNSTransport) Reset() {
	if t.primary != nil {
		t.primary.Reset()
	}
	if local, ok := t.localResolver().(interface{ Reset() }); ok {
		local.Reset()
	}
}

func (t *FallbackDNSTransport) localResolver() LocalDNSResolver {
	if t.localFallback != nil {
		return t.localFallback
	}
	if t.runtime != nil {
		return t.runtime.LocalDNSResolver()
	}
	return nil
}

func (t *FallbackDNSTransport) Exchange(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	if t.primary == nil {
		return nil, fmt.Errorf("fallback DNS transport is not started")
	}
	return exchangeWithLocalFallback(ctx, t.localResolver(), t.primary.Exchange, message)
}

func (t *FallbackDNSTransport) ExchangeAsync(ctx context.Context, message *mdns.Msg, callback func(response *mdns.Msg, err error)) {
	go func() {
		response, err := t.Exchange(ctx, message)
		callback(response, err)
	}()
}

// exchangeWithLocalFallback keeps public/domestic lookups on their encrypted
// transport. Only a definitive negative answer (NXDOMAIN or an address NODATA)
// triggers the physical-network resolver; transport errors fail closed. A
// local answer is adopted only when it introduces no public address.
func exchangeWithLocalFallback(
	ctx context.Context,
	local LocalDNSResolver,
	primary func(context.Context, *mdns.Msg) (*mdns.Msg, error),
	message *mdns.Msg,
) (*mdns.Msg, error) {
	response, err := primary(ctx, message)
	if err != nil {
		return nil, err
	}
	if !shouldTryLocalFallback(message, response, local) {
		return response, nil
	}
	localResponse, localErr := exchangeLocalFallback(ctx, local, message)
	if localErr != nil || !localResponseUsable(message, localResponse) {
		return response, nil
	}
	return localResponse, nil
}

func shouldTryLocalFallback(message, response *mdns.Msg, local LocalDNSResolver) bool {
	if local == nil || message == nil || response == nil || len(message.Question) != 1 {
		return false
	}
	switch response.Rcode {
	case mdns.RcodeNameError:
		return true
	case mdns.RcodeSuccess:
		if !isAddressQuestion(message.Question[0].Qtype) {
			return false
		}
		return !hasAddressRecord(response)
	default:
		return false
	}
}

func exchangeLocalFallback(ctx context.Context, local LocalDNSResolver, message *mdns.Msg) (*mdns.Msg, error) {
	if local == nil {
		return nil, ErrUnavailable
	}
	attemptCtx, cancel := context.WithTimeout(ctx, publicDNSAttemptTimeout)
	defer cancel()
	return local.Exchange(attemptCtx, message.Copy())
}

func isAddressQuestion(qtype uint16) bool {
	return qtype == mdns.TypeA || qtype == mdns.TypeAAAA
}

func hasAddressRecord(response *mdns.Msg) bool {
	if response == nil {
		return false
	}
	for _, record := range response.Answer {
		switch record.(type) {
		case *mdns.A, *mdns.AAAA:
			return true
		}
	}
	return false
}

func localResponseUsable(query, response *mdns.Msg) bool {
	if response == nil || response.Rcode != mdns.RcodeSuccess || len(query.Question) != 1 {
		return false
	}
	return responseHasOnlyLocalAddresses(response)
}

var localSplitPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func isLocalSplitAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	for _, prefix := range localSplitPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func responseHasOnlyLocalAddresses(response *mdns.Msg) bool {
	for _, section := range [][]mdns.RR{response.Answer, response.Extra} {
		for _, record := range section {
			switch value := record.(type) {
			case *mdns.A:
				address, ok := netip.AddrFromSlice(value.A)
				if !ok || !isLocalSplitAddress(address) {
					return false
				}
			case *mdns.AAAA:
				address, ok := netip.AddrFromSlice(value.AAAA)
				if !ok || !isLocalSplitAddress(address) {
					return false
				}
			case *mdns.SVCB:
				if !svcbHintsAreLocal(value.Value) {
					return false
				}
			case *mdns.HTTPS:
				if !svcbHintsAreLocal(value.Value) {
					return false
				}
			}
		}
	}
	return true
}

func svcbHintsAreLocal(values []mdns.SVCBKeyValue) bool {
	for _, item := range values {
		switch value := item.(type) {
		case *mdns.SVCBIPv4Hint:
			for _, address := range value.Hint {
				parsed, ok := netip.AddrFromSlice(address)
				if !ok || !isLocalSplitAddress(parsed) {
					return false
				}
			}
		case *mdns.SVCBIPv6Hint:
			for _, address := range value.Hint {
				parsed, ok := netip.AddrFromSlice(address)
				if !ok || !isLocalSplitAddress(parsed) {
					return false
				}
			}
		}
	}
	return true
}
