package corpendpoint

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

const DNSType = "corplink"

type DNSOptions struct {
	PublicTransports []string `json:"public_transports"`
}

var publicDNSAttemptTimeout = 2 * time.Second

type DNSTransport struct {
	tag              string
	runtime          *Runtime
	ctx              context.Context
	publicTags       []string
	publicTransports []adapter.DNSTransport
	localFallback    LocalDNSResolver
	publicAccess     sync.Mutex
	publicPreferred  int
}

var _ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
var _ adapter.DNSTransportWithEnvironment = (*DNSTransport)(nil)

func RegisterDNSTransport(registry *boxdns.TransportRegistry, runtime *Runtime) {
	boxdns.RegisterTransport[DNSOptions](registry, DNSType, func(ctx context.Context, _ log.ContextLogger, tag string, options DNSOptions) (adapter.DNSTransport, error) {
		if len(options.PublicTransports) == 0 {
			return nil, fmt.Errorf("public DNS transports are empty")
		}
		return &DNSTransport{
			tag:        tag,
			runtime:    runtime,
			ctx:        ctx,
			publicTags: append([]string(nil), options.PublicTransports...),
		}, nil
	})
}

func (t *DNSTransport) Type() string { return DNSType }
func (t *DNSTransport) Tag() string  { return t.tag }
func (t *DNSTransport) Dependencies() []string {
	return append([]string(nil), t.publicTags...)
}

// Environment participates in sing-box's DNS cache key. This transport
// multiplexes corporate and public answers, so the route-policy epoch must
// separate answers across reconnects, mode changes, and pushed DNS updates.
func (t *DNSTransport) Environment() []string {
	var environment []string
	if t.runtime != nil {
		environment = append(environment, t.runtime.DNSEnvironment()...)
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

func (t *DNSTransport) localResolver() LocalDNSResolver {
	if t.localFallback != nil {
		return t.localFallback
	}
	if t.runtime != nil {
		return t.runtime.LocalDNSResolver()
	}
	return nil
}
func (t *DNSTransport) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	manager := service.FromContext[adapter.DNSTransportManager](t.ctx)
	if manager == nil {
		return fmt.Errorf("DNS transport manager is unavailable")
	}
	transports := make([]adapter.DNSTransport, 0, len(t.publicTags))
	for _, tag := range t.publicTags {
		transport, loaded := manager.Transport(tag)
		if !loaded {
			return fmt.Errorf("public DNS transport %q is unavailable", tag)
		}
		transports = append(transports, transport)
	}
	t.publicTransports = transports
	if t.localFallback == nil && t.runtime != nil {
		t.localFallback = t.runtime.LocalDNSResolver()
	}
	return nil
}
func (t *DNSTransport) Reset() {
	t.publicAccess.Lock()
	t.publicPreferred = 0
	transports := append([]adapter.DNSTransport(nil), t.publicTransports...)
	t.publicAccess.Unlock()
	for _, transport := range transports {
		transport.Reset()
	}
	if local, ok := t.localResolver().(interface{ Reset() }); ok {
		local.Reset()
	}
}

func (t *DNSTransport) PreferredDomain(domain string) bool {
	return t.runtime.MatchPublicAuthDomain(domain) || t.runtime.MatchCorporateDomain(domain)
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	if len(message.Question) == 0 {
		return nil, fmt.Errorf("DNS message has no question")
	}
	name := message.Question[0].Name
	if t.runtime.MatchPublicAuthDomain(name) {
		return t.exchangePublic(ctx, message)
	}
	if t.runtime.MatchCorporateDomain(name) {
		return t.exchangeCorporate(ctx, message)
	}
	return exchangeWithLocalFallback(ctx, t.localResolver(), t.exchangePublic, message)
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mdns.Msg, callback func(response *mdns.Msg, err error)) {
	go func() {
		response, err := t.Exchange(ctx, message)
		callback(response, err)
	}()
}

// ExchangeCorporateFallback lets the OpenVPN static DNS path retry an
// enterprise name through the live CorpLink tunnel when both tunnels overlap
// on the same suffix. It never falls back to public DoH, and returns
// ErrUnavailable when no CorpLink generation is active.
func (t *DNSTransport) ExchangeCorporateFallback(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	if len(message.Question) != 1 {
		return nil, fmt.Errorf("corporate DNS fallback requires exactly one question")
	}
	if t.runtime == nil || !t.runtime.matchCorporateClaim(message.Question[0].Name) || len(t.runtime.DNSServers()) == 0 {
		return nil, ErrUnavailable
	}
	return t.exchangeCorporate(ctx, message)
}

func (t *DNSTransport) exchangeCorporate(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	servers := t.runtime.DNSServers()
	if len(servers) == 0 {
		return nil, fmt.Errorf("%w: no corporate DNS server", ErrUnavailable)
	}
	lease, err := t.runtime.Acquire()
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	var lastErr error
	for _, server := range servers {
		conn, dialErr := lease.Device().Net().DialContext(ctx, "tcp", net.JoinHostPort(server.String(), "53"))
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		response, _, exchangeErr := exchangeDNS(ctx, "tcp", conn, message)
		if exchangeErr == nil {
			t.runtime.RecordSuccess()
			return response, nil
		}
		lastErr = exchangeErr
	}
	return nil, fmt.Errorf("corporate DNS exchange: %w", lastErr)
}

func (t *DNSTransport) exchangePublic(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	t.publicAccess.Lock()
	transports := append([]adapter.DNSTransport(nil), t.publicTransports...)
	preferred := t.publicPreferred
	t.publicAccess.Unlock()
	if len(transports) == 0 {
		return nil, fmt.Errorf("public DNS transports are not started")
	}
	if preferred < 0 || preferred >= len(transports) {
		preferred = 0
	}
	var lastErr error
	for offset := range transports {
		index := (preferred + offset) % len(transports)
		attemptCtx, cancel := context.WithTimeout(ctx, publicDNSAttemptTimeout)
		response, exchangeErr := transports[index].Exchange(attemptCtx, message.Copy())
		cancel()
		if exchangeErr == nil {
			t.publicAccess.Lock()
			t.publicPreferred = index
			t.publicAccess.Unlock()
			return response, nil
		}
		lastErr = fmt.Errorf("%s: %w", transports[index].Tag(), exchangeErr)
	}
	return nil, fmt.Errorf("proxy DoH exchange: %w", lastErr)
}

func exchangeDNS(ctx context.Context, network string, conn net.Conn, message *mdns.Msg) (*mdns.Msg, time.Duration, error) {
	defer conn.Close()
	client := &mdns.Client{Net: network}
	return client.ExchangeWithConnContext(ctx, message, &mdns.Conn{Conn: conn})
}
