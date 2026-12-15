package corpendpoint

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
)

type fakeDNSTransport struct {
	tag      string
	response *mdns.Msg
	err      error
	wait     bool
	calls    int
}

func (f *fakeDNSTransport) Type() string                                   { return "fake" }
func (f *fakeDNSTransport) Tag() string                                    { return f.tag }
func (f *fakeDNSTransport) Dependencies() []string                         { return nil }
func (f *fakeDNSTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (f *fakeDNSTransport) Reset()                                         {}
func (f *fakeDNSTransport) Exchange(ctx context.Context, _ *mdns.Msg) (*mdns.Msg, error) {
	f.calls++
	if f.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.response, f.err
}
func (f *fakeDNSTransport) ExchangeAsync(ctx context.Context, message *mdns.Msg, callback func(*mdns.Msg, error)) {
	response, err := f.Exchange(ctx, message)
	callback(response, err)
}

func TestPublicDNSDelegatesToProxyDoHTransport(t *testing.T) {
	query := new(mdns.Msg)
	query.SetQuestion("leak-test.example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(query)
	first := &fakeDNSTransport{tag: "first", err: errors.New("temporary failure")}
	second := &fakeDNSTransport{tag: "second", response: response}
	transport := &DNSTransport{
		runtime:          NewRuntime(),
		publicTransports: []adapter.DNSTransport{first, second},
	}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != response || first.calls != 1 || second.calls != 1 {
		t.Fatalf("response=%p calls=%d/%d", got, first.calls, second.calls)
	}
	if _, err := transport.Exchange(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if first.calls != 1 || second.calls != 2 {
		t.Fatalf("successful fallback was not promoted: calls=%d/%d", first.calls, second.calls)
	}
}

func TestPublicDNSBoundsOneDeadTransportBeforeFallback(t *testing.T) {
	previousTimeout := publicDNSAttemptTimeout
	publicDNSAttemptTimeout = 10 * time.Millisecond
	t.Cleanup(func() { publicDNSAttemptTimeout = previousTimeout })
	query := new(mdns.Msg)
	query.SetQuestion("timeout.example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(query)
	dead := &fakeDNSTransport{tag: "dead", wait: true}
	healthy := &fakeDNSTransport{tag: "healthy", response: response}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{dead, healthy}}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil || got != response || dead.calls != 1 || healthy.calls != 1 {
		t.Fatalf("bounded fallback response=%p calls=%d/%d err=%v", got, dead.calls, healthy.calls, err)
	}
}

func TestAuthenticationScopeOverridesCorporateSuffix(t *testing.T) {
	query := new(mdns.Msg)
	query.SetQuestion("ovpn.zyql.com.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(query)
	public := &fakeDNSTransport{tag: "public-doh", response: response}
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, []string{"zyql.com"}, nil, false)
	runtime.SetPublicAuthScope("ovpn.zyql.com", 0)
	transport := &DNSTransport{runtime: runtime, publicTransports: []adapter.DNSTransport{public}}

	if !transport.PreferredDomain("ovpn.zyql.com") {
		t.Fatal("authentication hostname did not arm the DNS mux rule")
	}
	got, err := transport.Exchange(context.Background(), query)
	if err != nil || got != response || public.calls != 1 {
		t.Fatalf("authentication DNS response=%p calls=%d err=%v", got, public.calls, err)
	}

	idp := new(mdns.Msg)
	idp.SetQuestion("idp.ovpn.zyql.com.", mdns.TypeA)
	if _, err := transport.Exchange(context.Background(), idp); err != nil || public.calls != 2 {
		t.Fatalf("authentication IdP sibling calls=%d err=%v, want public DNS", public.calls, err)
	}

	sibling := new(mdns.Msg)
	sibling.SetQuestion("api.zyql.com.", mdns.TypeA)
	if _, err := transport.Exchange(context.Background(), sibling); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-excepted corporate sibling error=%v, want unavailable corporate tunnel", err)
	}
	if public.calls != 2 {
		t.Fatalf("corporate sibling leaked to public DNS: calls=%d", public.calls)
	}
}

func TestCorporateDNSFallbackNeverLeaksOrUsesPublicDNS(t *testing.T) {
	query := new(mdns.Msg)
	query.SetQuestion("i-ai-gw.stepx.com.", mdns.TypeA)
	public := &fakeDNSTransport{tag: "public-doh"}
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, []string{"stepx.com"}, []netip.Addr{netip.MustParseAddr("10.142.5.20")}, false)
	transport := &DNSTransport{runtime: runtime, publicTransports: []adapter.DNSTransport{public}}
	if _, err := transport.ExchangeCorporateFallback(context.Background(), query); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("inactive CorpLink fallback error = %v, want unavailable", err)
	}
	if public.calls != 0 {
		t.Fatalf("corporate fallback leaked to public DNS: %d", public.calls)
	}
}

func TestCorporateDNSFallbackRejectsUnclaimedSuffix(t *testing.T) {
	query := new(mdns.Msg)
	query.SetQuestion("i-ai-gw.stepx.com.", mdns.TypeA)
	runtime := NewRuntime()
	runtime.SetCorporateDomainScope(nil, []string{"corp.example"})
	runtime.UpdateRoutes(nil, []string{"stepx.com"}, []netip.Addr{netip.MustParseAddr("10.142.5.20")}, false)
	transport := &DNSTransport{runtime: runtime}
	if _, err := transport.ExchangeCorporateFallback(context.Background(), query); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unclaimed fallback error = %v, want unavailable", err)
	}
}

func TestCorporateDNSMuxDeclaresProxyDoHDependencies(t *testing.T) {
	transport := &DNSTransport{publicTags: []string{"doh-a", "doh-b"}}
	dependencies := transport.Dependencies()
	if len(dependencies) != 2 || dependencies[0] != "doh-a" || dependencies[1] != "doh-b" {
		t.Fatalf("dependencies = %#v", dependencies)
	}
	dependencies[0] = "mutated"
	if transport.publicTags[0] != "doh-a" {
		t.Fatal("Dependencies exposed internal slice")
	}
}
