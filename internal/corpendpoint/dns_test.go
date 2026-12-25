package corpendpoint

import (
	"context"
	"errors"
	"net"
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
	query.SetQuestion("vpn.auth.example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(query)
	public := &fakeDNSTransport{tag: "public-doh", response: response}
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, []string{"auth.example"}, nil, false)
	runtime.SetPublicAuthScope("vpn.auth.example", 0)
	transport := &DNSTransport{runtime: runtime, publicTransports: []adapter.DNSTransport{public}}

	if !transport.PreferredDomain("vpn.auth.example") {
		t.Fatal("authentication hostname did not arm the DNS mux rule")
	}
	got, err := transport.Exchange(context.Background(), query)
	if err != nil || got != response || public.calls != 1 {
		t.Fatalf("authentication DNS response=%p calls=%d err=%v", got, public.calls, err)
	}

	idp := new(mdns.Msg)
	idp.SetQuestion("idp.vpn.auth.example.", mdns.TypeA)
	if _, err := transport.Exchange(context.Background(), idp); err != nil || public.calls != 2 {
		t.Fatalf("authentication IdP sibling calls=%d err=%v, want public DNS", public.calls, err)
	}

	sibling := new(mdns.Msg)
	sibling.SetQuestion("api.auth.example.", mdns.TypeA)
	if _, err := transport.Exchange(context.Background(), sibling); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-excepted corporate sibling error=%v, want unavailable corporate tunnel", err)
	}
	if public.calls != 2 {
		t.Fatalf("corporate sibling leaked to public DNS: calls=%d", public.calls)
	}
}

func TestCorporateDNSFallbackNeverLeaksOrUsesPublicDNS(t *testing.T) {
	query := new(mdns.Msg)
	query.SetQuestion("i-ai-gw.tenant.example.", mdns.TypeA)
	public := &fakeDNSTransport{tag: "public-doh"}
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, []string{"tenant.example"}, []netip.Addr{netip.MustParseAddr("10.0.5.20")}, false)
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
	query.SetQuestion("i-ai-gw.tenant.example.", mdns.TypeA)
	runtime := NewRuntime()
	runtime.SetCorporateDomainScope(nil, []string{"corp.example"})
	runtime.UpdateRoutes(nil, []string{"tenant.example"}, []netip.Addr{netip.MustParseAddr("10.0.5.20")}, false)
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

func queryFor(name string, qtype uint16) *mdns.Msg {
	query := new(mdns.Msg)
	query.SetQuestion(name, qtype)
	return query
}

func replyWithA(query *mdns.Msg, name, address string) *mdns.Msg {
	response := new(mdns.Msg)
	response.SetReply(query)
	response.Answer = append(response.Answer, &mdns.A{
		Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.ParseIP(address).To4(),
	})
	return response
}

func nxdomainFor(query *mdns.Msg) *mdns.Msg {
	response := new(mdns.Msg)
	response.SetRcode(query, mdns.RcodeNameError)
	return response
}

func TestPublicDNSLocalFallbackOnNXDOMAINPrivateAnswer(t *testing.T) {
	query := queryFor("mp.z01.private.example.", mdns.TypeA)
	publicResponse := nxdomainFor(query)
	localResponse := replyWithA(query, "mp.z01.private.example.", "10.0.8.34")
	public := &fakeDNSTransport{tag: "public", response: publicResponse}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != localResponse || public.calls != 1 || local.calls != 1 {
		t.Fatalf("response=%p calls=%d/%d", got, public.calls, local.calls)
	}
}

func TestPublicDNSLocalFallbackRejectsUnsafeAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "169.254.169.254", "93.184.216.34"} {
		query := queryFor("missing.example.", mdns.TypeA)
		publicResponse := nxdomainFor(query)
		localResponse := replyWithA(query, "missing.example.", address)
		public := &fakeDNSTransport{tag: "public", response: publicResponse}
		local := &fakeDNSTransport{tag: "local", response: localResponse}
		transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}
		got, err := transport.Exchange(context.Background(), query)
		if err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		if got != publicResponse {
			t.Fatalf("%s: adopted local response %#v", address, got)
		}
	}
}

func TestPublicDNSLocalFallbackAdoptsNODATAForInternalName(t *testing.T) {
	query := queryFor("mp.z01.private.example.", mdns.TypeHTTPS)
	publicResponse := nxdomainFor(query)
	localResponse := new(mdns.Msg)
	localResponse.SetReply(query)
	public := &fakeDNSTransport{tag: "public", response: publicResponse}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != localResponse || got.Rcode != mdns.RcodeSuccess {
		t.Fatalf("response=%#v, want local NOERROR/NODATA", got)
	}
}

func TestPublicDNSLocalFallbackRejectsPublicSVCBHint(t *testing.T) {
	query := queryFor("missing.example.", mdns.TypeHTTPS)
	publicResponse := nxdomainFor(query)
	localResponse := new(mdns.Msg)
	localResponse.SetReply(query)
	https := &mdns.HTTPS{}
	https.Hdr = mdns.RR_Header{Name: "missing.example.", Rrtype: mdns.TypeHTTPS, Class: mdns.ClassINET, Ttl: 60}
	https.Value = []mdns.SVCBKeyValue{&mdns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("1.1.1.1").To4()}}}
	localResponse.Answer = append(localResponse.Answer, https)
	public := &fakeDNSTransport{tag: "public", response: publicResponse}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != publicResponse {
		t.Fatalf("adopted local HTTPS record with public hint: %#v", got)
	}
}

func TestPublicDNSLocalFallbackOnAddressNODATA(t *testing.T) {
	query := queryFor("mp.z01.private.example.", mdns.TypeA)
	publicResponse := new(mdns.Msg)
	publicResponse.SetReply(query)
	localResponse := replyWithA(query, "mp.z01.private.example.", "10.0.8.34")
	public := &fakeDNSTransport{tag: "public", response: publicResponse}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != localResponse {
		t.Fatalf("response=%#v, want local private answer", got)
	}
}

func TestPublicDNSDoesNotFallbackOnPublicError(t *testing.T) {
	query := queryFor("mp.z01.private.example.", mdns.TypeA)
	publicErr := errors.New("proxy DoH exchange: timeout")
	localResponse := replyWithA(query, "mp.z01.private.example.", "10.0.8.34")
	public := &fakeDNSTransport{tag: "public", err: publicErr}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	if _, err := transport.Exchange(context.Background(), query); !errors.Is(err, publicErr) {
		t.Fatalf("error = %v, want public error", err)
	}
	if local.calls != 0 {
		t.Fatalf("local fallback queried %d times after public failure", local.calls)
	}
}

func TestPublicDNSDoesNotFallbackOnPublicAnswer(t *testing.T) {
	query := queryFor("example.com.", mdns.TypeA)
	publicResponse := replyWithA(query, "example.com.", "93.184.216.34")
	public := &fakeDNSTransport{tag: "public", response: publicResponse}
	local := &fakeDNSTransport{tag: "local"}
	transport := &DNSTransport{runtime: NewRuntime(), publicTransports: []adapter.DNSTransport{public}, localFallback: local}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil || got != publicResponse || local.calls != 0 {
		t.Fatalf("response=%p local.calls=%d err=%v", got, local.calls, err)
	}
}

func TestFallbackDNSTransportUsesRuntimeLocalResolver(t *testing.T) {
	query := queryFor("mp.z01.private.example.", mdns.TypeA)
	publicResponse := nxdomainFor(query)
	localResponse := replyWithA(query, "mp.z01.private.example.", "10.0.8.34")
	public := &fakeDNSTransport{tag: "primary", response: publicResponse}
	local := &fakeDNSTransport{tag: "local", response: localResponse}
	runtime := NewRuntime()
	runtime.SetLocalDNSResolver(local)
	transport := &FallbackDNSTransport{tag: "fallback", runtime: runtime, primary: public}

	got, err := transport.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if got != localResponse || public.calls != 1 || local.calls != 1 {
		t.Fatalf("response=%p calls=%d/%d", got, public.calls, local.calls)
	}
}
