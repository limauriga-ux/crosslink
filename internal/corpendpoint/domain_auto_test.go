package corpendpoint

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"

	"github.com/limauriga-ux/crosslink/internal/wgdevice"
)

// newTestDevice builds an unconnected WireGuard device; Adopt only needs a
// non-nil device to own, never a handshake.
func newTestDevice(t *testing.T) *wgdevice.Device {
	t.Helper()
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	device, err := wgdevice.New(wgdevice.Config{
		PrivateKeyB64:      base64.StdEncoding.EncodeToString(privateKey.Bytes()),
		ServerPublicKeyB64: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		ServerEndpoint:     "127.0.0.1:51820",
		ProtocolMode:       1,
		VpnIP:              netip.MustParseAddr("10.42.0.2"),
		MTU:                1420,
	})
	if err != nil {
		t.Fatalf("create test device: %v", err)
	}
	return device
}

func privateResolver(answers map[string][]string) Resolver {
	return func(_ context.Context, name string) ([]netip.Addr, error) {
		raw, ok := answers[name]
		if !ok {
			return nil, errors.New("nxdomain")
		}
		addresses := make([]netip.Addr, 0, len(raw))
		for _, item := range raw {
			addresses = append(addresses, netip.MustParseAddr(item))
		}
		return addresses, nil
	}
}

func reasons(result AutoAcceptResult) map[string]DomainReason {
	out := make(map[string]DomainReason, len(result.Accepted)+len(result.Rejected))
	for _, verdict := range result.Accepted {
		out[verdict.Domain] = verdict.Reason
	}
	for _, verdict := range result.Rejected {
		out[verdict.Domain] = verdict.Reason
	}
	return out
}

func TestClassifyPushedDomainsAcceptsRuleOrgAndPrivateAnswers(t *testing.T) {
	resolver := privateResolver(map[string][]string{
		"intranet.partner.example": {"10.42.8.9"},
		"google.com":               {"142.250.1.1"},
	})
	result := ClassifyPushedDomains(
		context.Background(),
		[]string{
			"rulled.corp.example",
			"vpn.org.example",
			"t-org.example",
			"intranet.partner.example",
			"google.com",
			"dead.company.example",
			"com",
		},
		DomainScope{ExactDomains: map[string]struct{}{}, DomainSuffixes: []string{"corp.example"}},
		[]string{"tenant.example", "org.example"},
		resolver,
	)
	got := reasons(result)
	want := map[string]DomainReason{
		"rulled.corp.example":      DomainReasonRule,
		"vpn.org.example":          DomainReasonOrg,
		"t-org.example":            DomainReasonNoAnswer,
		"intranet.partner.example": DomainReasonPrivateAnswer,
		"google.com":               DomainReasonPublicAnswer,
		"dead.company.example":     DomainReasonNoAnswer,
	}
	for domain, reason := range want {
		if got[domain] != reason {
			t.Fatalf("%s = %q, want %q (all: %v)", domain, got[domain], reason, got)
		}
	}
	if _, present := got["com"]; present {
		t.Fatal("an ICANN public suffix was classified instead of ignored")
	}
}

func TestClassifyPushedDomainsRejectsMixedPublicAnswers(t *testing.T) {
	resolver := privateResolver(map[string][]string{
		"multi.partner.example": {"10.42.8.9", "203.0.113.7"},
	})
	result := ClassifyPushedDomains(
		context.Background(),
		[]string{"multi.partner.example"},
		DomainScope{ExactDomains: map[string]struct{}{}},
		nil,
		resolver,
	)
	if len(result.Accepted) != 0 || len(result.Rejected) != 1 {
		t.Fatalf("mixed public answer accepted: %+v", result)
	}
	if result.Rejected[0].Reason != DomainReasonPublicAnswer {
		t.Fatalf("reason = %q", result.Rejected[0].Reason)
	}
}

func TestClassifyPushedDomainsFailsClosedOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := ClassifyPushedDomains(
		ctx,
		[]string{"slow.partner.example", "kept.org.example"},
		DomainScope{ExactDomains: map[string]struct{}{}},
		[]string{"org.example"},
		privateResolver(nil),
	)
	if len(result.Accepted) != 1 || result.Accepted[0].Domain != "kept.org.example" {
		t.Fatalf("cancelled pass changed policy: %+v", result)
	}
	if len(result.Rejected) != 0 {
		t.Fatalf("cancelled name was reported as rejected: %+v", result.Rejected)
	}
}

func TestOrganizationSuffixesKeepSiblingsUnderOneCompany(t *testing.T) {
	got := OrganizationSuffixes(
		[]string{"org.example", "tenant.example"},
		[]string{"vpn.tenant.example:12294", "192.0.2.10:1194"},
	)
	want := []string{"org.example", "tenant.example"}
	if len(got) != len(want) {
		t.Fatalf("organization suffixes = %v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("organization suffixes = %v, want %v", got, want)
		}
	}
}

func TestRuntimeAutoAcceptedDomainsSelectCorporateEndpoint(t *testing.T) {
	runtime := NewRuntime()
	runtime.SetCorporateDomainScope(nil, []string{"corp.example"})
	runtime.UpdateRoutes([]string{"10.42.0.0/16"}, []string{"corp.example", "org.example"}, nil, false)
	generation := runtime.TunnelGeneration()

	if !runtime.PublishAutoAccepted(generation, AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonOrg},
	}}) {
		t.Fatal("publishing accepted domains reported no change")
	}
	if !runtime.MatchCorporateDomain("git.org.example") || !runtime.MatchDomain("git.org.example") {
		t.Fatal("auto-accepted suffix did not enter the corporate scope")
	}
	if runtime.MatchCorporateDomain("google.com") {
		t.Fatal("unclaimed suffix entered the corporate scope")
	}
	if got := runtime.AutoAcceptedDomains(); len(got) != 1 || got[0] != "org.example" {
		t.Fatalf("accepted domains = %v", got)
	}

	// Releasing (profile change) drops the claim; the tunnel stays current.
	runtime.ReleaseAutoAccepted()
	if runtime.MatchCorporateDomain("git.org.example") {
		t.Fatal("release left the previous claim active")
	}
}
func TestRuntimeAutoAcceptedEvidenceDoesNotOutliveTunnel(t *testing.T) {
	runtime := NewRuntime()
	// The route snapshot carries no suffix; only the classification result can
	// claim org.example while the tunnel is live.
	runtime.UpdateRoutes(nil, nil, nil, false)
	generation := runtime.TunnelGeneration()
	if !runtime.PublishAutoAccepted(generation, AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonOrg},
	}}) {
		t.Fatal("live tunnel rejected its own classification pass")
	}
	if !runtime.MatchCorporateDomain("git.org.example") {
		t.Fatal("accepted suffix did not select the corporate endpoint")
	}

	runtime.Deactivate()
	if runtime.MatchCorporateDomain("git.org.example") {
		t.Fatal("auto-accepted claim survived the tunnel teardown")
	}
	// A pass started for the previous tunnel must not publish over the next one.
	if runtime.PublishAutoAccepted(generation, AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonOrg},
	}}) {
		t.Fatal("a pass from the previous tunnel was published")
	}
}

// A new tunnel invalidates evidence from the previous one even before the
// classifier notices: Adopt bumps the generation, so an in-flight pass that
// started for the old device cannot publish over the new one.
func TestRuntimeAdoptInvalidatesPreviousTunnelEvidence(t *testing.T) {
	runtime := NewRuntime()
	runtime.UpdateRoutes([]string{"10.42.0.0/16"}, []string{"corp.example"}, nil, false)
	staleGeneration := runtime.TunnelGeneration()

	device := newTestDevice(t)
	defer device.Close()
	runtime.Adopt(device, []string{"10.42.0.0/16"}, []string{"corp.example"}, nil, false)

	if runtime.TunnelGeneration() == staleGeneration {
		t.Fatal("Adopt did not advance the tunnel generation")
	}
	if runtime.PublishAutoAccepted(staleGeneration, AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonOrg},
	}}) {
		t.Fatal("a pass from the previous tunnel published onto the new one")
	}
	if runtime.MatchCorporateDomain("git.org.example") {
		t.Fatal("stale claim selected the corporate endpoint")
	}
}

// An OpenVPN-owned suffix must keep answering through the OpenVPN tunnel even
// when a CorpLink classification pass accepted the same suffix. MatchDomain
// already yields to the OpenVPN claim; split DNS must agree with it.
func TestMatchCorporateDomainYieldsToOpenVPNClaims(t *testing.T) {
	runtime := NewRuntime()
	runtime.SetOpenVPNClaims(nil, []string{"org.example"})
	runtime.UpdateRoutes([]string{"10.42.0.0/16"}, []string{"other.example"}, nil, false)
	generation := runtime.TunnelGeneration()
	runtime.PublishAutoAccepted(generation, AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonPrivateAnswer},
	}})

	if runtime.MatchCorporateDomain("git.org.example") {
		t.Fatal("split DNS kept a suffix the OpenVPN tunnel owns")
	}
	if runtime.MatchDomain("git.org.example") {
		t.Fatal("routing kept a suffix the OpenVPN tunnel owns")
	}
	if !runtime.MatchCorporateDomain("git.other.example") {
		t.Fatal("an unrelated suffix lost its corporate claim")
	}
}

// A cancelled pass must not clear a public-answer warning it never re-asked:
// the previous verdict carries forward when the probe never ran.
func TestClassifyPushedDomainsKeepsEvidenceWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := ClassifyPushedDomainsWithEvidence(
		ctx,
		[]string{"vpn.org.example"},
		DomainScope{ExactDomains: map[string]struct{}{}},
		[]string{"org.example"},
		privateResolver(nil),
		map[string]bool{"vpn.org.example": true},
	)
	if len(result.Accepted) != 1 {
		t.Fatalf("claimed suffix dropped by a cancelled pass: %+v", result.Accepted)
	}
	if !result.Accepted[0].PublicAnswer {
		t.Fatal("cancelled pass erased the public-answer evidence it never re-checked")
	}
	if len(result.Swallowed) != 1 {
		t.Fatalf("swallowed list = %+v", result.Swallowed)
	}
}

func TestRuntimePublishAutoAcceptedReportsNoChangeForIdenticalSet(t *testing.T) {
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, []string{"org.example"}, nil, false)
	generation := runtime.TunnelGeneration()
	result := AutoAcceptResult{Accepted: []DomainVerdict{
		{Domain: "org.example", Reason: DomainReasonOrg},
	}}
	if !runtime.PublishAutoAccepted(generation, result) {
		t.Fatal("first publish reported no change")
	}
	if runtime.PublishAutoAccepted(generation, result) {
		t.Fatal("identical republish churned the DNS environment")
	}
}

// A claimed suffix whose real address is public still enters the enterprise
// link (a rule or the company family asked for it), but it must be reported so
// the operator can write the missing DIRECT rule.
func TestClassifyPushedDomainsReportsClaimedPublicAnswers(t *testing.T) {
	resolver := privateResolver(map[string][]string{
		"vpn.org.example":      {"203.0.113.5"},
		"intranet.org.example": {"10.42.8.9"},
	})
	result := ClassifyPushedDomains(
		context.Background(),
		[]string{"vpn.org.example", "intranet.org.example", "keep.corp.example"},
		DomainScope{ExactDomains: map[string]struct{}{}, DomainSuffixes: []string{"corp.example"}},
		[]string{"org.example"},
		resolver,
	)
	if len(result.Accepted) != 3 {
		t.Fatalf("accepted = %+v", result.Accepted)
	}
	if len(result.Swallowed) != 1 || result.Swallowed[0].Domain != "vpn.org.example" {
		t.Fatalf("swallowed = %+v", result.Swallowed)
	}
	if result.Swallowed[0].Reason != DomainReasonOrg || !result.Swallowed[0].PublicAnswer {
		t.Fatalf("swallowed verdict = %+v", result.Swallowed[0])
	}
}

func TestRuntimeSwallowedDomainsFollowTheTunnel(t *testing.T) {
	runtime := NewRuntime()
	runtime.UpdateRoutes(nil, nil, nil, false)
	generation := runtime.TunnelGeneration()
	runtime.PublishAutoAccepted(generation, AutoAcceptResult{
		Accepted: []DomainVerdict{
			{Domain: "vpn.org.example", Reason: DomainReasonOrg, PublicAnswer: true},
			{Domain: "intranet.org.example", Reason: DomainReasonPrivateAnswer},
		},
		Swallowed: []DomainVerdict{
			{Domain: "vpn.org.example", Reason: DomainReasonOrg, PublicAnswer: true},
		},
	})
	swallowed := runtime.SwallowedDomains()
	if len(swallowed) != 1 || swallowed[0].Domain != "vpn.org.example" {
		t.Fatalf("swallowed = %+v", swallowed)
	}
	runtime.Deactivate()
	if got := runtime.SwallowedDomains(); len(got) != 0 {
		t.Fatalf("swallowed survived teardown: %+v", got)
	}
}
