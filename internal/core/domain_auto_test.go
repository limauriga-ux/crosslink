package core

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/limauriga-ux/crosslink/internal/openvpnprofile"
)

func TestClassifyPushedDomainsPublishesAcceptedSuffixes(t *testing.T) {
	cfg := appconfig.DefaultConfig()
	manager := New(cfg)
	manager.runtime.SetCorporateDomainScope(nil, []string{"corp.example"})
	manager.runtime.UpdateRoutes(nil, []string{"corp.example"}, nil, false)

	published := make(chan struct{}, 1)
	manager.SetCorporateDNSScopeObserver(func() { published <- struct{}{} })
	manager.lifecycleMu.Lock()
	manager.lastDomains = []string{"corp.example", "org.example", "google.com"}
	manager.organizationSuffixes = []string{"org.example"}
	manager.resolvePushedDomain = func(context.Context, string) ([]netip.Addr, error) {
		// Only the unclaimed name reaches the resolver; it answers publicly.
		return []netip.Addr{netip.MustParseAddr("142.250.1.1")}, nil
	}
	manager.classifyPushedDomainsLocked()
	manager.lifecycleMu.Unlock()

	select {
	case <-published:
	case <-time.After(5 * time.Second):
		t.Fatal("classification pass never published")
	}

	accepted, rejected := manager.AutoAcceptVerdicts()
	if len(accepted) != 2 || accepted[0].Reason != corpendpoint.DomainReasonRule || accepted[1].Domain != "org.example" {
		t.Fatalf("accepted = %+v", accepted)
	}
	if len(rejected) != 1 || rejected[0].Domain != "google.com" {
		t.Fatalf("rejected = %+v", rejected)
	}
	if got := manager.AutoAcceptedDomains(); len(got) != 1 || got[0] != "org.example" {
		t.Fatalf("auto-accepted domains = %v", got)
	}
}

// Production classification must resolve through the corporate tunnel, not
// through a nil seam that silently disabled the whole feature.
func TestNewInstallsTunnelResolver(t *testing.T) {
	manager := New(appconfig.DefaultConfig())
	if manager.resolvePushedDomain == nil {
		t.Fatal("New left resolvePushedDomain nil; auto-accept never runs in production")
	}
	_, err := manager.resolvePushedDomain(context.Background(), "example.com")
	if !errors.Is(err, corpendpoint.ErrUnavailable) {
		t.Fatalf("resolver without a tunnel = %v, want ErrUnavailable", err)
	}
}

// A reconnect-shaped disconnect keeps the public core but must drop the
// diagnostic list and re-render the resolver files: nothing about the claimed
// corporate suffixes is still true.
func TestDisconnectForReconnectClearsDiagnostics(t *testing.T) {
	manager := New(appconfig.DefaultConfig())
	rendered := make(chan struct{}, 1)
	manager.SetCorporateDNSScopeObserver(func() { rendered <- struct{}{} })

	generation := manager.runtime.TunnelGeneration()
	manager.runtime.PublishAutoAccepted(generation, corpendpoint.AutoAcceptResult{
		Accepted: []corpendpoint.DomainVerdict{
			{Domain: "vpn.org.example", Reason: corpendpoint.DomainReasonOrg, PublicAnswer: true},
		},
		Swallowed: []corpendpoint.DomainVerdict{
			{Domain: "vpn.org.example", Reason: corpendpoint.DomainReasonOrg, PublicAnswer: true},
		},
	})
	manager.lifecycleMu.Lock()
	manager.refreshSwallowedDomainsLocked()
	manager.lifecycleMu.Unlock()
	if len(manager.GetStatus().CorporateSwallowedPublicDomains) != 1 {
		t.Fatal("test setup did not publish the swallowed list")
	}

	if _, err := manager.DisconnectForReconnect(); err != nil {
		t.Fatalf("disconnect for reconnect: %v", err)
	}
	if got := manager.GetStatus().CorporateSwallowedPublicDomains; len(got) != 0 {
		t.Fatalf("swallowed list survived the disconnect: %v", got)
	}
	select {
	case <-rendered:
	case <-time.After(5 * time.Second):
		t.Fatal("disconnect never re-rendered the resolver files")
	}
}

// The org family must exist before the first connect so a CorpLink-only
// colleague is classified on the same terms as one who also uses OpenVPN.
func TestSeedOrganizationProfileFillsFamilyWithoutActivating(t *testing.T) {
	manager := New(appconfig.DefaultConfig())
	manager.SeedOrganizationProfile(openvpnprofile.Profile{
		Domains: []string{"vpn.org.example"},
		Remotes: []openvpnprofile.Remote{{Server: "203.0.113.5"}},
	})
	manager.lifecycleMu.Lock()
	got := append([]string(nil), manager.organizationSuffixes...)
	openVPN := manager.openVPN
	manager.lifecycleMu.Unlock()
	if openVPN != nil {
		t.Fatal("seeding activated an OpenVPN runtime config")
	}
	if len(got) != 1 || got[0] != "org.example" {
		t.Fatalf("organization suffixes = %v", got)
	}
}

func TestOpenVPNFamilyRefreshDuringCorpConnection(t *testing.T) {
	m := New(appconfig.DefaultConfig())
	published := make(chan struct{}, 1)
	m.SetCorporateDNSScopeObserver(func() { published <- struct{}{} })
	go func() {
		m.lifecycleMu.Lock()
		defer m.lifecycleMu.Unlock()
		m.lastDomains = []string{"intranet.example.com"}
		m.openVPN = &openVPNRuntimeConfig{profile: openvpnprofile.Profile{Domains: []string{"example.com"}}}
		m.refreshOrganizationSuffixesLocked()
	}()
	select {
	case <-published:
	case <-time.After(3 * time.Second):
		t.Fatal("changing the OpenVPN family blocked the running CorpLink manager")
	}
	if got := m.AutoAcceptedDomains(); len(got) != 1 || got[0] != "intranet.example.com" {
		t.Fatalf("claimed domains = %v", got)
	}
}

func TestRefreshOrganizationSuffixesFollowsOpenVPNProfile(t *testing.T) {
	cfg := appconfig.DefaultConfig()
	manager := New(cfg)
	manager.lifecycleMu.Lock()
	manager.openVPN = &openVPNRuntimeConfig{profile: openvpnprofile.Profile{
		Domains: []string{"vpn.org.example", "intranet.tenant.example"},
		Remotes: []openvpnprofile.Remote{{Server: "203.0.113.5"}},
	}}
	manager.refreshOrganizationSuffixesLocked()
	manager.lifecycleMu.Unlock()

	got := manager.organizationSuffixes
	want := []string{"org.example", "tenant.example"}
	if len(got) != len(want) {
		t.Fatalf("organization suffixes = %v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("organization suffixes = %v, want %v", got, want)
		}
	}

	// Dropping the profile releases the family again.
	manager.lifecycleMu.Lock()
	manager.openVPN = nil
	manager.refreshOrganizationSuffixesLocked()
	manager.lifecycleMu.Unlock()
	if len(manager.organizationSuffixes) != 0 {
		t.Fatalf("organization suffixes survived profile removal: %v", manager.organizationSuffixes)
	}
}
