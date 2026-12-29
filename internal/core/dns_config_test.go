package core

import (
	"fmt"
	"reflect"
	"testing"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
)

func TestBuildDNSServersDetoursPublicDoHAcrossProxyCandidates(t *testing.T) {
	servers, err := buildDNSServers(appconfig.ProxyDoHDefaults(), []string{"edge-selected", "edge-backup"}, "en0")
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 8 {
		t.Fatalf("DNS servers = %#v", servers)
	}
	mux := servers[0].(map[string]any)
	if mux["type"] != "corplink" || mux["tag"] != dnsTransportTag {
		t.Fatalf("DNS mux = %#v", mux)
	}
	wantPublicTags := []string{
		publicDNSTagPrefix + "1-1", publicDNSTagPrefix + "1-2",
		publicDNSTagPrefix + "2-1", publicDNSTagPrefix + "2-2",
	}
	if !reflect.DeepEqual(mux["public_transports"], wantPublicTags) {
		t.Fatalf("public transports = %#v", mux["public_transports"])
	}
	bootstrap := servers[1].(map[string]any)
	if bootstrap["type"] != "udp" || bootstrap["tag"] != bootstrapDNSTag || bootstrap["bind_interface"] != "en0" || bootstrap["server"] != "114.114.114.114" {
		t.Fatalf("bootstrap DNS = %#v", bootstrap)
	}
	domestic := servers[2].(map[string]any)
	if domestic["type"] != "corplink-fallback" || domestic["tag"] != domesticDNSTag || domestic["primary"] != domesticDirectDNSTag {
		t.Fatalf("domestic fallback = %#v", domestic)
	}
	domesticUpstream := servers[3].(map[string]any)
	if domesticUpstream["type"] != "https" || domesticUpstream["tag"] != domesticDirectDNSTag || domesticUpstream["server"] != "223.5.5.5" || domesticUpstream["bind_interface"] != "en0" {
		t.Fatalf("domestic DoH = %#v", domesticUpstream)
	}
	if domesticUpstream["detour"] != nil || domesticUpstream["domain_resolver"] != nil {
		t.Fatalf("domestic DoH escaped the physical fixed-IP path: %#v", domesticUpstream)
	}
	if tlsOptions := domesticUpstream["tls"].(map[string]any); tlsOptions["server_name"] != "dns.alidns.com" {
		t.Fatalf("domestic DoH TLS = %#v", tlsOptions)
	}
	wantHosts := []string{"1.1.1.1", "1.1.1.1", "8.8.8.8", "8.8.8.8"}
	wantSNI := []string{"cloudflare-dns.com", "cloudflare-dns.com", "dns.google", "dns.google"}
	wantDetours := []string{"edge-selected", "edge-backup", "edge-selected", "edge-backup"}
	for index, raw := range servers[4:] {
		server := raw.(map[string]any)
		if server["type"] != "https" || server["detour"] != wantDetours[index] || server["server"] != wantHosts[index] {
			t.Fatalf("public DoH %d = %#v", index+1, server)
		}
		if server["domain_resolver"] != nil {
			t.Fatalf("fixed-IP public DoH unexpectedly needs bootstrap: %#v", server)
		}
		if tlsOptions := server["tls"].(map[string]any); tlsOptions["server_name"] != wantSNI[index] {
			t.Fatalf("public DoH SNI %d = %#v", index+1, tlsOptions)
		}
	}
}

func TestPublicDNSEgressOutboundsKeepsDynamicSelectorAndIndependentLeaves(t *testing.T) {
	outbounds := []map[string]any{
		{"type": "anytls", "tag": "edge-a"},
		{"type": "vless", "tag": "edge-b"},
		{"type": "direct", "tag": "direct"},
		{"type": "selector", "tag": "Proxy", "outbounds": []any{"edge-a", "edge-b", "direct"}, "default": "edge-a"},
	}
	if got, want := publicDNSEgressOutbounds(outbounds, nil, "Proxy", map[string]string{"Proxy": "edge-b"}), []string{"Proxy", "edge-a", "edge-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("selected candidates = %v, want %v", got, want)
	}
	if got, want := publicDNSEgressOutbounds(outbounds, nil, "Proxy", map[string]string{"Proxy": "direct"}), []string{"Proxy", "edge-a", "edge-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("direct-selected candidates = %v, want %v", got, want)
	}
	if got, want := publicDNSEgressOutbounds(outbounds, nil, "Proxy", nil), []string{"Proxy", "edge-b", "edge-a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("default candidates = %v, want %v", got, want)
	}
}

func TestPublicDNSEgressOutboundsCapsFallbackFanout(t *testing.T) {
	outbounds := make([]map[string]any, 0, maxPublicDNSEgresses+5)
	members := make([]any, 0, maxPublicDNSEgresses+4)
	for index := 0; index < maxPublicDNSEgresses+4; index++ {
		tag := fmt.Sprintf("edge-%d", index)
		outbounds = append(outbounds, map[string]any{"type": "socks", "tag": tag})
		members = append(members, tag)
	}
	outbounds = append(outbounds, map[string]any{"type": "selector", "tag": "Proxy", "outbounds": members, "default": "edge-0"})
	candidates := publicDNSEgressOutbounds(outbounds, nil, "Proxy", nil)
	if len(candidates) != maxPublicDNSEgresses || candidates[0] != "Proxy" {
		t.Fatalf("candidates = %v", candidates)
	}
}

func TestBuildDNSServersAutoBindsBootstrapToPhysicalInterface(t *testing.T) {
	previous := detectPhysicalInterface
	detectPhysicalInterface = func() (string, error) { return "en-test", nil }
	defer func() { detectPhysicalInterface = previous }()

	servers, err := buildDNSServers(appconfig.ProxyDoHDefaults(), []string{"Proxy"}, "")
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := servers[1].(map[string]any)
	if bootstrap["bind_interface"] != "en-test" {
		t.Fatalf("bootstrap DNS did not bind physical interface: %#v", bootstrap)
	}
	domesticUpstream := servers[3].(map[string]any)
	if domesticUpstream["bind_interface"] != "en-test" {
		t.Fatalf("domestic DoH did not bind physical interface: %#v", domesticUpstream)
	}
}

func TestBuildDNSServersAddsDomesticDoHFallbackWhenDirectOnly(t *testing.T) {
	servers, err := buildDNSServers(appconfig.ProxyDoHDefaults(), nil, "en0")
	if err != nil {
		t.Fatal(err)
	}
	mux := servers[0].(map[string]any)
	wantPublicTags := []string{
		publicDNSTagPrefix + "1-1",
		publicDNSTagPrefix + "2-1",
		domesticDirectDNSTag,
	}
	if !reflect.DeepEqual(mux["public_transports"], wantPublicTags) {
		t.Fatalf("direct-only public transports = %#v, want %#v", mux["public_transports"], wantPublicTags)
	}
}

func TestProxyServerDomainsUseBootstrapDoH(t *testing.T) {
	original := map[string]any{"type": "anytls", "tag": "edge", "server": "edge.example"}
	compiled := withBootstrapDomainResolver(original)
	if compiled["domain_resolver"] != bootstrapDNSTag {
		t.Fatalf("compiled outbound = %#v", compiled)
	}
	if _, exists := original["domain_resolver"]; exists {
		t.Fatal("profile outbound was mutated in place")
	}
	ipOutbound := map[string]any{"type": "anytls", "tag": "ip-edge", "server": "203.0.113.8"}
	if got := withBootstrapDomainResolver(ipOutbound); got["domain_resolver"] != nil {
		t.Fatalf("IP outbound unexpectedly needs DNS: %#v", got)
	}
}
