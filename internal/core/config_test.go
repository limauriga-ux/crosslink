package core

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/limauriga-ux/crosslink/internal/profile"
	"github.com/limauriga-ux/crosslink/internal/testutil"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	singjson "github.com/sagernet/sing/common/json"
)

func TestCompileConfigOwnsSystemLayers(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = ""
	cfg.Core.Rules = ""
	cfg.Core.RuleSetDir = filepath.Join(home, ".crosslink", "rulesets")
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0

	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runtime := corpendpoint.NewRuntime()
	registries := newRegistries(runtime)
	ctx := registries.context(context.Background())
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, compiled.content)
	if err != nil {
		t.Fatalf("generated config did not parse: %v\n%s", err, compiled.content)
	}
	if len(options.Endpoints) != 1 || options.Endpoints[0].Tag != corpEndpointTag {
		t.Fatalf("endpoints = %#v", options.Endpoints)
	}
	if len(options.Outbounds) != 3 || options.Outbounds[0].Tag != directTag || options.Outbounds[1].Tag != profile.OpenVPNTargetTag || options.Outbounds[1].Type != "block" || options.Outbounds[2].Tag != corpendpoint.PublicAuthOutboundTag {
		t.Fatalf("outbounds = %#v", options.Outbounds)
	}
	if options.DNS == nil || len(options.DNS.Servers) != 6 {
		t.Fatalf("dns = %#v", options.DNS)
	}
	tags := make(map[string]bool, len(options.DNS.Servers))
	for _, server := range options.DNS.Servers {
		tags[server.Tag] = true
	}
	if !tags[dnsTransportTag] || !tags[bootstrapDNSTag] || !tags[domesticDNSTag] || !tags[domesticDirectDNSTag] || !tags[publicDNSTagPrefix+"1-1"] || !tags[publicDNSTagPrefix+"2-1"] {
		t.Fatalf("DNS tags = %#v", tags)
	}
	rawRoot, err := singjson.UnmarshalExtended[map[string]any](compiled.content)
	if err != nil {
		t.Fatal(err)
	}
	dnsRules := rawRoot["dns"].(map[string]any)["rules"].([]any)
	if len(dnsRules) != 2 {
		t.Fatalf("DNS rules = %#v", dnsRules)
	}
	corporateRule := dnsRules[0].(map[string]any)
	if corporateRule["server"] != dnsTransportTag || corporateRule["preferred_by"].([]any)[0] != dnsTransportTag {
		t.Fatalf("corporate DNS rule = %#v", corporateRule)
	}
	domesticRule := dnsRules[1].(map[string]any)
	if domesticRule["server"] != domesticDNSTag || domesticRule["rule_set"].([]any)[0] != domesticDomainRuleSetTag {
		t.Fatalf("domestic DNS rule = %#v", domesticRule)
	}
}
func TestPublicProxySwitchKeepsEnterpriseRoutesDirect(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	dir := filepath.Join(home, ".crosslink")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "proxy.json")
	rulesPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(profilePath, []byte(`{
		"outbounds":[
			{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":1},
			{"type":"selector","tag":"Proxy","outbounds":["edge"],"default":"edge"}
		],
		"route":{"rules":[{"domain_suffix":["muse.ai"],"action":"route","outbound":"Proxy"}],"final":"Proxy"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte(`{"version":1,"prepend":["DOMAIN,corp.example,CORP","DOMAIN,vpn.example,OPENVPN"],"append":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := appconfig.DefaultConfig()
	if err := cfg.BindConfigPath(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = rulesPath
	cfg.Core.DomesticDirect = false
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	cfg.Core.PublicProxyEnabled = false

	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.defaultRoute != directTag {
		t.Fatalf("final = %s, want direct", compiled.defaultRoute)
	}
	rawRoot, err := singjson.UnmarshalExtended[map[string]any](compiled.content)
	if err != nil {
		t.Fatal(err)
	}
	rules := rawRoot["route"].(map[string]any)["rules"].([]any)
	seen := map[string]string{}
	for _, raw := range rules {
		rule := raw.(map[string]any)
		if suffixes, ok := rule["domain_suffix"].([]any); ok && len(suffixes) == 1 {
			seen[suffixes[0].(string)] = fmtOutbound(rule["outbound"])
		}
		if domains, ok := rule["domain"].([]any); ok && len(domains) == 1 {
			seen[domains[0].(string)] = fmtOutbound(rule["outbound"])
		}
	}
	if seen["muse.ai"] != directTag || seen["corp.example"] != corpEndpointTag || seen["vpn.example"] != profile.OpenVPNTargetTag {
		t.Fatalf("switch routes = %#v", seen)
	}
}

func fmtOutbound(value any) string {
	outbound, _ := value.(string)
	return outbound
}

func TestCorporateDNSPolicyRequiresConnectedExplicitScope(t *testing.T) {
	manager := New(appconfig.DefaultConfig())
	manager.corporateDNSDomains = []string{"exact.org.example", "org.example", "auth.example"}
	manager.lastDNS = []netip.Addr{netip.MustParseAddr("10.0.5.20")}
	if domains, servers, active := manager.CorporateDNSPolicy(); active || domains != nil || servers != nil {
		t.Fatalf("disconnected policy = %v %v active=%t", domains, servers, active)
	}

	manager.status.Connected = true
	domains, servers, active := manager.CorporateDNSPolicy()
	if !active || !reflect.DeepEqual(domains, []string{"exact.org.example", "org.example", "auth.example"}) || !reflect.DeepEqual(servers, []netip.Addr{netip.MustParseAddr("10.0.5.20")}) {
		t.Fatalf("connected policy = %v %v active=%t", domains, servers, active)
	}
	domains[0] = "changed.example"
	servers[0] = netip.MustParseAddr("192.0.2.1")
	if manager.corporateDNSDomains[0] != "exact.org.example" || manager.lastDNS[0] != netip.MustParseAddr("10.0.5.20") {
		t.Fatal("returned policy aliases manager state")
	}
}

func TestCompileConfigScopesCorporatePriorityByInbound(t *testing.T) {
	dir := t.TempDir()
	testutil.SetHome(t, dir)
	profilePath := filepath.Join(dir, "proxy.json")
	if err := os.WriteFile(profilePath, []byte(`{
		"outbounds":[
			{"type":"direct","tag":"edge"},
			{"type":"selector","tag":"Proxy","outbounds":["edge"],"default":"edge"}
		],
		"route":{
			"rules":[{"domain":["github.com"],"action":"route","outbound":"Proxy"}],
			"final":"Proxy"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = ""
	cfg.Core.DomesticDirect = false
	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	root, err := singjson.UnmarshalExtended[map[string]any](compiled.content)
	if err != nil {
		t.Fatal(err)
	}
	rules := root["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 6 {
		t.Fatalf("compiled rules = %#v", rules)
	}
	for _, test := range []struct {
		index   int
		inbound string
	}{
		{index: 2, inbound: tunInboundTag},
		{index: 4, inbound: mixedInboundTag},
	} {
		rule := rules[test.index].(map[string]any)
		inbounds, _ := rule["inbound"].([]any)
		preferredBy, _ := rule["preferred_by"].([]any)
		if len(inbounds) != 1 || inbounds[0] != test.inbound || len(preferredBy) != 1 || preferredBy[0] != corpEndpointTag || rule["outbound"] != corpEndpointTag {
			t.Fatalf("corporate rule %d = %#v, want inbound %q", test.index, rule, test.inbound)
		}
	}
	profileRule := rules[3].(map[string]any)
	domains, _ := profileRule["domain"].([]any)
	if len(domains) != 1 || domains[0] != "github.com" || profileRule["outbound"] != "Proxy" {
		t.Fatalf("profile rule = %#v", profileRule)
	}
}

func TestCompileConfigDerivesCorporateDomainScopeFromExplicitRules(t *testing.T) {
	dir := t.TempDir()
	testutil.SetHome(t, dir)
	profilePath := filepath.Join(dir, "proxy.json")
	rulesPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(profilePath, []byte(`{
		"outbounds":[{"type":"direct","tag":"edge"}],
		"route":{
			"rules":[
				{"domain_suffix":[".enterprise.example"],"action":"route","outbound":"corp"},
				{"domain":["login.internal.example"],"action":"route","outbound":"corp"},
				{"domain":["public.internal.example"],"action":"route","outbound":"direct"},
				{"domain_suffix":[".google.com"],"action":"route","outbound":"edge"}
			],
			"final":"edge"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.SaveRulePlanAtomic(rulesPath, profile.RulePlan{
		Prepend: []string{"DOMAIN-SUFFIX,affiliate.example,CORP", "DOMAIN,i-oa.tenant.example,DIRECT"},
		Append:  []string{"DOMAIN,git.internal.example,CORP"},
	}); err != nil {
		t.Fatal(err)
	}

	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = rulesPath
	cfg.Core.DomesticDirect = false
	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(compiled.corporateExactDomains, []string{"login.internal.example", "git.internal.example"}) {
		t.Fatalf("corporate exact domains = %v", compiled.corporateExactDomains)
	}
	if !reflect.DeepEqual(compiled.corporateDomainSuffixes, []string{"affiliate.example", "enterprise.example"}) {
		t.Fatalf("corporate suffixes = %v", compiled.corporateDomainSuffixes)
	}
	if !reflect.DeepEqual(compiled.directExactDomains, []string{"i-oa.tenant.example", "public.internal.example"}) {
		t.Fatalf("direct exact domains = %v", compiled.directExactDomains)
	}
}

func TestCompileConfigLetsSingTunAllocateDarwinInterface(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific TUN naming")
	}
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = ""
	cfg.Core.Rules = ""
	cfg.Core.RuleSetDir = filepath.Join(home, ".crosslink", "rulesets")
	cfg.Core.MixedPort = 0

	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runtimeState := corpendpoint.NewRuntime()
	registries := newRegistries(runtimeState)
	ctx := registries.context(context.Background())
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, compiled.content)
	if err != nil {
		t.Fatalf("generated config did not parse: %v\n%s", err, compiled.content)
	}
	if len(options.Inbounds) != 1 {
		t.Fatalf("inbounds = %#v", options.Inbounds)
	}
	tunOptions, ok := options.Inbounds[0].Options.(*option.TunInboundOptions)
	if !ok {
		t.Fatalf("TUN options type = %T", options.Inbounds[0].Options)
	}
	if tunOptions.InterfaceName != "" {
		t.Fatalf("compiled interface name = %q, want automatic allocation", tunOptions.InterfaceName)
	}
	allocated := tun.CalculateInterfaceName(tunOptions.InterfaceName)
	if !strings.HasPrefix(allocated, "utun") {
		t.Fatalf("sing-tun allocated name = %q", allocated)
	}
	if _, err := strconv.Atoi(strings.TrimPrefix(allocated, "utun")); err != nil {
		t.Fatalf("sing-tun allocated invalid macOS name %q: %v", allocated, err)
	}
	existingInterfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, networkInterface := range existingInterfaces {
		if networkInterface.Name == allocated {
			t.Fatalf("sing-tun automatic allocation selected occupied interface %s", allocated)
		}
	}
}

func TestCompileConfigPreservesExplicitDarwinInterface(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific TUN naming")
	}
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = ""
	cfg.Core.Rules = ""
	cfg.Core.RuleSetDir = filepath.Join(home, ".crosslink", "rulesets")
	cfg.Core.MixedPort = 0
	cfg.TUN.Name = "utun1234"

	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	root, err := singjson.UnmarshalExtended[map[string]any](compiled.content)
	if err != nil {
		t.Fatal(err)
	}
	inbounds := root["inbounds"].([]any)
	tunInbound := inbounds[0].(map[string]any)
	if tunInbound["interface_name"] != "utun1234" {
		t.Fatalf("compiled interface name = %#v", tunInbound["interface_name"])
	}
}

func TestCompileConfigOrdersInjectedRulesAroundProfile(t *testing.T) {
	dir := t.TempDir()
	testutil.SetHome(t, dir)
	profilePath := filepath.Join(dir, "proxy.json")
	rulesPath := filepath.Join(dir, "rules.json")
	profileContent := []byte(`{
		"outbounds":[
			{"type":"direct","tag":"edge"},
			{"type":"selector","tag":"Proxy","outbounds":["edge"],"default":"edge"}
		],
		"route":{
			"rules":[{"domain":["subscription.example"],"action":"route","outbound":"Proxy"}],
			"final":"Proxy"
		}
	}`)
	if err := os.WriteFile(profilePath, profileContent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profile.SaveRulePlanAtomic(rulesPath, profile.RulePlan{
		Prepend: []string{"DOMAIN,prepend.example,DIRECT"},
		Append:  []string{"DOMAIN,append.example,Proxy"},
	}); err != nil {
		t.Fatal(err)
	}

	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = rulesPath
	cfg.Core.RuleSetDir = filepath.Join(dir, ".crosslink", "rulesets")
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	compiled, err := compileConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	root, err := singjson.UnmarshalExtended[map[string]any](compiled.content)
	if err != nil {
		t.Fatal(err)
	}
	route := root["route"].(map[string]any)
	rules := route["rules"].([]any)
	if len(rules) != 9 {
		t.Fatalf("compiled rules = %#v", rules)
	}
	wantDomains := []string{"prepend.example", "subscription.example", "append.example"}
	for offset, want := range wantDomains {
		rule := rules[3+offset].(map[string]any)
		domains := rule["domain"].([]any)
		if len(domains) != 1 || domains[0] != want {
			t.Fatalf("rule %d = %#v, want domain %s", 3+offset, rule, want)
		}
	}
	if rules[6].(map[string]any)["rule_set"].([]any)[0] != domesticDomainRuleSetTag ||
		rules[7].(map[string]any)["rule_set"].([]any)[0] != domesticIPRuleSetTag {
		t.Fatalf("domestic rules = %#v", rules[6:8])
	}
	if private, _ := rules[8].(map[string]any)["ip_is_private"].(bool); !private {
		t.Fatalf("final safety rule = %#v", rules[8])
	}
}
