package core

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/limauriga-ux/crosslink/internal/openvpnprofile"
	"github.com/limauriga-ux/crosslink/internal/profile"

	singjson "github.com/sagernet/sing/common/json"
)

const (
	corpEndpointTag      = "corp"
	dnsTransportTag      = "crosslink-dns"
	directTag            = "direct"
	mixedInboundTag      = "mixed-in"
	tunInboundTag        = "tun-in"
	maxProfileBytes      = 8 << 20
	maxPublicDNSEgresses = 8
)

type compiledProfile struct {
	content                 []byte
	defaultRoute            string
	outboundTags            []string
	corporateExactDomains   []string
	corporateDomainSuffixes []string
	directExactDomains      []string
	directDomainSuffixes    []string
	dnsEgressOutbounds      []string
}

type openVPNRuntimeConfig struct {
	profile  openvpnprofile.Profile
	username string
	password string
}

// TunDNSAddress returns the resolver address sing-box assigns to the TUN
// interface (the next IPv4 address after the configured TUN address).
func TunDNSAddress(raw string) (string, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !address.Is4() {
		return "", fmt.Errorf("TUN address must be a valid IPv4 address")
	}
	next := address.Next()
	if !next.IsValid() {
		return "", fmt.Errorf("TUN address has no usable DNS address")
	}
	return next.String(), nil
}

func compileConfig(cfg *appconfig.Config) (compiledProfile, error) {
	return compileConfigWithOpenVPN(cfg, nil)
}

func compileConfigWithOpenVPN(cfg *appconfig.Config, openVPN *openVPNRuntimeConfig) (compiledProfile, error) {
	profileOutbounds, profileEndpoints, profileRules, profileFinal, err := loadProfile(cfg)
	if err != nil {
		return compiledProfile{}, err
	}

	outbounds := make([]any, 0, len(profileOutbounds)+2)
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": directTag})
	if openVPN == nil {
		// The tag remains resolvable while disconnected so persisted OPENVPN
		// rules fail closed rather than falling through to the public final.
		outbounds = append(outbounds, map[string]any{"type": "block", "tag": openvpnprofile.EndpointTag})
	}
	outboundTags := []string{directTag}
	for _, outbound := range profileOutbounds {
		tag, _ := outbound["tag"].(string)
		if tag == "" || tag == directTag || tag == corpEndpointTag || tag == openvpnprofile.EndpointTag || tag == corpendpoint.PublicAuthOutboundTag {
			continue
		}
		outbounds = append(outbounds, withBootstrapDomainResolver(outbound))
		outboundTags = append(outboundTags, tag)
	}
	endpoints := []any{map[string]any{"type": corpendpoint.Type, "tag": corpEndpointTag}}
	endpointTags := make([]string, 0, len(profileEndpoints))
	for _, endpoint := range profileEndpoints {
		tag, _ := endpoint["tag"].(string)
		if tag == "" || tag == corpEndpointTag || tag == directTag || tag == openvpnprofile.EndpointTag || containsString(outboundTags, tag) {
			continue
		}
		endpoints = append(endpoints, withBootstrapDomainResolver(endpoint))
		endpointTags = append(endpointTags, tag)
	}
	var openVPNRoutes []string
	if openVPN != nil {
		openVPNProfile := openVPN.profile
		openVPNRoutes = enterpriseSplitRoutes(openVPNProfile.Routes)
		openVPNProfile.Routes = openVPNRoutes
		endpoints = append(endpoints, openVPNProfile.Endpoint(openVPN.username, openVPN.password, cfg.DirectOutbound.Interface, bootstrapDNSTag))
		endpointTags = append(endpointTags, openvpnprofile.EndpointTag)
	}
	validTargets := append(append([]string(nil), outboundTags...), endpointTags...)
	// OPENVPN is a fixed local-rule target, implemented by either the active
	// endpoint above or the same-tag block outbound installed while offline.
	// It is intentionally absent from outboundTags so it can never become the
	// implicit public final when a Profile has no usable public node.

	rulePlan, err := loadRulePlan(cfg)
	if err != nil {
		return compiledProfile{}, err
	}
	prependRules, appendRules, err := profile.CompileRulePlan(rulePlan, validTargets)
	if err != nil {
		return compiledProfile{}, fmt.Errorf("compile injected rules: %w", err)
	}
	corporateExactDomains, corporateDomainSuffixes := corporateDomainScope(prependRules, profileRules, appendRules)
	directExactDomains, directDomainSuffixes := domainScopeForOutbound(directTag, prependRules, profileRules, appendRules)

	var routeRuleSets []any
	if cfg.Core.DomesticDirect {
		routeRuleSets, err = ensureDomesticRuleSets(cfg)
		if err != nil {
			return compiledProfile{}, fmt.Errorf("prepare domestic rule-sets: %w", err)
		}
	}

	finalOutbound := profileFinal
	if !containsString(outboundTags, finalOutbound) && !containsString(endpointTags, finalOutbound) {
		if len(outboundTags) > 1 {
			finalOutbound = outboundTags[1]
		} else {
			finalOutbound = directTag
		}
	}
	if !cfg.Core.PublicProxyEnabled {
		finalOutbound = directTag
	}
	dnsEgressOutbounds := publicDNSEgressOutbounds(profileOutbounds, profileEndpoints, finalOutbound, loadProxySelections(cfg), validTargets)
	outbounds = append(outbounds, map[string]any{
		"type":   corpendpoint.PublicAuthOutboundType,
		"tag":    corpendpoint.PublicAuthOutboundTag,
		"detour": finalOutbound,
	})

	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	}
	// Transparent system traffic must remain fail-closed for every claimed
	// corporate destination, so the TUN protection rule stays ahead of all
	// user/Profile rules. Mixed Port is an explicit policy entry point and gets
	// its corporate fallback after those rules instead.
	corporateProtectionRule := map[string]any{"preferred_by": []string{corpEndpointTag}, "action": "route", "outbound": corpEndpointTag}
	if cfg.Core.TUNEnabled {
		corporateProtectionRule["inbound"] = []string{tunInboundTag}
	}
	if cfg.Core.TUNEnabled || cfg.Core.MixedPort == 0 {
		rules = append(rules, corporateProtectionRule)
	}
	rules = append(rules, prependRules...)
	if openVPN != nil {
		// A user-opened browser authentication challenge follows the public
		// final through this dynamic rule. The scope stays empty until the
		// daemon arms it for a trusted live challenge, and it must outrank the
		// static profile rules below: the challenge URL is the only way to
		// authenticate when it lives inside the claimed segments.
		rules = append(rules, map[string]any{
			"preferred_by": []string{corpendpoint.PublicAuthOutboundTag},
			"action":       "route",
			"outbound":     corpendpoint.PublicAuthOutboundTag,
		})
		// The imported OpenVPN profile is explicit user policy, so its static
		// routes and split-DNS domains outrank generic subscription Profile
		// boilerplate (for example a blanket 10.0.0.0/8 => DIRECT rule would
		// otherwise blackhole IP-literal traffic to OpenVPN-owned segments).
		// Deliberate local prepend rules above remain higher priority, and
		// matching traffic fails closed at the unready endpoint instead of
		// leaking into public/domestic fallbacks.
		if len(openVPN.profile.Domains) > 0 {
			rules = append(rules, map[string]any{
				"domain_suffix": append([]string(nil), openVPN.profile.Domains...),
				"action":        "route",
				"outbound":      openvpnprofile.EndpointTag,
			})
		}
		if len(openVPNRoutes) > 0 {
			rules = append(rules, map[string]any{
				"ip_cidr":  append([]string(nil), openVPNRoutes...),
				"action":   "route",
				"outbound": openvpnprofile.EndpointTag,
			})
		}
	}
	rules = append(rules, profileRules...)
	rules = append(rules, appendRules...)
	if cfg.Core.MixedPort > 0 {
		// Explicit proxy rules must be able to select a public node even when
		// CorpLink also claims the destination. Unmatched corporate traffic still
		// fails closed through the same endpoint.
		rules = append(rules, map[string]any{
			"inbound":      []string{mixedInboundTag},
			"preferred_by": []string{corpEndpointTag},
			"action":       "route",
			"outbound":     corpEndpointTag,
		})
	}
	if cfg.Core.DomesticDirect {
		rules = append(rules,
			map[string]any{"rule_set": []string{domesticDomainRuleSetTag}, "action": "route", "outbound": directTag},
			map[string]any{"rule_set": []string{domesticIPRuleSetTag}, "action": "route", "outbound": directTag},
		)
	}
	rules = append(rules, map[string]any{"ip_is_private": true, "action": "route", "outbound": directTag})
	if !cfg.Core.PublicProxyEnabled {
		rules = neutralizePublicProxyRules(rules)
	}

	inbounds := make([]any, 0, 2)
	if cfg.Core.TUNEnabled {
		tunDNS, err := TunDNSAddress(cfg.TUN.IP)
		if err != nil {
			return compiledProfile{}, fmt.Errorf("compile TUN DNS: %w", err)
		}
		tunInbound := map[string]any{
			"type":         "tun",
			"tag":          tunInboundTag,
			"address":      []string{fmt.Sprintf("%s/%d", cfg.TUN.IP, cfg.TUN.Mask)},
			"mtu":          cfg.TUN.MTU,
			"dns_mode":     "hijack",
			"dns_address":  []string{tunDNS},
			"auto_route":   true,
			"strict_route": true,
			"stack":        "mixed",
		}
		if name := strings.TrimSpace(cfg.TUN.Name); name != "" {
			tunInbound["interface_name"] = name
		}
		inbounds = append(inbounds, tunInbound)
	}
	if cfg.Core.MixedPort > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         mixedInboundTag,
			"listen":      "127.0.0.1",
			"listen_port": cfg.Core.MixedPort,
		})
	}

	dnsServers, err := buildDNSServers(cfg.DNS.Upstream, dnsEgressOutbounds, cfg.DirectOutbound.Interface)
	if err != nil {
		return compiledProfile{}, fmt.Errorf("compile DNS: %w", err)
	}
	dnsRules := []any{
		map[string]any{
			"preferred_by": []string{dnsTransportTag},
			"action":       "route",
			"server":       dnsTransportTag,
		},
	}
	if len(directExactDomains) > 0 || len(directDomainSuffixes) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain":        append([]string(nil), directExactDomains...),
			"domain_suffix": append([]string(nil), directDomainSuffixes...),
			"action":        "route",
			"server":        domesticDNSTag,
		})
	}
	if openVPN != nil {
		if len(openVPN.profile.DNSServers) > 0 && len(openVPN.profile.Domains) > 0 {
			dnsServers = append(dnsServers, map[string]any{
				"type":     openvpnprofile.StaticDNSType,
				"tag":      openvpnprofile.StaticDNSTag,
				"endpoint": openvpnprofile.EndpointTag,
				"servers":  append([]string(nil), openVPN.profile.DNSServers...),
				"domains":  append([]string(nil), openVPN.profile.Domains...),
				"fallback": dnsTransportTag,
			})
			dnsRules = append(dnsRules, map[string]any{
				"preferred_by": []string{openvpnprofile.StaticDNSTag},
				"action":       "route",
				"server":       openvpnprofile.StaticDNSTag,
			})
		}
	}
	if cfg.Core.DomesticDirect {
		// Keep domestic CDN selection aligned with the physical DIRECT path while
		// preserving encrypted DNS. Explicit DIRECT and OpenVPN split-DNS rules
		// above retain priority; every unrelated domain stays on proxy DoH.
		dnsRules = append(dnsRules, map[string]any{
			"rule_set": []string{domesticDomainRuleSetTag},
			"action":   "route",
			"server":   domesticDNSTag,
		})
	}
	routeOptions := map[string]any{
		"rules":                   rules,
		"final":                   finalOutbound,
		"auto_detect_interface":   true,
		"default_domain_resolver": dnsTransportTag,
	}
	if len(routeRuleSets) > 0 {
		routeOptions["rule_set"] = routeRuleSets
	}
	root := map[string]any{
		"log": map[string]any{
			"level":     nonEmpty(cfg.Core.LogLevel, "info"),
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":  dnsServers,
			"final":    dnsTransportTag,
			"strategy": "ipv4_only",
			"rules":    dnsRules,
		},
		"endpoints": endpoints,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     routeOptions,
	}

	content, err := singjson.Marshal(root)
	if err != nil {
		return compiledProfile{}, fmt.Errorf("encode sing-box configuration: %w", err)
	}
	return compiledProfile{
		content:                 content,
		defaultRoute:            finalOutbound,
		outboundTags:            outboundTags,
		corporateExactDomains:   corporateExactDomains,
		corporateDomainSuffixes: corporateDomainSuffixes,
		directExactDomains:      directExactDomains,
		directDomainSuffixes:    directDomainSuffixes,
		dnsEgressOutbounds:      dnsEgressOutbounds,
	}, nil
}

func loadProfile(cfg *appconfig.Config) ([]map[string]any, []map[string]any, []any, string, error) {
	content, err := cfg.ReadCoreProfile(maxProfileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, "", nil
		}
		return nil, nil, nil, "", fmt.Errorf("read proxy profile: %w", err)
	}
	root, err := singjson.UnmarshalExtended[map[string]any](content)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("parse proxy profile: %w", err)
	}

	var outbounds []map[string]any
	if rawOutbounds, ok := root["outbounds"].([]any); ok {
		for _, raw := range rawOutbounds {
			if outbound, ok := raw.(map[string]any); ok {
				outbounds = append(outbounds, outbound)
			}
		}
	}
	var endpoints []map[string]any
	if rawEndpoints, ok := root["endpoints"].([]any); ok {
		for _, raw := range rawEndpoints {
			if endpoint, ok := raw.(map[string]any); ok {
				endpoints = append(endpoints, endpoint)
			}
		}
	}

	var rules []any
	var final string
	if route, ok := root["route"].(map[string]any); ok {
		if rawRules, ok := route["rules"].([]any); ok {
			rules = append(rules, rawRules...)
		}
		final, _ = route["final"].(string)
	}
	return outbounds, endpoints, rules, final, nil
}

func publicDNSEgressOutbounds(outbounds, endpoints []map[string]any, finalOutbound string, selections map[string]string, validTargets ...[]string) []string {
	byTag := make(map[string]map[string]any, len(outbounds)+len(endpoints))
	for _, entry := range append(append([]map[string]any(nil), outbounds...), endpoints...) {
		if tag, _ := entry["tag"].(string); tag != "" && (len(validTargets) == 0 || containsString(validTargets[0], tag)) {
			byTag[tag] = entry
		}
	}

	memberTags := func(entry map[string]any) []string {
		rawMembers, _ := entry["outbounds"].([]any)
		members := make([]string, 0, len(rawMembers))
		for _, raw := range rawMembers {
			if member, ok := raw.(string); ok && member != "" {
				members = append(members, member)
			}
		}
		return members
	}
	var resolveLeaf func(string, map[string]bool) string
	resolveLeaf = func(tag string, seen map[string]bool) string {
		if tag == "" || seen[tag] {
			return ""
		}
		seen[tag] = true
		entry := byTag[tag]
		if entry == nil {
			return ""
		}
		typeName, _ := entry["type"].(string)
		if typeName != "selector" && typeName != "urltest" {
			if typeName == "direct" || typeName == "block" {
				return ""
			}
			return tag
		}
		members := memberTags(entry)
		selected := selections[tag]
		if !containsString(members, selected) {
			selected, _ = entry["default"].(string)
		}
		if !containsString(members, selected) && len(members) > 0 {
			selected = members[0]
		}
		return resolveLeaf(selected, seen)
	}

	selectedLeaf := resolveLeaf(finalOutbound, make(map[string]bool))
	finalEntry := byTag[finalOutbound]
	finalType, _ := finalEntry["type"].(string)
	finalIsGroup := finalType == "selector" || finalType == "urltest"
	if !finalIsGroup && selectedLeaf == "" {
		return nil
	}
	candidates := make([]string, 0, len(outbounds)+len(endpoints)+1)
	if finalIsGroup {
		candidates = append(candidates, finalOutbound)
	} else {
		candidates = append(candidates, selectedLeaf)
	}
	appendLeaves := func(entries []map[string]any) {
		for _, entry := range entries {
			tag, _ := entry["tag"].(string)
			typeName, _ := entry["type"].(string)
			if tag == "" || tag == selectedLeaf || typeName == "direct" || typeName == "block" || typeName == "selector" || typeName == "urltest" || containsString(candidates, tag) {
				continue
			}
			candidates = append(candidates, tag)
		}
	}
	appendLeaves(outbounds)
	appendLeaves(endpoints)
	if finalIsGroup && selectedLeaf != "" && !containsString(candidates, selectedLeaf) {
		candidates = append(candidates, selectedLeaf)
	}
	if len(candidates) > maxPublicDNSEgresses {
		candidates = candidates[:maxPublicDNSEgresses]
	}
	return candidates
}
func neutralizePublicProxyRules(rules []any) []any {
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		outbound, _ := rule["outbound"].(string)
		if outbound == "" || isIndependentRouteTarget(outbound) {
			continue
		}
		rule["outbound"] = directTag
	}
	return rules
}

func isIndependentRouteTarget(tag string) bool {
	switch tag {
	case directTag, "reject", "block", corpEndpointTag, openvpnprofile.EndpointTag, corpendpoint.PublicAuthOutboundTag:
		return true
	default:
		return false
	}
}

func loadRulePlan(cfg *appconfig.Config) (profile.RulePlan, error) {
	content, err := cfg.ReadRulePlan(profile.MaxRulePlanBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return profile.RulePlan{Version: profile.RulePlanVersion}, nil
		}
		return profile.RulePlan{}, err
	}
	return profile.ParseRulePlan(content)
}

func corporateDomainScope(ruleGroups ...[]any) (exactDomains, domainSuffixes []string) {
	return domainScopeForOutbound(corpEndpointTag, ruleGroups...)
}

func domainScopeForOutbound(outbound string, ruleGroups ...[]any) (exactDomains, domainSuffixes []string) {
	exactSeen := make(map[string]struct{})
	suffixSeen := make(map[string]struct{})
	appendUnique := func(target *[]string, seen map[string]struct{}, raw string) {
		domain := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*."), ".")
		domain = strings.TrimSuffix(domain, ".")
		if domain == "" {
			return
		}
		if _, exists := seen[domain]; exists {
			return
		}
		seen[domain] = struct{}{}
		*target = append(*target, domain)
	}
	for _, rules := range ruleGroups {
		for _, raw := range rules {
			rule, ok := raw.(map[string]any)
			if !ok || rule["outbound"] != outbound {
				continue
			}
			for _, domain := range stringValues(rule["domain"]) {
				appendUnique(&exactDomains, exactSeen, domain)
			}
			for _, domain := range stringValues(rule["domain_suffix"]) {
				appendUnique(&domainSuffixes, suffixSeen, domain)
			}
		}
	}
	return exactDomains, domainSuffixes
}

func stringValues(value any) []string {
	switch values := value.(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, value := range values {
			if text, ok := value.(string); ok {
				result = append(result, text)
			}
		}
		return result
	case string:
		return []string{values}
	default:
		return nil
	}
}

func enterpriseSplitRoutes(routes []string) []string {
	filtered := make([]string, 0, len(routes))
	for _, raw := range routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if corpendpoint.IsNonPublicSplitPrefix(prefix) {
			filtered = append(filtered, prefix.String())
		}
	}
	return filtered
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
