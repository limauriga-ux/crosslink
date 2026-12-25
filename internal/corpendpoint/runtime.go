package corpendpoint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/limauriga-ux/crosslink/internal/wgdevice"
	"go4.org/netipx"
)

var ErrUnavailable = errors.New("corporate tunnel is unavailable")

const retiredGenerationGrace = 5 * time.Minute

type RoutePolicyStats struct {
	EffectiveRoutes       int
	EffectiveDomains      int
	IgnoredPublicRoutes   int
	IgnoredPublicSuffixes int
}

type routeSnapshot struct {
	fullTunnel     bool
	prefixes       *netipx.IPSet
	exactDomains   map[string]struct{}
	domainSuffixes []string
	dnsServers     []netip.Addr
	stats          RoutePolicyStats
	dnsEnvironment string
}

type publicAuthSnapshot struct {
	domain         string
	address        netip.Addr
	deadline       int64
	dnsEnvironment string
}

// openVPNClaimSnapshot holds the explicit OpenVPN profile's static routes and
// split-DNS domains. CorpLink's server-pushed claims must never shadow them:
// when both tunnels claim the same company segment, the user-imported OpenVPN
// profile is the explicit policy and wins.
type openVPNClaimSnapshot struct {
	prefixes *netipx.IPSet
	domains  []string
}

type corporateDomainScopeSnapshot struct {
	exactDomains   map[string]struct{}
	domainSuffixes []string
}

func (s *corporateDomainScopeSnapshot) match(domain string) bool {
	if s == nil {
		return false
	}
	if _, exists := s.exactDomains[domain]; exists {
		return true
	}
	for _, suffix := range s.domainSuffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

type generation struct {
	device    *wgdevice.Device
	refs      atomic.Int64
	retired   atomic.Bool
	closeOnce sync.Once
}

func (g *generation) acquire() bool {
	if g == nil || g.retired.Load() {
		return false
	}
	g.refs.Add(1)
	if g.retired.Load() {
		g.release()
		return false
	}
	return true
}

func (g *generation) release() {
	if g.refs.Add(-1) == 0 && g.retired.Load() {
		g.close()
	}
}

func (g *generation) retire() {
	if g == nil || !g.retired.CompareAndSwap(false, true) {
		return
	}
	if g.refs.Load() == 0 {
		g.close()
		return
	}
	time.AfterFunc(retiredGenerationGrace, g.close)
}

func (g *generation) close() {
	g.closeOnce.Do(func() {
		if g.device != nil {
			g.device.Close()
		}
	})
}

// Lease pins one WireGuard generation while a dial or DNS exchange is being
// established. Long-lived connections transfer the release callback to their
// connection wrapper, so a make-before-break replacement cannot close their
// userspace netstack underneath them.
type Lease struct {
	generation *generation
	released   atomic.Bool
}

func (l *Lease) Device() *wgdevice.Device {
	if l == nil || l.generation == nil {
		return nil
	}
	return l.generation.device
}

func (l *Lease) Release() {
	if l == nil || l.generation == nil || !l.released.CompareAndSwap(false, true) {
		return
	}
	l.generation.release()
}

// Runtime owns the active CorpLink WireGuard generation and a separate route
// snapshot. Routes deliberately survive a tunnel outage: known corporate names
// continue to select the corporate endpoint and fail closed instead of leaking
// to DIRECT or a public proxy.
type Runtime struct {
	current              atomic.Pointer[generation]
	routes               atomic.Pointer[routeSnapshot]
	publicAuth           atomic.Pointer[publicAuthSnapshot]
	openVPNClaims        atomic.Pointer[openVPNClaimSnapshot]
	corporateDomainScope atomic.Pointer[corporateDomainScopeSnapshot]
	directDomainScope    atomic.Pointer[corporateDomainScopeSnapshot]
	// autoAccept holds server-pushed suffixes that a completed classification
	// pass proved safe. It is separate from routes because it arrives later and
	// must never race a route snapshot publication. See domain_auto.go.
	autoAccept    atomic.Pointer[autoAcceptSnapshot]
	routePolicyMu sync.Mutex
	authPolicyMu  sync.Mutex
	localDNSMu    sync.RWMutex
	localDNS      LocalDNSResolver
	routeEpoch    atomic.Uint64
	// tunnelGeneration advances only when a corporate data plane is adopted or
	// torn down. Auto-accept evidence is keyed to it, so a reconnect cannot
	// inherit domains justified by a previous tunnel's DNS.
	tunnelGeneration atomic.Uint64
	lastSuccess      atomic.Int64
}

// SetLocalDNSResolver installs the physical-network resolver used only after
// a public/domestic DNS negative answer. It may be replaced when the core is
// restarted with a different configured interface.
func (r *Runtime) SetLocalDNSResolver(resolver LocalDNSResolver) {
	r.localDNSMu.Lock()
	r.localDNS = resolver
	r.localDNSMu.Unlock()
}

func (r *Runtime) LocalDNSResolver() LocalDNSResolver {
	r.localDNSMu.RLock()
	defer r.localDNSMu.RUnlock()
	return r.localDNS
}

func NewRuntime() *Runtime {
	r := &Runtime{}
	r.routes.Store(&routeSnapshot{prefixes: emptyIPSet(), dnsEnvironment: "0"})
	r.publicAuth.Store(&publicAuthSnapshot{dnsEnvironment: "0"})
	// Generations start at one so zero always means "no tunnel has attached",
	// which a classification pass can never claim evidence against.
	r.tunnelGeneration.Store(1)
	return r
}

func emptyIPSet() *netipx.IPSet {
	var builder netipx.IPSetBuilder
	set, _ := builder.IPSet()
	return set
}

func (r *Runtime) Acquire() (*Lease, error) {
	for {
		current := r.current.Load()
		if current == nil {
			return nil, ErrUnavailable
		}
		if current.acquire() {
			return &Lease{generation: current}, nil
		}
	}
}

// Adopt atomically publishes a fully initialized userspace WireGuard device.
// Existing flows may finish on the old generation; new flows use next.
func (r *Runtime) Adopt(next *wgdevice.Device, routes, domains []string, dnsServers []netip.Addr, fullTunnel bool) {
	// Advancing the generation before publishing the new route snapshot makes
	// every classification pass started for the previous tunnel stale: its
	// evidence describes a DNS server this device never had.
	r.invalidateAutoAccepted()
	r.UpdateRoutes(routes, domains, dnsServers, fullTunnel)
	old := r.current.Swap(&generation{device: next})
	old.retire()
}

// Deactivate removes the active data plane but retains the last route snapshot
// to preserve fail-closed classification during reconnect or logout.
// Auto-accepted pushed domains are released instead: their evidence came from
// the corporate DNS that just went away, and a stale claim would keep pointing
// ordinary public traffic at a dead tunnel.
func (r *Runtime) Deactivate() {
	old := r.current.Swap(nil)
	old.retire()
	r.invalidateAutoAccepted()
}

func (r *Runtime) Close() {
	r.Deactivate()
}

// SetDirectDomainScope records explicit DIRECT exact domains that outrank
// broader corporate claims for both routing and DNS. Domain-suffix DIRECT
// rules are intentionally excluded: a broad local suffix must not carve an
// entire corporate suffix or a large subset out of the enterprise scope.
// Public suffixes are never treated as overrides either.
func (r *Runtime) SetDirectDomainScope(exactDomains []string) {
	scope := &corporateDomainScopeSnapshot{exactDomains: make(map[string]struct{})}
	for _, raw := range exactDomains {
		domain := canonicalDomain(raw)
		if domain == "" || isPublicSuffixDomain(domain) {
			continue
		}
		scope.exactDomains[domain] = struct{}{}
	}
	r.routePolicyMu.Lock()
	defer r.routePolicyMu.Unlock()
	if current := r.routes.Load(); current != nil {
		r.routes.Store(&routeSnapshot{
			fullTunnel:     current.fullTunnel,
			prefixes:       current.prefixes,
			exactDomains:   cloneDomainSet(current.exactDomains),
			domainSuffixes: append([]string(nil), current.domainSuffixes...),
			dnsServers:     append([]netip.Addr(nil), current.dnsServers...),
			stats:          current.stats,
			dnsEnvironment: strconv.FormatUint(r.routeEpoch.Add(1), 10),
		})
	}
	r.directDomainScope.Store(scope)
}

func (r *Runtime) matchDirectDomain(domain string) bool {
	return r.directDomainScope.Load().match(canonicalDomain(domain))
}

// SetCorporateDomainScope limits CorpLink's server-pushed domain claims to
// explicit CORP rules from the user's Profile and local rule plan. A non-nil
// empty scope disables domain claims while preserving private split routes.
func (r *Runtime) SetCorporateDomainScope(exactDomains, domainSuffixes []string) {
	scope := &corporateDomainScopeSnapshot{exactDomains: make(map[string]struct{})}
	for _, raw := range exactDomains {
		domain := canonicalDomain(raw)
		if domain == "" {
			continue
		}
		if isPublicSuffixDomain(domain) {
			continue
		}
		scope.exactDomains[domain] = struct{}{}
	}
	seenSuffixes := make(map[string]struct{})
	for _, raw := range domainSuffixes {
		domain := canonicalDomain(raw)
		if domain == "" {
			continue
		}
		if isPublicSuffixDomain(domain) {
			continue
		}
		if _, exists := seenSuffixes[domain]; exists {
			continue
		}
		seenSuffixes[domain] = struct{}{}
		scope.domainSuffixes = append(scope.domainSuffixes, domain)
	}
	r.routePolicyMu.Lock()
	defer r.routePolicyMu.Unlock()
	if current := r.routes.Load(); current != nil {
		stats := current.stats
		stats.EffectiveDomains = len(scope.exactDomains) + len(scope.domainSuffixes)
		r.routes.Store(&routeSnapshot{
			fullTunnel:     current.fullTunnel,
			prefixes:       current.prefixes,
			exactDomains:   cloneDomainSet(scope.exactDomains),
			domainSuffixes: append([]string(nil), scope.domainSuffixes...),
			dnsServers:     append([]netip.Addr(nil), current.dnsServers...),
			stats:          stats,
			dnsEnvironment: strconv.FormatUint(r.routeEpoch.Add(1), 10),
		})
	}
	r.corporateDomainScope.Store(scope)
}

// CorporateDomainScope returns the explicit CORP ownership normalised the same
// way SetCorporateDomainScope stores it, so a classification pass applies the
// user's rule file exactly as routing does.
func (r *Runtime) CorporateDomainScope() DomainScope {
	scope := r.corporateDomainScope.Load()
	if scope == nil {
		return DomainScope{ExactDomains: map[string]struct{}{}}
	}
	exact := make(map[string]struct{}, len(scope.exactDomains))
	for domain := range scope.exactDomains {
		exact[domain] = struct{}{}
	}
	return DomainScope{
		ExactDomains:   exact,
		DomainSuffixes: append([]string(nil), scope.domainSuffixes...),
	}
}

// TunnelGeneration returns the current corporate data-plane generation. A
// classification pass records the value it started with so its result is
// dropped if the tunnel was replaced or torn down in the meantime.
func (r *Runtime) TunnelGeneration() uint64 {
	return r.tunnelGeneration.Load()
}

func (r *Runtime) UpdateRoutes(routes, domains []string, dnsServers []netip.Addr, fullTunnel bool) {
	r.routePolicyMu.Lock()
	defer r.routePolicyMu.Unlock()
	dnsEnvironment := strconv.FormatUint(r.routeEpoch.Add(1), 10)
	var builder netipx.IPSetBuilder
	stats := RoutePolicyStats{}
	for _, raw := range routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		// CorpLink often resolves protected SaaS domains into public CDN IPs
		// and returns those shared addresses as split routes. Routing by those
		// addresses captures unrelated tenants (for example IP check sites on
		// the same Cloudflare edge). In split mode, public corporate services
		// are selected by their domain suffix; only non-public network ranges
		// are safe as address rules. Full-tunnel mode still matches everything.
		if !fullTunnel && !IsNonPublicSplitPrefix(prefix) {
			stats.IgnoredPublicRoutes++
			continue
		}
		builder.AddPrefix(prefix)
		stats.EffectiveRoutes++
	}
	for _, address := range dnsServers {
		if address.IsValid() {
			builder.AddPrefix(netip.PrefixFrom(address, address.BitLen()))
		}
	}
	prefixes, err := builder.IPSet()
	if err != nil {
		prefixes = emptyIPSet()
	}

	exactDomains := make(map[string]struct{})
	domainSuffixes := make([]string, 0, len(domains))
	scope := r.corporateDomainScope.Load()
	if scope == nil {
		seen := make(map[string]struct{}, len(domains))
		for _, raw := range domains {
			domain := canonicalDomain(raw)
			if domain == "" {
				continue
			}
			if isPublicSuffixDomain(domain) {
				stats.IgnoredPublicSuffixes++
				continue
			}
			if _, exists := seen[domain]; exists {
				continue
			}
			seen[domain] = struct{}{}
			domainSuffixes = append(domainSuffixes, domain)
		}
	} else {
		for domain := range scope.exactDomains {
			exactDomains[domain] = struct{}{}
		}
		domainSuffixes = append(domainSuffixes, scope.domainSuffixes...)
		for _, raw := range domains {
			domain := canonicalDomain(raw)
			if domain == "" {
				continue
			}
			if isPublicSuffixDomain(domain) || !scope.match(domain) {
				stats.IgnoredPublicSuffixes++
			}
		}
	}
	stats.EffectiveDomains = len(exactDomains) + len(domainSuffixes)
	r.routes.Store(&routeSnapshot{
		fullTunnel:     fullTunnel,
		prefixes:       prefixes,
		exactDomains:   exactDomains,
		domainSuffixes: domainSuffixes,
		dnsServers:     append([]netip.Addr(nil), dnsServers...),
		stats:          stats,
		dnsEnvironment: dnsEnvironment,
	})
}

func cloneDomainSet(source map[string]struct{}) map[string]struct{} {
	cloned := make(map[string]struct{}, len(source))
	for domain := range source {
		cloned[domain] = struct{}{}
	}
	return cloned
}

// DNSEnvironment changes whenever corporate routes or the transient public
// authentication scope changes. Expiry changes the cache key without relying
// on a UI/status poll, so a post-challenge query cannot reuse a public answer.
func (r *Runtime) DNSEnvironment() []string {
	routeSnapshot := r.routes.Load()
	authSnapshot := r.publicAuth.Load()
	if routeSnapshot == nil || authSnapshot == nil {
		return nil
	}
	authEnvironment := authSnapshot.dnsEnvironment
	if authSnapshot.expired(time.Now().Unix()) {
		authEnvironment += ":expired"
	}
	return []string{routeSnapshot.dnsEnvironment, authEnvironment}
}

// SetPublicAuthScope atomically replaces the one managed domain suffix or
// exact remote IP that browser HTTPS traffic may route through the public
// outbound while an OpenVPN OAuth challenge is live. An empty scope clears it.
func (r *Runtime) SetPublicAuthScope(scope string, deadline int64) bool {
	r.authPolicyMu.Lock()
	defer r.authPolicyMu.Unlock()

	rawScope := strings.Trim(strings.TrimSpace(scope), "[]")
	address, addressErr := netip.ParseAddr(rawScope)
	domain := ""
	if addressErr == nil && address.IsValid() {
		address = address.Unmap()
	} else {
		address = netip.Addr{}
		domain = canonicalDomain(rawScope)
	}
	if domain == "" && !address.IsValid() {
		deadline = 0
	}
	current := r.publicAuth.Load()
	if current != nil && current.domain == domain && current.address == address && current.deadline == deadline {
		return false
	}
	r.publicAuth.Store(&publicAuthSnapshot{
		domain:         domain,
		address:        address,
		deadline:       deadline,
		dnsEnvironment: strconv.FormatUint(r.routeEpoch.Add(1), 10),
	})
	return true
}

// ExtendPublicAuthDeadline keeps an already armed scope usable while the
// OpenVPN server rotates an expired browser challenge. It never broadens the
// scope, revives a cleared scope, or shortens a non-expiring/later deadline.
func (r *Runtime) ExtendPublicAuthDeadline(deadline int64) bool {
	if deadline <= 0 {
		return false
	}
	r.authPolicyMu.Lock()
	defer r.authPolicyMu.Unlock()

	current := r.publicAuth.Load()
	if current == nil || current.deadline == 0 || current.deadline >= deadline || current.domain == "" && !current.address.IsValid() {
		return false
	}
	r.publicAuth.Store(&publicAuthSnapshot{
		domain:         current.domain,
		address:        current.address,
		deadline:       deadline,
		dnsEnvironment: current.dnsEnvironment,
	})
	return true
}

func (s *publicAuthSnapshot) expired(now int64) bool {
	return s != nil && s.deadline > 0 && now >= s.deadline
}

func (r *Runtime) MatchPublicAuthDomain(domain string) bool {
	snapshot := r.publicAuth.Load()
	if snapshot == nil || snapshot.expired(time.Now().Unix()) || snapshot.domain == "" {
		return false
	}
	domain = canonicalDomain(domain)
	return domain == snapshot.domain || strings.HasSuffix(domain, "."+snapshot.domain)
}

func (r *Runtime) MatchPublicAuthAddress(address netip.Addr) bool {
	snapshot := r.publicAuth.Load()
	return snapshot != nil && !snapshot.expired(time.Now().Unix()) && snapshot.address.IsValid() && address.IsValid() && snapshot.address == address.Unmap()
}

func (r *Runtime) PolicyStats() RoutePolicyStats {
	snapshot := r.routes.Load()
	if snapshot == nil {
		return RoutePolicyStats{}
	}
	return snapshot.stats
}

var nonPublicSplitPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// IsNonPublicSplitPrefix reports whether a route is safe for an enterprise
// split tunnel without capturing globally routable public addresses.
func IsNonPublicSplitPrefix(prefix netip.Prefix) bool {
	for _, allowed := range nonPublicSplitPrefixes {
		if allowed.Addr().BitLen() == prefix.Addr().BitLen() &&
			prefix.Bits() >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// SetOpenVPNClaims publishes the explicit OpenVPN profile claims that the
// CorpLink endpoint must yield to. An empty claim set restores full CorpLink
// ownership. Claims follow the profile's configured state, matching the
// lifetime of the static OpenVPN route rules in the compiled core.
func (r *Runtime) SetOpenVPNClaims(routes, domains []string) {
	if len(routes) == 0 && len(domains) == 0 {
		r.openVPNClaims.Store(nil)
		return
	}
	var builder netipx.IPSetBuilder
	for _, raw := range routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if !IsNonPublicSplitPrefix(prefix) {
			continue
		}
		builder.AddPrefix(prefix)
	}
	prefixes, err := builder.IPSet()
	if err != nil {
		prefixes = emptyIPSet()
	}
	canonical := make([]string, 0, len(domains))
	for _, raw := range domains {
		if domain := canonicalDomain(raw); domain != "" {
			canonical = append(canonical, domain)
		}
	}
	slices.Sort(canonical)
	canonical = slices.Compact(canonical)
	r.openVPNClaims.Store(&openVPNClaimSnapshot{prefixes: prefixes, domains: canonical})
}

func (r *Runtime) openVPNClaimsDomain(domain string) bool {
	snapshot := r.openVPNClaims.Load()
	if snapshot == nil {
		return false
	}
	domain = canonicalDomain(domain)
	if domain == "" {
		return false
	}
	for _, suffix := range snapshot.domains {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func (r *Runtime) openVPNClaimsAddress(address netip.Addr) bool {
	snapshot := r.openVPNClaims.Load()
	return snapshot != nil && address.IsValid() && snapshot.prefixes.Contains(address)
}

func (r *Runtime) MatchDomain(domain string) bool {
	if r.openVPNClaimsDomain(domain) || r.matchDirectDomain(domain) {
		return false
	}
	snapshot := r.routes.Load()
	if snapshot == nil {
		return false
	}
	if snapshot.fullTunnel || matchCorporateDomain(snapshot, domain) {
		return true
	}
	return r.matchAutoAccepted(canonicalDomain(domain))
}

// MatchCorporateDomain checks only the bounded enterprise-domain scope used
// for split DNS. Public names always continue to public DNS. Server-pushed
// suffixes enter this scope only after a classification pass accepted them.
func (r *Runtime) MatchCorporateDomain(domain string) bool {
	// An OpenVPN-owned suffix must keep answering through the OpenVPN tunnel
	// even after a classification pass accepted a same-suffix CorpLink claim;
	// MatchDomain applies the same precedence to routing.
	if r.openVPNClaimsDomain(domain) {
		return false
	}
	return r.matchCorporateClaim(domain)
}

// matchCorporateClaim reports whether CorpLink itself claims a name, ignoring
// OpenVPN's higher-precedence ownership. The OpenVPN static-DNS fallback uses
// this to avoid querying CorpLink DNS for names CorpLink never claimed.
func (r *Runtime) matchCorporateClaim(domain string) bool {
	if r.matchDirectDomain(domain) {
		return false
	}
	if matchCorporateDomain(r.routes.Load(), domain) {
		return true
	}
	return r.matchAutoAccepted(canonicalDomain(domain))
}

func matchCorporateDomain(snapshot *routeSnapshot, domain string) bool {
	if snapshot == nil {
		return false
	}
	domain = canonicalDomain(domain)
	if domain == "" {
		return false
	}
	if _, exists := snapshot.exactDomains[domain]; exists {
		return true
	}
	for _, suffix := range snapshot.domainSuffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func (r *Runtime) MatchAddress(address netip.Addr) bool {
	if r.openVPNClaimsAddress(address) {
		return false
	}
	snapshot := r.routes.Load()
	if snapshot == nil || !address.IsValid() {
		return false
	}
	return snapshot.fullTunnel || snapshot.prefixes.Contains(address)
}

func (r *Runtime) DNSServers() []netip.Addr {
	snapshot := r.routes.Load()
	if snapshot == nil {
		return nil
	}
	return append([]netip.Addr(nil), snapshot.dnsServers...)
}

func (r *Runtime) Stats() (wgdevice.Stats, error) {
	lease, err := r.Acquire()
	if err != nil {
		return wgdevice.Stats{}, err
	}
	defer lease.Release()
	return lease.Device().GetStats()
}

func (r *Runtime) TunnelReachable(ctx context.Context) bool {
	lease, err := r.Acquire()
	if err != nil {
		return false
	}
	defer lease.Release()
	return lease.Device().TunnelReachable(ctx)
}

func (r *Runtime) RecordSuccess() {
	r.lastSuccess.Store(time.Now().Unix())
}

func (r *Runtime) LastSuccessUnix() int64 {
	return r.lastSuccess.Load()
}

func canonicalDomain(domain string) string {
	domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	return strings.TrimPrefix(domain, "*.")
}

// leasedConn releases its WireGuard generation when the flow closes.
type leasedConn struct {
	net.Conn
	lease *Lease
	once  sync.Once
}

func (c *leasedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.lease.Release)
	return err
}

// leasedPacketConn is the packet equivalent of leasedConn.
type leasedPacketConn struct {
	net.PacketConn
	lease *Lease
	once  sync.Once
}

func (c *leasedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(c.lease.Release)
	return err
}
