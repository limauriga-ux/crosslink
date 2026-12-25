package corpendpoint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

const (
	// autoAcceptConcurrent bounds how many pushed suffixes resolve at once. The
	// whole pass is best-effort evidence gathering, never a connect-time gate.
	autoAcceptConcurrent = 8
	// autoAcceptLookupTimeout is per name, so one dead name cannot stall the pass.
	autoAcceptLookupTimeout = 2 * time.Second
)

// DomainReason explains why a server-pushed suffix was or was not claimed.
type DomainReason string

const (
	DomainReasonRule          DomainReason = "rule"
	DomainReasonOrg           DomainReason = "org"
	DomainReasonPrivateAnswer DomainReason = "private-answer"
	DomainReasonPublicAnswer  DomainReason = "public-answer"
	DomainReasonNoAnswer      DomainReason = "no-answer"
)

// DomainVerdict is one classification decision the GUI surfaces verbatim, so a
// colleague can tell why a pushed suffix did or did not enter the tunnel.
type DomainVerdict struct {
	Domain string       `json:"domain"`
	Reason DomainReason `json:"reason"`
	// PublicAnswer marks a claimed suffix whose corporate DNS answer is a
	// publicly routable address. Rule- and org-derived claims can hit this:
	// they stay claimed, because an explicit rule is the user's decision, but
	// the address is not inside the enterprise split, so traffic that fails
	// closed there reads as "the domain stopped loading".
	PublicAnswer bool `json:"public_answer,omitempty"`
}

// AutoAcceptResult is the complete outcome of one classification pass.
type AutoAcceptResult struct {
	Accepted []DomainVerdict
	Rejected []DomainVerdict
	// Swallowed is the diagnostic counterpart of Accepted: suffixes that
	// entered the enterprise link while their real address is on the public
	// internet. Each entry is a DIRECT rule someone needs to write.
	Swallowed []DomainVerdict
}

// Resolver answers A records for one name through the corporate tunnel. It is
// a seam so classification is testable without a live WireGuard device.
type Resolver func(ctx context.Context, name string) ([]netip.Addr, error)

// DomainScope is the explicit CORP ownership the user declared in the rule
// file. Pushed suffixes already inside it need no further evidence.
type DomainScope struct {
	ExactDomains   map[string]struct{}
	DomainSuffixes []string
}

func (s DomainScope) match(domain string) bool {
	if _, exists := s.ExactDomains[domain]; exists {
		return true
	}
	return matchesAnySuffix(domain, s.DomainSuffixes)
}

// ClassifyPushedDomains decides which server-pushed suffixes may enter the
// enterprise tunnel. It exists because CorpLink pushes the whole
// vpn_dns_domain_split list, which mixes real intranet names with public SaaS
// and shared-CDN names that must never be claimed (see 52089f0).
//
// Trust ladder, strongest first:
//  1. a suffix the user already rules to CORP            -> accept (rule)
//  2. a suffix under the derived organization family     -> accept (org)
//  3. a suffix whose corporate-DNS answer is non-public  -> accept (private-answer)
//  4. everything else, including failures                -> reject
//
// Every rejection is recorded with its reason, and a failed lookup never
// widens the accepted set: a dead corporate resolver fails closed.
func ClassifyPushedDomains(
	ctx context.Context,
	pushed []string,
	scope DomainScope,
	orgSuffixes []string,
	resolve Resolver,
) AutoAcceptResult {
	return ClassifyPushedDomainsWithEvidence(ctx, pushed, scope, orgSuffixes, resolve, nil)
}

// ClassifyPushedDomainsWithEvidence is ClassifyPushedDomains plus the previous
// pass's claimed-domain evidence. A cancelled pass asks nothing, so reusing the
// last answer keeps a refresh from silently clearing a real public-answer
// warning that still holds.
func ClassifyPushedDomainsWithEvidence(
	ctx context.Context,
	pushed []string,
	scope DomainScope,
	orgSuffixes []string,
	resolve Resolver,
	previous map[string]bool,
) AutoAcceptResult {
	candidates := make([]string, 0, len(pushed))
	seen := make(map[string]struct{}, len(pushed))
	for _, raw := range pushed {
		domain := canonicalDomain(raw)
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		if isPublicSuffixDomain(domain) {
			continue
		}
		candidates = append(candidates, domain)
	}

	verdicts := make([]DomainVerdict, len(candidates))
	pending := make([]int, 0, len(candidates))
	claimed := make([]int, 0, len(candidates))
	for index, domain := range candidates {
		switch {
		case scope.match(domain):
			verdicts[index] = DomainVerdict{Domain: domain, Reason: DomainReasonRule}
		case matchesAnySuffix(domain, orgSuffixes):
			verdicts[index] = DomainVerdict{Domain: domain, Reason: DomainReasonOrg}
		default:
			pending = append(pending, index)
			continue
		}
		// A claimed suffix still needs its answer inspected: a rule or an org
		// family can pull in a name whose real address is on the public
		// internet, which then fails closed inside the enterprise split.
		claimed = append(claimed, index)
	}

	if resolve != nil && (len(pending) > 0 || len(claimed) > 0) {
		var wg sync.WaitGroup
		slots := make(chan struct{}, autoAcceptConcurrent)
		lookup := func(index int, claimedAlready bool) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				// A claimed name keeps its last evidence: the probe never ran,
				// so dropping the flag would erase a warning that still holds.
				if claimedAlready {
					verdict := verdicts[index]
					verdict.PublicAnswer = previous[candidates[index]]
					verdicts[index] = verdict
				}
				return
			}
			if claimedAlready {
				// A claimed name keeps its reason; only the evidence is added.
				verdict := verdicts[index]
				verdict.PublicAnswer, _ = resolvesPublic(ctx, candidates[index], resolve, previous)
				verdicts[index] = verdict
				return
			}
			verdicts[index] = classifyByAnswer(ctx, candidates[index], resolve)
		}
		for _, index := range pending {
			wg.Add(1)
			go lookup(index, false)
		}
		for _, index := range claimed {
			wg.Add(1)
			go lookup(index, true)
		}
		wg.Wait()
	}

	result := AutoAcceptResult{}
	for _, verdict := range verdicts {
		switch verdict.Reason {
		case "":
			// The pass was cancelled before this name resolved. Staying out of
			// both lists keeps a cancelled refresh from narrowing or widening
			// policy; the caller keeps whatever it published before.
			continue
		case DomainReasonRule, DomainReasonOrg, DomainReasonPrivateAnswer:
			result.Accepted = append(result.Accepted, verdict)
			if verdict.PublicAnswer {
				result.Swallowed = append(result.Swallowed, verdict)
			}
		default:
			result.Rejected = append(result.Rejected, verdict)
		}
	}
	sort.Slice(result.Accepted, func(left, right int) bool {
		return result.Accepted[left].Domain < result.Accepted[right].Domain
	})
	sort.Slice(result.Rejected, func(left, right int) bool {
		return result.Rejected[left].Domain < result.Rejected[right].Domain
	})
	sort.Slice(result.Swallowed, func(left, right int) bool {
		return result.Swallowed[left].Domain < result.Swallowed[right].Domain
	})
	return result
}

func classifyByAnswer(ctx context.Context, domain string, resolve Resolver) DomainVerdict {
	// A cancelled pass is not a rejection: the name was never asked. Reporting
	// it as no-answer would let a refresh silently drop an existing claim.
	if ctx.Err() != nil {
		return DomainVerdict{}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, autoAcceptLookupTimeout)
	defer cancel()
	addresses, err := resolve(lookupCtx, domain)
	if err != nil || len(addresses) == 0 {
		return DomainVerdict{Domain: domain, Reason: DomainReasonNoAnswer}
	}
	for _, address := range addresses {
		if !address.IsValid() || !IsNonPublicSplitPrefix(netip.PrefixFrom(address, address.BitLen())) {
			// One public answer means the name is also a public service. Split
			// mode selects corporate traffic by domain suffix only, so claiming
			// it would pull unrelated public traffic into the company link.
			return DomainVerdict{Domain: domain, Reason: DomainReasonPublicAnswer}
		}
	}
	return DomainVerdict{Domain: domain, Reason: DomainReasonPrivateAnswer}
}

// resolvesPublic reports whether any answer for a claimed suffix is publicly
// routable. The claim is still honoured, but the caller records the evidence so
// the operator sees which domain now depends on the enterprise link for an
// address the enterprise link does not carry.
// answered reports whether the pass actually asked: a cancelled pass must not
// be read as "this name has no public answer".
func resolvesPublic(ctx context.Context, domain string, resolve Resolver, previous map[string]bool) (public, answered bool) {
	if ctx.Err() != nil {
		return previous[domain], false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, autoAcceptLookupTimeout)
	defer cancel()
	addresses, err := resolve(lookupCtx, domain)
	if err != nil {
		if ctx.Err() != nil {
			return previous[domain], false
		}
		return false, true
	}
	for _, address := range addresses {
		if !address.IsValid() || !IsNonPublicSplitPrefix(netip.PrefixFrom(address, address.BitLen())) {
			return true, true
		}
	}
	return false, true
}

// autoAcceptSnapshot is the published result of the last completed pass. It is
// stamped with the tunnel generation so evidence never outlives the link that
// produced it.
type autoAcceptSnapshot struct {
	generation uint64
	domains    []string
	accepted   []DomainVerdict
	rejected   []DomainVerdict
	swallowed  []DomainVerdict
}

// PublishAutoAccepted records one classification pass for the given tunnel.
// Evidence classified against an older tunnel is dropped instead of published.
// It reports whether the accepted set changed, so the caller can avoid
// rewriting identical resolver files and flushing the DNS cache for nothing.
func (r *Runtime) PublishAutoAccepted(generation uint64, result AutoAcceptResult) bool {
	domains := make([]string, 0, len(result.Accepted))
	for _, verdict := range result.Accepted {
		if verdict.Reason == DomainReasonRule {
			// Already owned by the explicit CORP scope; listing it here would
			// make the published set disagree with the user's rule file.
			continue
		}
		domains = append(domains, verdict.Domain)
	}
	slices.Sort(domains)
	domains = slices.Compact(domains)

	// Evidence belongs to exactly one tunnel generation. A pass started before
	// the newest attach describes a DNS that is already gone, and Deactivate
	// bumps the generation, so a pass that lands after teardown is dropped too.
	if generation != r.tunnelGeneration.Load() {
		return false
	}
	current := r.autoAccept.Load()
	sameGeneration := current != nil && current.generation == generation
	r.autoAccept.Store(&autoAcceptSnapshot{
		generation: generation,
		domains:    domains,
		accepted:   slices.Clone(result.Accepted),
		rejected:   slices.Clone(result.Rejected),
		swallowed:  slices.Clone(result.Swallowed),
	})
	if sameGeneration && domainsEqual(current.domains, domains) {
		// Same claims, fresh verdicts: refresh the display without churning the
		// DNS cache environment.
		return false
	}
	r.routeEpoch.Add(1)
	return true
}

// AutoAcceptedDomains returns the suffixes the last pass claimed on top of the
// explicit CORP scope. Sorted, so callers can compare without allocation.
func (r *Runtime) AutoAcceptedDomains() []string {
	snapshot := r.autoAccept.Load()
	if snapshot == nil || snapshot.generation != r.tunnelGeneration.Load() {
		return nil
	}
	return append([]string(nil), snapshot.domains...)
}

// AutoAcceptVerdicts returns both columns of the last pass for display.
func (r *Runtime) AutoAcceptVerdicts() (accepted, rejected []DomainVerdict) {
	snapshot := r.autoAccept.Load()
	if snapshot == nil || snapshot.generation != r.tunnelGeneration.Load() {
		return nil, nil
	}
	return slices.Clone(snapshot.accepted), slices.Clone(snapshot.rejected)
}

// SwallowedDomains returns claimed suffixes whose corporate DNS answer is a
// public address. They stay claimed by design (a rule or the company family
// asked for them), but the enterprise link cannot carry that address, so this
// is the list an operator turns into DIRECT rules.
func (r *Runtime) SwallowedDomains() []DomainVerdict {
	snapshot := r.autoAccept.Load()
	if snapshot == nil || snapshot.generation != r.tunnelGeneration.Load() {
		return nil
	}
	return slices.Clone(snapshot.swallowed)
}

// PublicAnswerEvidence returns the public-answer flag of every claimed suffix
// in the live snapshot, keyed by domain. A pass that is cancelled before it can
// ask reuses this instead of reporting "no public answer" for names it never
// queried.
func (r *Runtime) PublicAnswerEvidence() map[string]bool {
	snapshot := r.autoAccept.Load()
	if snapshot == nil || snapshot.generation != r.tunnelGeneration.Load() {
		return nil
	}
	evidence := make(map[string]bool, len(snapshot.accepted))
	for _, verdict := range snapshot.accepted {
		evidence[verdict.Domain] = verdict.PublicAnswer
	}
	return evidence
}

// invalidateAutoAccepted releases evidence that no longer describes a live
// tunnel. The route snapshot deliberately survives a disconnect; auto-accepted
// domains must not, because the corporate DNS that justified them is gone.
func (r *Runtime) invalidateAutoAccepted() {
	r.tunnelGeneration.Add(1)
	r.autoAccept.Store(nil)
}

// ReleaseAutoAccepted drops evidence whose justification changed, keeping the
// tunnel generation: a profile update releases claims, it does not replace the
// tunnel, so the next pass republishes under the same generation.
func (r *Runtime) ReleaseAutoAccepted() {
	r.autoAccept.Store(nil)
	r.routeEpoch.Add(1)
}

func (r *Runtime) matchAutoAccepted(domain string) bool {
	if domain == "" {
		return false
	}
	snapshot := r.autoAccept.Load()
	if snapshot == nil || snapshot.generation != r.tunnelGeneration.Load() {
		return false
	}
	return matchesAnySuffix(domain, snapshot.domains)
}

func matchesAnySuffix(domain string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func domainsEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// isPublicSuffixDomain reports whether domain is itself an ICANN public
// suffix, which is never claimable: "com" owns no enterprise traffic.
func isPublicSuffixDomain(domain string) bool {
	suffix, icann := publicsuffix.PublicSuffix(domain)
	return icann && suffix == domain
}

// TunnelResolver answers A records over the corporate WireGuard netstack, the
// same path exchangeCorporate uses, so classification never touches a physical
// interface and never leaks a query outside the tunnel.
func TunnelResolver(runtime *Runtime) Resolver {
	return func(ctx context.Context, name string) ([]netip.Addr, error) {
		servers := runtime.DNSServers()
		if len(servers) == 0 {
			return nil, ErrUnavailable
		}
		lease, err := runtime.Acquire()
		if err != nil {
			return nil, err
		}
		defer lease.Release()

		query := new(mdns.Msg)
		query.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
		var lastErr error
		for _, server := range servers {
			conn, dialErr := lease.Device().Net().DialContext(ctx, "tcp", net.JoinHostPort(server.String(), "53"))
			if dialErr != nil {
				lastErr = dialErr
				continue
			}
			response, _, exchangeErr := exchangeDNS(ctx, "tcp", conn, query)
			if exchangeErr != nil {
				lastErr = exchangeErr
				continue
			}
			if addresses := aRecordAddresses(response); len(addresses) > 0 {
				return addresses, nil
			}
			return nil, errors.New("no A records")
		}
		if lastErr == nil {
			lastErr = ErrUnavailable
		}
		return nil, lastErr
	}
}

func aRecordAddresses(response *mdns.Msg) []netip.Addr {
	if response == nil {
		return nil
	}
	addresses := make([]netip.Addr, 0, len(response.Answer))
	for _, answer := range response.Answer {
		record, ok := answer.(*mdns.A)
		if !ok {
			continue
		}
		if address, ok := netip.AddrFromSlice(record.A); ok {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses
}

// OrganizationSuffixes derives the organization family from material the user
// already has: the managed OpenVPN profile's split-DNS domains and remote
// hostnames. CorpLink node addresses are bare IPs, so they contribute nothing.
// Each domain contributes its registrable parent, which keeps every sibling
// service under one company without listing each one by hand.
func OrganizationSuffixes(openVPNDomains, openVPNRemotes []string) []string {
	suffixes := make([]string, 0, len(openVPNDomains)+len(openVPNRemotes))
	appendDomain := func(raw string) {
		domain := canonicalDomain(raw)
		if domain == "" || isPublicSuffixDomain(domain) {
			return
		}
		// Every name contributes its registrable parent, so siblings such as
		// t-org.example and org.example collapse into one company family instead
		// of needing one rule per service.
		if registrable, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
			domain = registrable
		}
		suffixes = append(suffixes, domain)
	}
	for _, domain := range openVPNDomains {
		appendDomain(domain)
	}
	for _, remote := range openVPNRemotes {
		// Remotes are host:port or a bare IP. Only hostnames identify an
		// organization; an IP literal must not widen anything.
		host := remote
		if parsedHost, _, err := net.SplitHostPort(remote); err == nil {
			host = parsedHost
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		appendDomain(host)
	}
	return uniqueDomains(suffixes)
}

func uniqueDomains(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	output := make([]string, 0, len(input))
	for _, domain := range input {
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		output = append(output, domain)
	}
	return output
}
