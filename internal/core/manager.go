package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/limauriga-ux/crosslink/internal/daemonipc"
	"github.com/limauriga-ux/crosslink/internal/netroute"
	"github.com/limauriga-ux/crosslink/internal/openvpnprofile"
	"github.com/limauriga-ux/crosslink/internal/wgdevice"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

const (
	probeInterval             = 30 * time.Second
	probeTimeout              = 5 * time.Second
	probeFailureThreshold     = 3
	initialHandshakeGrace     = 60 * time.Second
	handshakeStaleAfter       = 5 * time.Minute
	recentTrafficWindow       = 60 * time.Second
	publicHealthProbeInterval = 60 * time.Second
)

var newCore = box.New

// ConnectConfig contains the dynamic CorpLink configuration returned by the
// selected gateway. sing-box owns system capture; this object configures only
// the corporate endpoint and its dynamic routing preference.
type ConnectConfig struct {
	WG                wgdevice.Config
	SplitRoutes       []string
	DomainSuffixes    []string
	PhysicalIface     string
	ServerIP          string
	FollowSplitRoutes bool
}

type Status struct {
	Connected                     bool
	Reconnecting                  bool
	NodeName                      string
	VpnIP                         string
	DNS                           string
	Protocol                      string
	ConnectedAt                   int64
	MixedAddr                     string
	RouteModeKnown                bool
	FollowSplitRoutes             bool
	CorporateRouteCount           int
	CorporateDomainCount          int
	CorporateIgnoredPublicRoutes  int
	CorporateIgnoredPublicDomains int
	// CorporateSwallowedPublicDomains names claimed suffixes whose answer is a
	// public address. Each one needs a DIRECT rule; see SwallowedDomains.
	CorporateSwallowedPublicDomains []string
}

type ProbeStats struct {
	Cycles              int64
	Failures            int64
	Consecutive         int32
	Threshold           int32
	DNSFlakySkips       int64
	HostStallSkips      int64
	LastCycleUnix       int64
	LastOutcome         string
	TotalCycles         int64
	TotalFailures       int64
	TotalDNSFlakySkips  int64
	TotalHostStallSkips int64
	TrafficVetoes       int64
	TotalTrafficVetoes  int64
	LastTunnelOKUnix    int64
	LastDeadReason      string
	LastDeadAt          int64
}

type probeState struct {
	cycles      atomic.Int64
	failures    atomic.Int64
	consecutive atomic.Int64
	lastAt      atomic.Int64
	lastOutcome atomic.Value
}

// Manager coordinates one embedded sing-box instance and the replaceable
// CorpLink endpoint generation. Public proxy traffic remains alive while the
// corporate endpoint reconnects.
type Manager struct {
	lifecycleMu         sync.Mutex
	mu                  sync.Mutex
	cfg                 *appconfig.Config
	runtime             *corpendpoint.Runtime
	instance            *box.Box
	cancelCore          context.CancelFunc
	coreContext         context.Context
	coreRunning         atomic.Bool
	domesticUpdates     *domesticUpdates // guarded by lifecycleMu
	coreStartError      string           // guarded by lifecycleMu
	publicEgressChecked bool             // guarded by lifecycleMu
	publicEgressError   string           // guarded by lifecycleMu
	publicHealthEpoch   uint64           // guarded by lifecycleMu
	dnsEgressOutbounds  []string         // guarded by lifecycleMu
	// openVPN is guarded by lifecycleMu. Credentials exist only in daemon
	// memory and are never exposed by status or serialized to disk.
	openVPN *openVPNRuntimeConfig

	openVPNChallengeID      string
	openVPNChallengeURL     string
	openVPNChallengeGraceID string

	status              Status
	reconnecting        bool
	lastFollow          bool
	lastValid           bool
	lastRoutes          []string
	lastDomains         []string
	lastDNS             []netip.Addr
	corporateDNSDomains []string
	directDNSDomains    []string
	directDNSServers    []netip.Addr
	// organizationSuffixes is the company's registrable domain family, derived
	// once per tunnel connect from the managed OpenVPN profile. Pushed CorpLink
	// suffixes under it are claimed automatically; see classifyPushedDomains.
	organizationSuffixes []string
	// resolvePushedDomain answers A records through the corporate tunnel. A
	// field, so tests classify without a live WireGuard device; New installs
	// corpendpoint.TunnelResolver so production classification uses the tunnel.
	resolvePushedDomain corpendpoint.Resolver
	// cancelClassify stops the pass in flight when a newer one starts, so a
	// flapping reconnect cannot stack probes against a dead resolver.
	cancelClassify func()
	// onCorporateDNSScopeChanged lets the daemon rewrite split-DNS resolver
	// files after a classification pass adds or drops suffixes. Set once.
	onCorporateDNSScopeChanged func()
	lastRx                     int64
	traffic                    trafficCounters
	probe                      probeState
	proxySelections            map[string]string
	proxyDelays                proxyDelayStore
	probeStop                  chan struct{}
	probeDone                  chan struct{}
	lastDeadAt                 atomic.Int64
	lastDeadWhy                atomic.Value
}

func New(cfg *appconfig.Config) *Manager {
	runtime := corpendpoint.NewRuntime()
	m := &Manager{
		cfg:                 cfg,
		runtime:             runtime,
		proxySelections:     loadProxySelections(cfg),
		resolvePushedDomain: corpendpoint.TunnelResolver(runtime),
	}
	m.probe.lastOutcome.Store("")
	m.lastDeadWhy.Store("")
	return m
}

// SetCorporateDNSScopeObserver installs the callback that re-renders split-DNS
// resolver files after an asynchronous classification pass changes the set of
// claimed corporate suffixes. The daemon sets it once at construction.
func (m *Manager) SetCorporateDNSScopeObserver(observer func()) {
	m.lifecycleMu.Lock()
	m.onCorporateDNSScopeChanged = observer
	m.lifecycleMu.Unlock()
}

// AutoAcceptedDomains returns the server-pushed suffixes claimed for the live
// tunnel, sorted. Empty until a classification pass completes.
func (m *Manager) AutoAcceptedDomains() []string {
	return m.runtime.AutoAcceptedDomains()
}

// SwallowedDomains lists claimed suffixes that resolve to public addresses.
// Published for the GUI and for scripts that audit a colleague's routing.
func (m *Manager) SwallowedDomains() []corpendpoint.DomainVerdict {
	return m.runtime.SwallowedDomains()
}

// AutoAcceptVerdicts exposes why each pushed suffix was claimed or rejected.
func (m *Manager) AutoAcceptVerdicts() (accepted, rejected []corpendpoint.DomainVerdict) {
	return m.runtime.AutoAcceptVerdicts()
}

// Snapshot the route policy under lifecycleMu and run only DNS probes off-lock.
func (m *Manager) classifyPushedDomainsLocked() {
	domains := append([]string(nil), m.lastDomains...)
	organization := append([]string(nil), m.organizationSuffixes...)
	resolve := m.resolvePushedDomain
	observer := m.onCorporateDNSScopeChanged
	generation := m.runtime.TunnelGeneration()
	// One pass at a time: a flapping reconnect would otherwise leave several
	// passes probing a resolver that is already gone.
	if m.cancelClassify != nil {
		m.cancelClassify()
		m.cancelClassify = nil
	}
	if len(domains) > 0 && resolve != nil {
		ctx, cancel := context.WithCancel(context.Background())
		m.cancelClassify = cancel
		scope := m.runtime.CorporateDomainScope()
		previous := m.runtime.PublicAnswerEvidence()
		go m.publishClassifiedDomains(ctx, cancel, generation, domains, scope, organization, resolve, previous, observer)
	}
}

// publishClassifiedDomains runs the probes and publishes the outcome. Status is
// refreshed even when the accepted set is unchanged, because a repeated pass
// can still update the per-domain evidence the GUI shows.
func (m *Manager) publishClassifiedDomains(
	ctx context.Context,
	cancel context.CancelFunc,
	generation uint64,
	domains []string,
	scope corpendpoint.DomainScope,
	organization []string,
	resolve corpendpoint.Resolver,
	previous map[string]bool,
	observer func(),
) {
	defer cancel()
	result := corpendpoint.ClassifyPushedDomainsWithEvidence(ctx, domains, scope, organization, resolve, previous)
	m.lifecycleMu.Lock()
	if ctx.Err() != nil || m.runtime.TunnelGeneration() != generation {
		m.lifecycleMu.Unlock()
		// A newer pass owns the diagnostics now; publishing this one's status
		// would describe a tunnel that is already gone.
		return
	}
	if m.runtime.PublishAutoAccepted(generation, result) {
		log.Printf("[core] auto-accepted corporate domains: %s", strings.Join(m.runtime.AutoAcceptedDomains(), ","))
	}
	if swallowed := m.runtime.SwallowedDomains(); len(swallowed) > 0 {
		names := make([]string, 0, len(swallowed))
		for _, verdict := range swallowed {
			names = append(names, verdict.Domain+"("+string(verdict.Reason)+")")
		}
		// These are public addresses claimed by the enterprise link; each one
		// is a DIRECT rule the operator has not written yet.
		log.Printf("[core] WARNING claimed domains with public answers: %s", strings.Join(names, ","))
	}
	policyStats := m.runtime.PolicyStats()
	m.mu.Lock()
	m.status.CorporateDomainCount = policyStats.EffectiveDomains
	m.mu.Unlock()
	m.refreshSwallowedDomainsLocked()
	m.lifecycleMu.Unlock()
	// The observer rewrites the resolver files; it must run outside
	// lifecycleMu because it takes the lifecycle lock itself.
	if observer != nil {
		observer()
	}
}

// SeedOrganizationProfile installs the organization family from the managed
// OpenVPN profile without activating that tunnel. CorpLink-only users keep the
// family after a restart, so their pushed suffixes are claimed on the same terms
// as a colleague who also uses OpenVPN.
func (m *Manager) SeedOrganizationProfile(profile openvpnprofile.Profile) {
	var remotes []string
	for _, remote := range profile.Remotes {
		remotes = append(remotes, remote.Server)
	}
	next := corpendpoint.OrganizationSuffixes(profile.Domains, remotes)
	if len(next) == 0 {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.openVPN != nil || domainsEqualIgnoreOrder(next, m.organizationSuffixes) {
		// An active OpenVPN profile owns the family; it is derived from the same
		// source on connect.
		return
	}
	m.organizationSuffixes = next
}

// refreshOrganizationSuffixesLocked re-derives the company domain family after
// the managed OpenVPN profile changes, and releases auto-accepted evidence that
// the previous family justified. Guarded by lifecycleMu.
func (m *Manager) refreshOrganizationSuffixesLocked() {
	var domains []string
	var remotes []string
	if m.openVPN != nil {
		domains = m.openVPN.profile.Domains
		for _, remote := range m.openVPN.profile.Remotes {
			remotes = append(remotes, remote.Server)
		}
	}
	next := corpendpoint.OrganizationSuffixes(domains, remotes)
	if domainsEqualIgnoreOrder(next, m.organizationSuffixes) {
		return
	}
	m.organizationSuffixes = next
	m.runtime.ReleaseAutoAccepted()
	if len(m.lastDomains) > 0 && m.runtime.TunnelGeneration() > 0 {
		m.classifyPushedDomainsLocked()
	}
}

func domainsEqualIgnoreOrder(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[string]struct{}, len(left))
	for _, domain := range left {
		seen[domain] = struct{}{}
	}
	for _, domain := range right {
		if _, exists := seen[domain]; !exists {
			return false
		}
	}
	return true
}

// Start brings up the sing-box TUN and public proxy graph before CorpLink is
// connected. The corporate endpoint can be adopted later without restarting
// the core.
func (m *Manager) Start() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.instance != nil {
		return nil
	}
	return m.startCoreLocked()
}

func (m *Manager) Connect(nodeName string, cc ConnectConfig) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	if cc.ServerIP != "" && cc.PhysicalIface != "" {
		if err := netroute.AddScopedHostRoute(cc.ServerIP, cc.PhysicalIface); err != nil {
			return fmt.Errorf("pin corporate gateway %s to %s: %w", cc.ServerIP, cc.PhysicalIface, err)
		}
	}

	device, err := wgdevice.New(cc.WG)
	if err != nil {
		return fmt.Errorf("create corporate WireGuard device: %w", err)
	}

	m.lastRoutes = append([]string(nil), cc.SplitRoutes...)
	m.lastDomains = append([]string(nil), cc.DomainSuffixes...)
	m.lastDNS = append([]netip.Addr(nil), cc.WG.DNSServers...)
	m.lastFollow = true
	m.lastValid = true
	m.runtime.UpdateRoutes(m.lastRoutes, m.lastDomains, m.lastDNS, false)

	if m.instance == nil {
		if err := m.startCoreLocked(); err != nil {
			device.Close()
			return err
		}
	}
	m.runtime.Adopt(device, m.lastRoutes, m.lastDomains, m.lastDNS, false)
	policyStats := m.runtime.PolicyStats()
	m.classifyPushedDomainsLocked()
	m.restartProbeLocked()

	protocol := "UDP"
	if cc.WG.ProtocolMode == 2 {
		protocol = "TCP"
	}
	dnsServer := ""
	if len(cc.WG.DNSServers) > 0 {
		dnsServer = cc.WG.DNSServers[0].String()
	}
	m.mu.Lock()
	m.status = Status{
		Connected:                     true,
		Reconnecting:                  m.reconnecting,
		NodeName:                      nodeName,
		VpnIP:                         cc.WG.VpnIP.String(),
		DNS:                           dnsServer,
		Protocol:                      protocol,
		ConnectedAt:                   time.Now().Unix(),
		MixedAddr:                     m.mixedAddr(),
		RouteModeKnown:                true,
		FollowSplitRoutes:             true,
		CorporateRouteCount:           policyStats.EffectiveRoutes,
		CorporateDomainCount:          policyStats.EffectiveDomains,
		CorporateIgnoredPublicRoutes:  policyStats.IgnoredPublicRoutes,
		CorporateIgnoredPublicDomains: policyStats.IgnoredPublicSuffixes,
	}
	m.mu.Unlock()
	m.lastRx = 0
	log.Printf("[core] unified network active: node=%s corp=%s public=%s", nodeName, protocol, m.mixedAddr())
	return nil
}

func (m *Manager) startCoreLocked() (startErr error) {
	defer func() {
		m.coreStartError = ""
		if startErr != nil {
			m.coreStartError = startErr.Error()
		}
	}()
	if err := m.cfg.Validate(); err != nil {
		return fmt.Errorf("validate core config: %w", err)
	}
	if err := validateConfiguredTUNAvailability(m.cfg, ""); err != nil {
		return err
	}
	compileConfig := m.cfg
	if m.cfg.Core.TUNEnabled && m.cfg.DirectOutbound.Interface == "" {
		resolved, err := detectPhysicalInterface()
		if err != nil {
			return fmt.Errorf("resolve physical interface for bootstrap DNS: %w", err)
		}
		configCopy := *m.cfg
		configCopy.DirectOutbound.Interface = resolved
		compileConfig = &configCopy
	}
	compiled, err := compileConfigWithOpenVPN(compileConfig, m.openVPN)
	if err != nil {
		return err
	}
	m.runtime.SetCorporateDomainScope(compiled.corporateExactDomains, compiled.corporateDomainSuffixes)
	m.runtime.SetDirectDomainScope(compiled.directExactDomains)
	m.corporateDNSDomains = append(append([]string(nil), compiled.corporateExactDomains...), compiled.corporateDomainSuffixes...)
	// Only exact DIRECT names may override broader enterprise split-DNS
	// suffixes; a DIRECT domain-suffix rule must not carve out corporate DNS.
	m.directDNSDomains = append([]string(nil), compiled.directExactDomains...)
	m.directDNSServers = publicResolverAddresses()
	m.dnsEgressOutbounds = append([]string(nil), compiled.dnsEgressOutbounds...)
	if m.lastValid {
		m.runtime.UpdateRoutes(m.lastRoutes, m.lastDomains, m.lastDNS, false)
	}
	// Local split-horizon fallback reads the current physical interface each
	// refresh; only an explicitly configured interface pins it.
	m.runtime.SetLocalDNSResolver(newLocalDNSResolver(m.cfg.DirectOutbound.Interface))

	registries := newRegistries(m.runtime)
	ctx, cancel := context.WithCancel(context.Background())
	ctx = registries.context(ctx)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, compiled.content)
	if err != nil {
		cancel()
		return fmt.Errorf("parse generated sing-box configuration: %w", err)
	}
	instance, err := newCore(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box core: %w", err)
	}
	if logFactory := instance.LogFactory(); logFactory != nil {
		logFactory.AttachPlatformWriter(newSingBoxLogBridge(m.cfg.Core.LogLevel))
	}
	instance.Router().AppendTracker(&m.traffic)
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return fmt.Errorf("start sing-box core: %w", err)
	}
	m.instance = instance
	m.coreContext = ctx
	m.applyProxySelectionsLocked()
	if err := guardSystemCapture(m.cfg.Core.TUNEnabled, func() error {
		return runStartupProbe(
			ctx,
			instance.Outbound(),
			service.FromContext[adapter.DNSTransportManager](ctx),
			service.FromContext[adapter.DNSRouter](ctx),
		)
	}, instance.Close); err != nil {
		m.instance = nil
		m.coreContext = nil
		cancel()
		return err
	}
	m.coreRunning.Store(true)
	m.proxyDelays.clear()
	m.cancelCore = cancel
	m.publicHealthEpoch++
	m.refreshSelectedPublicHealthLocked()
	m.startSelectedPublicHealthLoopLocked()
	if m.cfg.Core.DomesticDirect {
		m.domesticUpdates = startDomesticUpdates(ctx, compileConfig, compiled.defaultRoute, compiled.dnsEgressOutbounds)
	}
	log.Printf("[core] sing-box started: final=%s outbounds=%v tun=%v mixed=%s", compiled.defaultRoute, compiled.outboundTags, m.cfg.Core.TUNEnabled, m.mixedAddr())
	return nil
}

func validateConfiguredTUNAvailability(cfg *appconfig.Config, allowedName string) error {
	if cfg == nil || !cfg.Core.TUNEnabled || strings.TrimSpace(cfg.TUN.Name) == "" || strings.TrimSpace(cfg.TUN.Name) == allowedName {
		return nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list network interfaces: %w", err)
	}
	return validateConfiguredTUNAvailabilityFrom(cfg, allowedName, interfaces)
}

func validateConfiguredTUNAvailabilityFrom(cfg *appconfig.Config, allowedName string, interfaces []net.Interface) error {
	if cfg == nil || !cfg.Core.TUNEnabled {
		return nil
	}
	name := strings.TrimSpace(cfg.TUN.Name)
	if name == "" || name == allowedName {
		return nil
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Name == name {
			return fmt.Errorf("configured TUN interface %s is already in use; clear tun.name to allocate an available utun automatically", name)
		}
	}
	return nil
}

func guardSystemCapture(tunEnabled bool, probe func() error, closeCore func() error) error {
	if !tunEnabled {
		return nil
	}
	if err := probe(); err != nil {
		closeErr := closeCore()
		if closeErr != nil {
			return fmt.Errorf("startup network preflight failed: %v; close TUN: %w", err, closeErr)
		}
		return fmt.Errorf("startup network preflight failed; TUN rolled back: %w", err)
	}
	return nil
}

func (m *Manager) resetPublicDNSPreferenceLocked() {
	if m.coreContext == nil {
		return
	}
	manager := service.FromContext[adapter.DNSTransportManager](m.coreContext)
	if manager == nil || manager.Default() == nil {
		return
	}
	manager.Default().Reset()
}

func (m *Manager) refreshSelectedPublicHealthLocked() {
	m.publicEgressChecked = false
	m.publicEgressError = ""
	if m.instance == nil || m.coreContext == nil || !m.cfg.Core.TUNEnabled {
		return
	}
	m.setSelectedPublicHealthLocked(runSelectedProxyProbe(
		m.coreContext,
		m.instance.Outbound(),
		service.FromContext[adapter.DNSTransportManager](m.coreContext),
		service.FromContext[adapter.DNSRouter](m.coreContext),
	))
}

func (m *Manager) setSelectedPublicHealthLocked(err error) {
	previousError := m.publicEgressError
	m.publicEgressChecked = true
	m.publicEgressError = ""
	if err != nil {
		m.publicEgressError = err.Error()
		if previousError != m.publicEgressError {
			log.Printf("[core] selected public outbound is degraded; core remains active: %v", err)
		}
	} else if previousError != "" {
		log.Printf("[core] selected public outbound recovered")
	}
}

func (m *Manager) startSelectedPublicHealthLoopLocked() {
	if m.instance == nil || m.coreContext == nil || !m.cfg.Core.TUNEnabled {
		return
	}
	instance := m.instance
	ctx := m.coreContext
	outboundManager := instance.Outbound()
	transportManager := service.FromContext[adapter.DNSTransportManager](ctx)
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	probe := runSelectedProxyProbe
	go func() {
		ticker := time.NewTicker(publicHealthProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			m.lifecycleMu.Lock()
			if m.instance != instance {
				m.lifecycleMu.Unlock()
				return
			}
			epoch := m.publicHealthEpoch
			m.lifecycleMu.Unlock()
			err := probe(ctx, outboundManager, transportManager, dnsRouter)
			m.lifecycleMu.Lock()
			if m.instance != instance || m.publicHealthEpoch != epoch {
				m.lifecycleMu.Unlock()
				continue
			}
			m.setSelectedPublicHealthLocked(err)
			m.lifecycleMu.Unlock()
		}
	}()
}

func (m *Manager) stopCoreLocked() error {
	if m.domesticUpdates != nil {
		m.domesticUpdates.close()
		m.domesticUpdates = nil
	}
	instance := m.instance
	cancel := m.cancelCore
	m.instance = nil
	m.coreRunning.Store(false)
	m.publicHealthEpoch++
	m.coreContext = nil
	m.publicEgressChecked = false
	m.publicEgressError = ""
	m.cancelCore = nil
	m.clearOpenVPNChallengeLocked()
	var err error
	if instance != nil {
		err = instance.Close()
	}
	if cancel != nil {
		cancel()
	}
	return err
}

// UpdateDomesticRules refreshes both CN rule sets on demand regardless of the
// optional scheduled auto-update setting. The live core hot-reloads the files.
func (m *Manager) UpdateDomesticRules(ctx context.Context) ([]daemonipc.RuleUpdateStatus, error) {
	m.lifecycleMu.Lock()
	u := m.domesticUpdates
	m.lifecycleMu.Unlock()
	if u == nil {
		return nil, errors.New("domestic rules are not active; enable domestic direct routing and ensure the core is running")
	}
	err := u.requestUpdate(ctx)
	return u.snapshot(), err
}

func (m *Manager) Reload(cfg *appconfig.Config) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate core reload: %w", err)
	}
	allowedTUN := ""
	if m.instance != nil {
		allowedTUN = inspectTUNOwnership(m.cfg.TUN.IP).ownInterface
	}
	if err := validateConfiguredTUNAvailability(cfg, allowedTUN); err != nil {
		return fmt.Errorf("validate core reload: %w", err)
	}

	previousConfig := m.cfg
	previousSelections := m.proxySelections
	// The auto-update preference does not affect the sing-box data plane.
	// Apply it to the existing updater instead of restarting TUN and both
	// tunnels just because the user flipped that switch.
	if m.instance != nil && onlyDomesticAutoUpdateChanged(previousConfig, cfg) {
		m.cfg = cfg
		m.proxySelections = loadProxySelections(cfg)
		if m.domesticUpdates != nil {
			m.domesticUpdates.setAuto(cfg.Core.DomesticRuleAutoUpdate)
		}
		return nil
	}

	// Compile before touching the live core. A malformed profile or unusable
	// bundled rule-set cache must not tear down working public connectivity.
	if _, err := compileConfigWithOpenVPN(cfg, m.openVPN); err != nil {
		return fmt.Errorf("validate core reload: %w", err)
	}

	m.cfg = cfg
	m.proxySelections = loadProxySelections(cfg)
	if m.instance == nil {
		if err := m.startCoreLocked(); err != nil {
			m.cfg = previousConfig
			m.proxySelections = previousSelections
			return err
		}
		return nil
	}
	if err := m.stopCoreLocked(); err != nil {
		m.cfg = previousConfig
		m.proxySelections = previousSelections
		return fmt.Errorf("stop core for reload: %w", err)
	}
	if err := m.startCoreLocked(); err != nil {
		m.cfg = previousConfig
		m.proxySelections = previousSelections
		if recoveryErr := m.startCoreLocked(); recoveryErr != nil {
			return fmt.Errorf("start reloaded core: %v; recover previous core: %w", err, recoveryErr)
		}
		return fmt.Errorf("start reloaded core: %w; previous core restored", err)
	}
	return nil
}

func onlyDomesticAutoUpdateChanged(previous, next *appconfig.Config) bool {
	if previous == nil || next == nil || previous.Core.DomesticRuleAutoUpdate == next.Core.DomesticRuleAutoUpdate {
		return false
	}
	a, b := *previous, *next
	a.Core.DomesticRuleAutoUpdate = false
	b.Core.DomesticRuleAutoUpdate = false
	return reflect.DeepEqual(a, b)
}

// DisconnectCorpLink removes only the corporate endpoint generation. The
// sing-box TUN, public proxy graph, and active OpenVPN endpoint stay alive.
func (m *Manager) DisconnectCorpLink() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopProbeLocked()
	m.runtime.Deactivate()
	m.mu.Lock()
	m.status = Status{}
	m.reconnecting = false
	m.mu.Unlock()
	m.lastRoutes = nil
	m.lastDomains = nil
	m.lastDNS = nil
	m.lastValid = false
	m.notifyCorporateDNSScopeChangedLocked()
	return nil
}

// Disconnect shuts down the unified core during daemon shutdown or test cleanup.
// User-facing CorpLink disconnects must call DisconnectCorpLink instead.
func (m *Manager) Disconnect() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopProbeLocked()
	m.runtime.Deactivate()
	m.openVPN = nil
	m.syncOpenVPNClaimsLocked()
	err := m.stopCoreLocked()
	m.mu.Lock()
	m.status = Status{}
	m.reconnecting = false
	m.mu.Unlock()
	return err
}

// DisconnectForReconnect removes only the corporate generation. The sing-box
// TUN and public proxy graph stay alive, so a CorpLink outage does not become a
// whole-machine internet outage.
func (m *Manager) DisconnectForReconnect() (bool, error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopProbeLocked()
	m.runtime.Deactivate()
	m.mu.Lock()
	m.status.Connected = false
	m.status.Reconnecting = true
	m.reconnecting = true
	m.mu.Unlock()
	// Deactivate dropped the auto-accepted evidence, so the diagnostic lists
	// and the installed resolver files describe a tunnel that is already gone.
	m.refreshSwallowedDomainsLocked()
	m.mu.Lock()
	m.status.CorporateDomainCount = len(m.corporateDNSDomains)
	m.mu.Unlock()
	m.notifyCorporateDNSScopeChangedLocked()
	return m.instance != nil, nil
}

func (m *Manager) GetStatus() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := m.status
	status.Reconnecting = m.reconnecting
	if status.MixedAddr == "" && m.coreRunning.Load() {
		status.MixedAddr = m.mixedAddr()
	}
	return status
}

func (m *Manager) SetReconnecting(value bool) {
	m.mu.Lock()
	m.reconnecting = value
	m.status.Reconnecting = value
	m.mu.Unlock()
}

// refreshSwallowedDomainsLocked publishes the diagnostic list of claimed
// suffixes that actually resolve to public addresses. Guarded by lifecycleMu.
func (m *Manager) refreshSwallowedDomainsLocked() {
	verdicts := m.runtime.SwallowedDomains()
	var domains []string
	for _, verdict := range verdicts {
		domains = append(domains, verdict.Domain)
	}
	m.mu.Lock()
	m.status.CorporateSwallowedPublicDomains = domains
	m.mu.Unlock()
}

// notifyCorporateDNSScopeChangedLocked asks the daemon to rewrite the split-DNS
// resolver files after a disconnect released claimed suffixes. The callback
// takes the lifecycle lock itself, so it runs on its own goroutine.
func (m *Manager) notifyCorporateDNSScopeChangedLocked() {
	observer := m.onCorporateDNSScopeChanged
	if observer != nil {
		go observer()
	}
}

func (m *Manager) SetFollowSplitRoutes(_ bool) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.lastFollow = true
	m.lastValid = true
	m.runtime.UpdateRoutes(m.lastRoutes, m.lastDomains, m.lastDNS, false)
	m.classifyPushedDomainsLocked()
	policyStats := m.runtime.PolicyStats()
	m.mu.Lock()
	m.status.RouteModeKnown = true
	m.status.FollowSplitRoutes = true
	m.status.CorporateRouteCount = policyStats.EffectiveRoutes
	m.status.CorporateDomainCount = policyStats.EffectiveDomains
	m.status.CorporateIgnoredPublicRoutes = policyStats.IgnoredPublicRoutes
	m.status.CorporateIgnoredPublicDomains = policyStats.IgnoredPublicSuffixes
	m.mu.Unlock()
	m.refreshSwallowedDomainsLocked()
	log.Printf("[core] corporate routing fixed to enterprise-only split mode: routes=%d domains=%d ignored_public_routes=%d ignored_public_domains=%d", policyStats.EffectiveRoutes, policyStats.EffectiveDomains, policyStats.IgnoredPublicRoutes, policyStats.IgnoredPublicSuffixes)
}

func (m *Manager) UpdateSplitRoutes(routes, domains []string) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.lastRoutes = append([]string(nil), routes...)
	m.lastDomains = append([]string(nil), domains...)
	m.runtime.UpdateRoutes(m.lastRoutes, m.lastDomains, m.lastDNS, false)
	m.classifyPushedDomainsLocked()
	policyStats := m.runtime.PolicyStats()
	m.mu.Lock()
	m.status.CorporateRouteCount = policyStats.EffectiveRoutes
	m.status.CorporateDomainCount = policyStats.EffectiveDomains
	m.status.CorporateIgnoredPublicRoutes = policyStats.IgnoredPublicRoutes
	m.status.CorporateIgnoredPublicDomains = policyStats.IgnoredPublicSuffixes
	m.mu.Unlock()
	m.refreshSwallowedDomainsLocked()
}

func (m *Manager) LastFollowSplitRoutes() (followSplitRoutes, ok bool) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.lastFollow, m.lastValid
}

// CorporateDNSPolicy returns the enterprise suffixes that should resolve
// through the corporate DNS: the explicit CORP rules plus every server-pushed
// suffix a classification pass accepted. Pushed suffixes that resolved to
// public addresses stay absent, so a public name never becomes split DNS.
func (m *Manager) CorporateDNSPolicy() (domains []string, servers []netip.Addr, active bool) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	connected := m.status.Connected
	m.mu.Unlock()
	if !connected || len(m.lastDNS) == 0 {
		return nil, nil, false
	}
	domains = append([]string(nil), m.corporateDNSDomains...)
	domains = append(domains, m.runtime.AutoAcceptedDomains()...)
	if len(domains) == 0 {
		return nil, nil, false
	}
	return domains, append([]netip.Addr(nil), m.lastDNS...), true
}

// DirectDNSPolicy returns explicit DIRECT domains with physical public
// resolvers. Exact DIRECT names override broader enterprise split-DNS suffixes.
func (m *Manager) DirectDNSPolicy() (domains []string, servers []netip.Addr, active bool) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.instance == nil || len(m.directDNSDomains) == 0 || len(m.directDNSServers) == 0 {
		return nil, nil, false
	}
	return append([]string(nil), m.directDNSDomains...), append([]netip.Addr(nil), m.directDNSServers...), true
}

func publicResolverAddresses() []netip.Addr {
	servers := make([]netip.Addr, 0, len(appconfig.BootstrapDNSServers()))
	for _, raw := range appconfig.BootstrapDNSServers() {
		host, _, err := net.SplitHostPort(raw)
		if err != nil {
			continue
		}
		if address, err := netip.ParseAddr(host); err == nil {
			servers = append(servers, address.Unmap())
		}
	}
	return servers
}

func (m *Manager) GetStats() TrafficStats {
	tx, rx := m.traffic.Totals()
	return TrafficStats{TxBytes: tx, RxBytes: rx}
}

func (m *Manager) IsConnectionDead() bool {
	status := m.GetStatus()
	if !status.Connected {
		return false
	}
	if lastSuccess := m.runtime.LastSuccessUnix(); lastSuccess > 0 && time.Since(time.Unix(lastSuccess, 0)) <= recentTrafficWindow {
		m.probe.consecutive.Store(0)
		return false
	}
	if m.probe.consecutive.Load() >= probeFailureThreshold {
		m.recordDead("corporate data-plane probe failed")
		return true
	}
	stats, err := m.runtime.Stats()
	if err != nil {
		return false
	}
	now := time.Now()
	connectedAt := time.Unix(status.ConnectedAt, 0)
	if stats.LastHandshakeSec == 0 {
		if now.Sub(connectedAt) > initialHandshakeGrace {
			m.recordDead("WireGuard never completed its initial handshake")
			return true
		}
		return false
	}
	if now.Sub(time.Unix(stats.LastHandshakeSec, 0)) > handshakeStaleAfter && stats.RxBytes == m.lastRx {
		m.recordDead("WireGuard handshake and receive counters are stale")
		return true
	}
	m.lastRx = stats.RxBytes
	return false
}

func (m *Manager) recordDead(reason string) {
	m.lastDeadAt.Store(time.Now().Unix())
	m.lastDeadWhy.Store(reason)
}

func (m *Manager) ProbeStats() ProbeStats {
	lastOutcome, _ := m.probe.lastOutcome.Load().(string)
	lastReason, _ := m.lastDeadWhy.Load().(string)
	return ProbeStats{
		Cycles:           m.probe.cycles.Load(),
		Failures:         m.probe.failures.Load(),
		Consecutive:      int32(m.probe.consecutive.Load()),
		Threshold:        int32(probeFailureThreshold),
		LastCycleUnix:    m.probe.lastAt.Load(),
		LastOutcome:      lastOutcome,
		TotalCycles:      m.probe.cycles.Load(),
		TotalFailures:    m.probe.failures.Load(),
		LastTunnelOKUnix: m.runtime.LastSuccessUnix(),
		LastDeadReason:   lastReason,
		LastDeadAt:       m.lastDeadAt.Load(),
	}
}

func (m *Manager) restartProbeLocked() {
	m.stopProbeLocked()
	stop := make(chan struct{})
	done := make(chan struct{})
	m.probeStop = stop
	m.probeDone = done
	m.probe.consecutive.Store(0)
	go m.probeLoop(stop, done)
}

func (m *Manager) stopProbeLocked() {
	if m.probeStop == nil {
		return
	}
	close(m.probeStop)
	<-m.probeDone
	m.probeStop = nil
	m.probeDone = nil
}

func (m *Manager) probeLoop(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			alive := m.runtime.TunnelReachable(ctx)
			cancel()
			m.probe.cycles.Add(1)
			m.probe.lastAt.Store(time.Now().Unix())
			if alive {
				m.probe.consecutive.Store(0)
				m.probe.lastOutcome.Store("ok")
				continue
			}
			m.probe.failures.Add(1)
			m.probe.consecutive.Add(1)
			m.probe.lastOutcome.Store("failed")
		}
	}
}

func (m *Manager) mixedAddr() string {
	if m.cfg == nil || m.cfg.Core.MixedPort <= 0 {
		return ""
	}
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(m.cfg.Core.MixedPort))
}
