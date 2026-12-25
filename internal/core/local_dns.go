package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/limauriga-ux/crosslink/internal/netroute"
	physicaloutbound "github.com/limauriga-ux/crosslink/internal/outbound"
	mdns "github.com/miekg/dns"
)

const (
	localDNSRefreshInterval = 5 * time.Second
	localDNSServerTimeout   = time.Second
)

type localDNSState struct {
	interfaceName string
	servers       []netip.Addr
	dialer        *net.Dialer
	// port defaults to 53; tests use an ephemeral local server.
	port uint16
}

var loadLocalDNSState = defaultLoadLocalDNSState

func defaultLoadLocalDNSState(configuredInterface string) (localDNSState, error) {
	direct := physicaloutbound.NewDirect(strings.TrimSpace(configuredInterface), nil)
	if err := direct.Init(); err != nil {
		return localDNSState{}, fmt.Errorf("resolve physical interface for local DNS: %w", err)
	}
	interfaceName := direct.ResolvedIfaceName()
	servers, err := netroute.CurrentLocalDNSServers(interfaceName)
	if err != nil {
		return localDNSState{}, fmt.Errorf("local DNS on %s: %w", interfaceName, err)
	}
	return localDNSState{
		interfaceName: interfaceName,
		servers:       servers,
		dialer:        direct.Dialer(),
	}, nil
}

// localDNSResolver asks the physical network's DNS servers for a definitive
// NXDOMAIN/NODATA answer from the encrypted path. Its cache is short and the
// interface is re-resolved on refresh, so moving between Wi-Fi networks or
// physical interfaces does not pin an old company resolver for an hour.
type localDNSResolver struct {
	configuredInterface string
	mu                  sync.Mutex
	loadedAt            time.Time
	state               localDNSState
	loadErr             error
	now                 func() time.Time
	refreshInterval     time.Duration
}

func newLocalDNSResolver(configuredInterface string) *localDNSResolver {
	return &localDNSResolver{
		configuredInterface: strings.TrimSpace(configuredInterface),
		now:                 time.Now,
		refreshInterval:     localDNSRefreshInterval,
	}
}

func (r *localDNSResolver) currentTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *localDNSResolver) refreshIntervalOrDefault() time.Duration {
	if r.refreshInterval > 0 {
		return r.refreshInterval
	}
	return localDNSRefreshInterval
}

func (r *localDNSResolver) current(force bool) (localDNSState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.currentTime()
	if !force && !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.refreshIntervalOrDefault() {
		return r.state, r.loadErr
	}
	state, err := loadLocalDNSState(r.configuredInterface)
	r.loadedAt = now
	r.state = state
	r.loadErr = err
	return state, err
}

func (r *localDNSResolver) Reset() {
	r.mu.Lock()
	r.loadedAt = time.Time{}
	r.state = localDNSState{}
	r.loadErr = nil
	r.mu.Unlock()
}

func (r *localDNSResolver) Environment() []string {
	state, err := r.current(false)
	if err != nil {
		return []string{"unavailable"}
	}
	environment := []string{"interface=" + state.interfaceName}
	servers := append([]netip.Addr(nil), state.servers...)
	sort.Slice(servers, func(i, j int) bool {
		return servers[i].Compare(servers[j]) < 0
	})
	for _, server := range servers {
		environment = append(environment, "server="+server.String())
	}
	return environment
}

func (r *localDNSResolver) Exchange(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	if message == nil {
		return nil, errors.New("local DNS message is nil")
	}
	state, err := r.current(false)
	if err != nil {
		return nil, err
	}
	if len(state.servers) == 0 || state.dialer == nil {
		return nil, errors.New("local DNS resolver has no servers")
	}
	var errs []error
	for _, server := range state.servers {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		response, exchangeErr := exchangeLocalDNSServer(ctx, state, server, message)
		if exchangeErr == nil {
			return response, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", server, exchangeErr))
	}
	// Force the next attempt to re-resolve the interface and DHCP lease after
	// a network transition rather than waiting for the refresh interval.
	r.Reset()
	return nil, fmt.Errorf("local DNS exchange: %w", errors.Join(errs...))
}

func exchangeLocalDNSServer(ctx context.Context, state localDNSState, server netip.Addr, message *mdns.Msg) (*mdns.Msg, error) {
	port := state.port
	if port == 0 {
		port = 53
	}
	address := net.JoinHostPort(server.String(), strconv.Itoa(int(port)))
	udpCtx, cancel := context.WithTimeout(ctx, localDNSServerTimeout)
	response, err := exchangeWithLocalDialer(udpCtx, state.dialer, "udp", address, message)
	cancel()
	if err != nil {
		return nil, err
	}
	if !response.Truncated {
		return response, nil
	}
	tcpCtx, cancel := context.WithTimeout(ctx, localDNSServerTimeout)
	defer cancel()
	return exchangeWithLocalDialer(tcpCtx, state.dialer, "tcp", address, message)
}

func exchangeWithLocalDialer(ctx context.Context, dialer *net.Dialer, network, address string, message *mdns.Msg) (*mdns.Msg, error) {
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	client := &mdns.Client{Net: network}
	response, _, err := client.ExchangeWithConnContext(ctx, message.Copy(), &mdns.Conn{Conn: conn})
	if err != nil {
		return nil, err
	}
	return response, nil
}
