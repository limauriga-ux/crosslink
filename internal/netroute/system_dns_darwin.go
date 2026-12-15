//go:build darwin

package netroute

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/limauriga-ux/crosslink/internal/boundedexec"
	"github.com/limauriga-ux/crosslink/internal/managedfs"
)

var (
	systemDNSStateMu      sync.Mutex
	systemDNSStatePath    string
	systemDNSCanConfigure = func() bool { return os.Geteuid() == 0 }
	systemDNSNetworksetup = func(args ...string) ([]byte, error) {
		return boundedexec.CombinedOutput("/usr/sbin/networksetup", args...)
	}
	systemDNSDefaultRoute = func() ([]byte, error) {
		return boundedexec.CombinedOutput("/sbin/route", "-n", "get", "default")
	}
	systemDNSFlushCache = FlushDNSCache
)

type systemDNSState struct {
	Service string   `json:"service"`
	Servers []string `json:"servers,omitempty"`
	Applied string   `json:"applied"`
}

// ConfigureSystemDNSState binds persistence of the original macOS DNS servers
// to the daemon's data root. It must be called before applying system DNS.
func ConfigureSystemDNSState(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("system DNS state path must be absolute")
	}
	path = filepath.Clean(path)
	if filepath.Base(path) != "system-dns.json" {
		return errors.New("system DNS state path must end with system-dns.json")
	}
	systemDNSStateMu.Lock()
	systemDNSStatePath = path
	systemDNSStateMu.Unlock()
	return nil
}

// ApplySystemDNS points the active physical network service at the TUN DNS
// address. The previous service DNS configuration is persisted so Restore can
// undo it; startup calls Restore first to recover from a crash. Calling Apply
// repeatedly with the same address is a no-op.
func ApplySystemDNS(address string) error {
	if !systemDNSCanConfigure() {
		return errors.New("system DNS management requires root")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("TUN DNS address must be a valid IPv4 address")
	}
	address = addr.String()
	systemDNSStateMu.Lock()
	defer systemDNSStateMu.Unlock()
	service, err := currentNetworkService()
	if err != nil {
		return err
	}
	state, exists, err := loadSystemDNSState()
	if err != nil {
		return err
	}
	if exists {
		if state.Service == service && state.Applied == address {
			return nil
		}
		if err := restoreSystemDNSState(state); err != nil {
			return err
		}
		if err := removeSystemDNSState(); err != nil {
			return err
		}
	}
	servers, err := getSystemDNSServers(service)
	if err != nil {
		return err
	}
	if err := setSystemDNSServers(service, []string{address}); err != nil {
		return err
	}
	state = systemDNSState{Service: service, Servers: servers, Applied: address}
	if err := saveSystemDNSState(state); err != nil {
		_ = setSystemDNSServers(service, servers)
		_ = systemDNSFlushCache()
		return err
	}
	if err := systemDNSFlushCache(); err != nil {
		return fmt.Errorf("flush DNS cache after setting system DNS: %w", err)
	}
	return nil
}

// RestoreSystemDNS restores the service DNS saved by ApplySystemDNS and clears
// the persisted state. It is a no-op when no override is recorded.
func RestoreSystemDNS() error {
	if !systemDNSCanConfigure() {
		return nil
	}
	systemDNSStateMu.Lock()
	defer systemDNSStateMu.Unlock()
	state, exists, err := loadSystemDNSState()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := restoreSystemDNSState(state); err != nil {
		return err
	}
	if err := removeSystemDNSState(); err != nil {
		return err
	}
	if err := systemDNSFlushCache(); err != nil {
		return fmt.Errorf("flush DNS cache after restoring system DNS: %w", err)
	}
	return nil
}

func restoreSystemDNSState(state systemDNSState) error {
	services, err := networkServices()
	if err != nil {
		return err
	}
	known := false
	for _, service := range services {
		if service == state.Service {
			known = true
			break
		}
	}
	if !known {
		// The service disappeared with the interface; there is nothing left
		// to restore, and keeping stale state would block future applies.
		return nil
	}
	return setSystemDNSServers(state.Service, state.Servers)
}

func currentNetworkService() (string, error) {
	out, err := systemDNSDefaultRoute()
	if err != nil {
		return "", fmt.Errorf("read IPv4 default route: %w", err)
	}
	device := ""
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "interface") {
			device = strings.TrimSpace(value)
			break
		}
	}
	if device == "" || strings.HasPrefix(device, "utun") || strings.HasPrefix(device, "tun") {
		return "", fmt.Errorf("no physical default interface for system DNS")
	}
	services, err := networkServices()
	if err != nil {
		return "", err
	}
	service, ok := services[device]
	if !ok {
		return "", fmt.Errorf("no macOS network service owns default interface %s", device)
	}
	return service, nil
}

// networkServices maps interface device names to enabled/disabled service
// names from `networksetup -listnetworkserviceorder`.
func networkServices() (map[string]string, error) {
	out, err := systemDNSNetworksetup("-listnetworkserviceorder")
	if err != nil {
		return nil, fmt.Errorf("list macOS network services: %w", err)
	}
	return parseNetworkServiceOrder(string(out)), nil
}

func parseNetworkServiceOrder(output string) map[string]string {
	services := make(map[string]string)
	lines := strings.Split(output, "\n")
	pending := ""
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "(Hardware Port:") && strings.Contains(line, "Device:") {
			_, after, _ := strings.Cut(line, "Device:")
			device := strings.TrimSpace(strings.SplitN(after, ")", 2)[0])
			if pending != "" && device != "" {
				services[device] = pending
			}
			pending = ""
			continue
		}
		if strings.HasPrefix(line, "(") {
			if idx := strings.Index(line, ") "); idx >= 0 {
				pending = strings.TrimSpace(line[idx+2:])
			}
		}
	}
	return services
}

func getSystemDNSServers(service string) ([]string, error) {
	if service == "" || strings.HasPrefix(service, "-") {
		return nil, fmt.Errorf("invalid macOS network service %q", service)
	}
	out, err := systemDNSNetworksetup("-getdnsservers", service)
	if err != nil {
		return nil, fmt.Errorf("read system DNS for %s: %w", service, err)
	}
	var servers []string
	for _, line := range strings.Split(string(out), "\n") {
		value := strings.TrimSpace(line)
		if addr, parseErr := netip.ParseAddr(value); parseErr == nil {
			servers = append(servers, addr.String())
		}
	}
	return servers, nil
}

func setSystemDNSServers(service string, servers []string) error {
	if service == "" || strings.HasPrefix(service, "-") {
		return fmt.Errorf("invalid macOS network service %q", service)
	}
	args := []string{"-setdnsservers", service}
	if len(servers) == 0 {
		args = append(args, "Empty")
	} else {
		for _, server := range servers {
			addr, err := netip.ParseAddr(strings.TrimSpace(server))
			if err != nil {
				return fmt.Errorf("invalid saved DNS server %q", server)
			}
			args = append(args, addr.String())
		}
	}
	if _, err := systemDNSNetworksetup(args...); err != nil {
		return fmt.Errorf("set system DNS for %s: %w", service, err)
	}
	return nil
}

func loadSystemDNSState() (systemDNSState, bool, error) {
	path, err := systemDNSStatePathLocked()
	if err != nil {
		return systemDNSState{}, false, err
	}
	root, err := managedfs.Open(filepath.Dir(path), true)
	if err != nil {
		return systemDNSState{}, false, err
	}
	defer root.Close()
	data, err := root.ReadFile(path, 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return systemDNSState{}, false, nil
	}
	if err != nil {
		return systemDNSState{}, false, err
	}
	var state systemDNSState
	if err := json.Unmarshal(data, &state); err != nil {
		return systemDNSState{}, false, fmt.Errorf("parse system DNS state: %w", err)
	}
	if strings.TrimSpace(state.Service) == "" {
		return systemDNSState{}, false, errors.New("system DNS state has no service")
	}
	return state, true, nil
}

func saveSystemDNSState(state systemDNSState) error {
	path, err := systemDNSStatePathLocked()
	if err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	root, err := managedfs.Open(filepath.Dir(path), true)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.WriteFileAtomic(path, data, 0o600)
}

func removeSystemDNSState() error {
	path, err := systemDNSStatePathLocked()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove system DNS state: %w", err)
	}
	return nil
}

func systemDNSStatePathLocked() (string, error) {
	if systemDNSStatePath == "" {
		return "", errors.New("system DNS state path is not configured")
	}
	return systemDNSStatePath, nil
}
