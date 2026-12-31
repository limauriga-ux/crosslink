package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
)

func TestProxyGroupsAndSelection(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "proxy.json")
	content := []byte(`{
		"outbounds":[
			{"type":"direct","tag":"edge-a"},
			{"type":"socks","tag":"edge-b","server":"127.0.0.1","server_port":1080},
			{"type":"selector","tag":"Proxy","outbounds":["edge-a","edge-b"],"default":"edge-a"}
		],
		"route":{"final":"Proxy"}
	}`)
	if err := os.WriteFile(profilePath, content, 0o600); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(t.TempDir(), "proxy-state.json")
	cfg := appconfig.DefaultConfig()
	cfg.Core.StateFile = statePath
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = ""
	cfg.Core.DomesticDirect = false
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	manager := New(cfg)
	manager.lifecycleMu.Lock()
	err := manager.startCoreLocked()
	manager.lifecycleMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Disconnect()

	groups, err := manager.ProxyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Tag != "Proxy" || groups[0].Selected != "edge-a" {
		t.Fatalf("groups = %+v", groups)
	}
	if err := manager.SelectProxy("Proxy", "edge-b"); err != nil {
		t.Fatal(err)
	}
	groups, err = manager.ProxyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if groups[0].Selected != "edge-b" {
		t.Fatalf("selected = %q, want edge-b", groups[0].Selected)
	}
	stateInfo, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if stateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("proxy state permissions = %o, want 600", stateInfo.Mode().Perm())
	}
	if err := manager.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	groups, err = manager.ProxyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if groups[0].Selected != "edge-b" {
		t.Fatalf("selected after reload = %q, want edge-b", groups[0].Selected)
	}
	publicStatus := manager.PublicProxyStatus()
	if !publicStatus.CoreRunning || publicStatus.TUNEnabled || publicStatus.SystemProxyEnabled {
		t.Fatalf("public status = %+v", publicStatus)
	}
	if publicStatus.SelectedOutbound != "edge-b" || publicStatus.SelectedType != "socks" || !publicStatus.ProxyAvailable {
		t.Fatalf("selected public route = %+v", publicStatus)
	}
}

func TestStartCoreAppliesDirectDomainOverride(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "proxy.json")
	content := []byte(`{
		"outbounds":[
			{"type":"direct","tag":"edge"}
		],
		"route":{
			"rules":[
				{"domain":["control.enterprise.example"],"outbound":"direct"},
				{"domain_suffix":["wide.enterprise.example"],"outbound":"direct"},
				{"domain_suffix":[".enterprise.example"],"outbound":"corp"}
			],
			"final":"edge"
		}
	}`)
	if err := os.WriteFile(profilePath, content, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = ""
	cfg.Core.DomesticDirect = false
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	cfg.Core.StateFile = filepath.Join(t.TempDir(), "proxy-state.json")
	manager := New(cfg)
	manager.lifecycleMu.Lock()
	err := manager.startCoreLocked()
	manager.lifecycleMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Disconnect()

	if manager.runtime.MatchDomain("control.enterprise.example") || manager.runtime.MatchCorporateDomain("control.enterprise.example") {
		t.Fatal("manager did not apply explicit DIRECT override for control server")
	}
	if !manager.runtime.MatchDomain("git.enterprise.example") || !manager.runtime.MatchCorporateDomain("git.enterprise.example") {
		t.Fatal("manager dropped unrelated corporate suffix")
	}
	if !manager.runtime.MatchDomain("www.wide.enterprise.example") || !manager.runtime.MatchCorporateDomain("www.wide.enterprise.example") {
		t.Fatal("direct domain-suffix rule carved out a corporate suffix")
	}
	directDomains, _, active := manager.DirectDNSPolicy()
	if !active {
		t.Fatal("explicit DIRECT exact DNS policy is inactive")
	}
	hasControl := false
	for _, domain := range directDomains {
		switch domain {
		case "control.enterprise.example":
			hasControl = true
		case "wide.enterprise.example":
			t.Fatal("direct domain-suffix rule entered split DNS policy")
		}
	}
	if !hasControl {
		t.Fatal("explicit DIRECT exact domain missing from split DNS policy")
	}
}

func TestURLTestProxyGroupRecordsDelay(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	profilePath := filepath.Join(t.TempDir(), "proxy.json")
	content := []byte(fmt.Sprintf(`{
		"outbounds":[
			{"type":"direct","tag":"edge"},
			{"type":"urltest","tag":"Auto","outbounds":["edge"],"url":%q,"interval":"10m"}
		],
		"route":{"final":"Auto"}
	}`, target.URL))
	if err := os.WriteFile(profilePath, content, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = profilePath
	cfg.Core.Rules = ""
	cfg.Core.DomesticDirect = false
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	cfg.Core.StateFile = filepath.Join(t.TempDir(), "proxy-state.json")
	manager := New(cfg)
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Disconnect()

	delays, err := manager.TestProxyGroup("Auto")
	if err != nil {
		t.Fatal(err)
	}
	if _, found := delays["edge"]; !found {
		t.Fatalf("delays = %#v", delays)
	}
	groups, err := manager.ProxyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || len(groups[0].Items) != 1 || groups[0].Items[0].DelayMs < 0 {
		t.Fatalf("groups after speed test = %+v", groups)
	}
}

func offlineSelectionConfig(t *testing.T) *appconfig.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := appconfig.DefaultConfig()
	// These tests strip all inbounds. Don't reserve the installed app's TUN.
	cfg.TUN.Name = ""
	cfg.Core.Profile = filepath.Join(dir, "profile.json")
	cfg.Core.StateFile = filepath.Join(dir, "state.json")
	cfg.Core.Rules = ""
	cfg.Core.DomesticDirect = false
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	if err := os.WriteFile(cfg.Core.Profile, []byte(`{
		"outbounds": [
			{"type":"socks","tag":"edge-a","server":"127.0.0.1","server_port":1},
			{"type":"socks","tag":"edge-b","server":"127.0.0.1","server_port":2},
			{"type":"socks","tag":"edge-c","server":"127.0.0.1","server_port":3},
			{"type":"selector","tag":"Proxy","outbounds":["edge-a","edge-b","edge-c"],"default":"edge-a"}
		],
		"route":{"final":"Proxy"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func waitForSelectedHealth(t *testing.T, manager *Manager) PublicProxyStatus {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		status := manager.PublicProxyStatus()
		if status.SelectedHealthKnown {
			return status
		}
		select {
		case <-deadline.C:
			t.Fatalf("no health result for %q", status.SelectedOutbound)
		case <-tick.C:
		}
	}
}

func TestSelectedProxyFailureKeepsCoreAndSelectionCanRecoverHealth(t *testing.T) {
	cfg := offlineSelectionConfig(t)
	cfg.Core.TUNEnabled = true
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			cfg.DirectOutbound.Interface = iface.Name
			break
		}
	}
	if cfg.DirectOutbound.Interface == "" {
		t.Fatal("no loopback interface for isolated core test")
	}
	originalNew, originalStartupProbe, originalSelectedProbe := newCore, runStartupProbe, runSelectedProxyProbe
	t.Cleanup(func() {
		newCore = originalNew
		runStartupProbe = originalStartupProbe
		runSelectedProxyProbe = originalSelectedProbe
	})
	// Keep the actual outbound graph and lifecycle, but never create an inbound
	// (especially a privileged system TUN) during this isolated test.
	newCore = func(options box.Options) (*box.Box, error) {
		options.Options.Inbounds = nil
		return box.New(options)
	}
	dnsProbes := 0
	runStartupProbe = func(context.Context, adapter.OutboundManager, adapter.DNSTransportManager, adapter.DNSRouter) error {
		dnsProbes++
		return nil
	}
	var selectedProbes []string
	runSelectedProxyProbe = func(_ context.Context, outbounds adapter.OutboundManager, _ adapter.DNSTransportManager, _ adapter.DNSRouter) error {
		selected := selectedTCPTag(outbounds.Default().(adapter.OutboundGroup))
		selectedProbes = append(selectedProbes, selected)
		if selected != "edge-c" {
			return errors.New("unreachable " + selected)
		}
		return nil
	}
	manager := New(cfg)
	t.Cleanup(func() { _ = manager.Disconnect() })
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	initialInstance := manager.instance
	status := waitForSelectedHealth(t, manager)
	if !status.CoreRunning || !status.SelectedHealthKnown || status.SelectedHealthy || !strings.Contains(status.SelectedError, "unreachable edge-a") {
		t.Fatalf("degraded startup status = %+v", status)
	}
	for _, choice := range [][2]string{{"missing", "edge-b"}, {"edge-a", "edge-b"}, {"Proxy", "missing"}} {
		if err := manager.SelectProxy(choice[0], choice[1]); err == nil {
			t.Fatalf("invalid choice accepted: %v", choice)
		}
	}
	if len(selectedProbes) != 1 {
		t.Fatalf("invalid selections reprobed: %v", selectedProbes)
	}
	if err := manager.SelectProxy("Proxy", "edge-b"); err != nil {
		t.Fatal(err)
	}
	if selected := loadProxySelections(cfg)["Proxy"]; selected != "edge-b" {
		t.Fatalf("saved degraded selection = %q", selected)
	}
	if status := waitForSelectedHealth(t, manager); !status.CoreRunning || status.SelectedHealthy || !strings.Contains(status.SelectedError, "unreachable edge-b") {
		t.Fatalf("degraded selection status = %+v", status)
	}
	if err := manager.SelectProxy("Proxy", "edge-c"); err != nil {
		t.Fatal(err)
	}
	if manager.instance != initialInstance || dnsProbes != 1 {
		t.Fatalf("selection rebuilt core: same=%v dnsProbes=%d", manager.instance == initialInstance, dnsProbes)
	}
	status = waitForSelectedHealth(t, manager)
	if strings.Join(selectedProbes, ",") != "edge-a,edge-b,edge-c" {
		t.Fatalf("selected probes = %v", selectedProbes)
	}
	if !status.CoreRunning || !status.SelectedHealthy || status.SelectedError != "" || status.SelectedOutbound != "edge-c" {
		t.Fatalf("recovered status = %+v", status)
	}
}

func TestProxySelectionPersistenceFailurePreservesChoice(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			cfg := offlineSelectionConfig(t)
			if err := saveProxySelections(cfg, map[string]string{"Proxy": "edge-b"}); err != nil {
				t.Fatal(err)
			}
			manager := New(cfg)
			t.Cleanup(func() { _ = manager.Disconnect() })
			if running {
				if err := manager.Start(); err != nil {
					t.Fatal(err)
				}
			}
			statePath := cfg.Core.StateFile
			// A regular file used as a parent gives a deterministic write error,
			// even when tests run with elevated permissions.
			cfg.Core.StateFile = filepath.Join(statePath, "blocked.json")
			if err := manager.SelectProxy("Proxy", "edge-c"); err == nil || !strings.Contains(err.Error(), "persist proxy selection") {
				t.Fatalf("selection with unwritable state = %v", err)
			}
			cfg.Core.StateFile = statePath
			if selected := loadProxySelections(cfg)["Proxy"]; selected != "edge-b" {
				t.Fatalf("persisted choice changed to %q", selected)
			}
			if !running && manager.PublicProxyStatus().CoreRunning {
				t.Fatal("started core despite failed persistence")
			}
			if err := manager.Start(); err != nil {
				t.Fatal(err)
			}
			groups, err := manager.ProxyGroups()
			if err != nil || len(groups) != 1 || groups[0].Selected != "edge-b" {
				t.Fatalf("choice after persistence failure = %+v, %v", groups, err)
			}
		})
	}
}
