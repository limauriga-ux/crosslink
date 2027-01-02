package core

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/testutil"
)

// Opt in to exercising the actual publisher and the built core's HTTP transport.
// The profile, rule cache and whole core live in a temp home; no system TUN.
func TestLiveOfficialDomesticRuleUpdate(t *testing.T) {
	if os.Getenv("CROSSLINK_TEST_LIVE_RULES") != "1" {
		t.Skip("requires access to the official upstream rule files")
	}
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := appconfig.DefaultConfig()
	cfg.Core.Profile = ""
	cfg.Core.Rules = ""
	cfg.Core.TUNEnabled = false
	cfg.Core.MixedPort = 0
	cfg.Core.LogLevel = "error"
	cfg.Core.DomesticRuleAutoUpdate = true
	if localProxy := os.Getenv("CROSSLINK_TEST_RULES_PROXY_PORT"); localProxy != "" {
		var port int
		if _, err := fmt.Sscan(localProxy, &port); err != nil || port < 1 || port > 65535 {
			t.Fatal("bad test proxy port")
		}
		cfg.Core.Profile = filepath.Join(home, "proxy.json")
		if err := os.WriteFile(cfg.Core.Profile, []byte(fmt.Sprintf(`{"outbounds":[{"type":"http","tag":"qa-public","server":"127.0.0.1","server_port":%d}],"route":{"final":"qa-public"}}`, port)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := New(cfg)
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	if m.domesticUpdates == nil {
		t.Fatal("updater inactive")
	}
	deadline := time.After(50 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatal("no successful update before deadline")
		case <-tick.C:
			status := m.domesticUpdates.snapshot()
			all := len(status) == 2
			for _, s := range status {
				if s.Error != "" {
					t.Fatalf("%s: %s", s.Name, s.Error)
				}
				all = all && s.LastSuccess != 0
			}
			if all {
				return
			}
		}
	}
}
