package gui

import (
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/daemonipc"
)

func TestHotspotCredentials(t *testing.T) {
	name := strings.Repeat("\u7f51", 10) + "42" // 32 UTF-8 bytes
	key := " a:b;\\,\" "
	for _, tc := range []struct{ name, password, problem string }{
		{"", "", ""},
		{name, "", ""},
		{"", key, ""},
		{name, "12345678", ""},
		{"Lab;Desk", strings.Repeat("z", 63), ""},
		{name + "x", key, "InvalidSSID"},
		{" \t", key, "InvalidSSID"},
		{"   ", key, "InvalidSSID"},
		{"Lab\nWiFi", key, "InvalidSSID"},
		{"Lab", "1234567", "InvalidPassword"},
		{"Lab", strings.Repeat("a", 64), "InvalidPassword"},
		{"Lab", "1234567\n", "InvalidPassword"},
		{"Lab", "1234567\u7f51", "InvalidPassword"},
		{"Lab", "        ", "InvalidPassword"},
	} {
		var req hotspotRequest
		err := req.setCredentials(tc.name, tc.password)
		if tc.problem != "" {
			if err == nil || err.Error() != tc.problem || req.Password != "" {
				t.Fatalf("expected %s, got %v", tc.problem, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if tc.name == "" && !strings.HasPrefix(req.SSID, "CrossLink-") || tc.name != "" && req.SSID != tc.name {
			t.Fatal("incorrect generated or custom SSID")
		}
		if tc.password == "" && len(req.Password) != 16 || tc.password != "" && req.Password != tc.password {
			t.Fatal("incorrect generated or custom password")
		}
	}
}

func TestHotspotRequiresOwnedTunnel(t *testing.T) {
	tun := config.TUNConfig{Name: "Work TUN", IP: "198.18.0.1"}
	live := VPNStatusResult{OK: true, CoreRunning: true, TUNEnabled: true, SystemTUNInterface: tun.Name}
	req, err := hotspotTarget(live, tun)
	if err != nil || req.Interface != tun.Name || req.Address != tun.IP {
		t.Fatalf("wrong source: %+v: %v", req, err)
	}
	for _, change := range []func(*VPNStatusResult){
		func(st *VPNStatusResult) { st.OK = false },
		func(st *VPNStatusResult) { st.CoreRunning = false },
		func(st *VPNStatusResult) { st.TUNEnabled = false },
		func(st *VPNStatusResult) { st.SystemTUNInterface = "" },
		func(st *VPNStatusResult) { st.SystemTUNInterface = "WLAN" },
		func(st *VPNStatusResult) { st.PublicRouteConflicts = []string{"other"} },
	} {
		bad := live
		change(&bad)
		if _, err := hotspotTarget(bad, tun); err == nil {
			t.Fatalf("unsafe sharing source accepted: %+v", bad)
		}
	}
}

func TestHotspotLeaseAcrossTunnelChange(t *testing.T) {
	for _, mode := range []string{"success", "manual stop", "app exit", "no tunnel", "failed change", "stop failed"} {
		t.Run(mode, func(t *testing.T) {
			s := new(Service)
			h := &s.hotspot
			reader, writer := io.Pipe()
			defer reader.Close()
			h.input, h.done = writer, make(chan struct{})
			h.status = HotspotStatus{State: "on", SSID: "Session", Interface: "Old"}
			h.password = "original-test-key"
			go func() {
				_, _ = io.Copy(io.Discard, reader)
				if mode == "stop failed" {
					h.finish("StopFailed")
				} else {
					h.finish("")
				}
			}()
			change := func() (*daemonipc.Response, error) {
				if mode == "manual stop" {
					s.StopHotspot()
				}
				if mode == "app exit" {
					_ = s.ServiceShutdown()
				}
				return &daemonipc.Response{OK: mode != "failed change"}, nil
			}
			source := func() (hotspotRequest, error) {
				if mode == "no tunnel" {
					return hotspotTarget(VPNStatusResult{}, config.TUNConfig{})
				}
				return hotspotRequest{Interface: "New", Address: "198.18.0.1"}, nil
			}
			var resumed hotspotRequest
			resp, err := h.withTunnelChange(change, source, func(req hotspotRequest) HotspotStatus {
				resumed = req
				return HotspotStatus{State: "starting", SSID: req.SSID, Interface: req.Interface}
			})
			if err != nil || resp.OK != (mode != "failed change") {
				t.Fatalf("tunnel response changed: %v, %v", resp, err)
			}
			if mode == "success" {
				if resumed.SSID != "Session" || resumed.Password != "original-test-key" || resumed.Interface != "New" || resumed.Address != "198.18.0.1" {
					t.Fatal("did not rebind original credentials to new TUN")
				}
			} else if resumed.SSID != "" || s.GetHotspotStatus().State != "off" {
				t.Fatal("sharing resumed without a live lease and verified TUN")
			}
		})
	}
}

func TestHotspotShutdownRevokesAccess(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	s := new(Service)
	s.hotspot = hotspotSession{status: HotspotStatus{State: "on", SSID: "Current"}, password: "one-session", input: writer, done: make(chan struct{})}
	if s.GetHotspotPassword("Expired") != "" || s.GetHotspotPassword("Current") == "" {
		t.Fatal("key must belong to the current session only")
	}
	exit := make(chan error, 1)
	go func() { exit <- s.ServiceShutdown() }()
	if _, err := reader.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected shutdown to close the hotspot lease: %v", err)
	}
	if s.StopHotspot().State != "stopping" || s.GetHotspotPassword("Current") != "" {
		t.Fatal("a stopping session still supplies a password or reports active")
	}
	close(s.hotspot.done)
	select {
	case err := <-exit:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown stuck after the lease was released")
	}
}

// Opt-in: requires a running daemon, never calls StartTetheringAsync.
func TestHotspotWindowsCapability(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("CROSSLINK_TEST_HOTSPOT_CHECK") != "1" {
		t.Skip("requires a Windows 11 host with the CrossLink adapter up")
	}
	s := NewService(Options{})
	st := s.CheckHotspot()
	if st.State != "ready" || st.Limit < 1 || st.Interface == "" {
		t.Fatalf("hotspot capability: state=%q error=%q limit=%d", st.State, st.Error, st.Limit)
	}
	t.Logf("Hotspot capability: %s, client limit=%d", st.State, st.Limit)
	if got := checkHotspot(hotspotRequest{Interface: st.Interface, Address: "192.0.2.150"}); got.Error != "NoTunnel" {
		t.Fatalf("wrong TUN address accepted: %+v", got)
	}
}
