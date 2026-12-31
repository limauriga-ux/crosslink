package gui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/daemonipc"
)

//go:embed hotspot_windows.ps1
var hotspotScript string

type HotspotStatus struct {
	State     string `json:"state"`
	Interface string `json:"interface,omitempty"`
	SSID      string `json:"ssid,omitempty"`
	Clients   int    `json:"clients"`
	Limit     int    `json:"limit"`
	Error     string `json:"error,omitempty"`
}

type hotspotSession struct {
	changeMu sync.Mutex
	mu       sync.Mutex
	status   HotspotStatus
	password string
	input    io.WriteCloser
	done     chan struct{}
	closed   bool
}

type hotspotRequest struct {
	Action    string `json:"action"`
	Interface string `json:"interface"`
	Address   string `json:"address"`
	SSID      string `json:"ssid,omitempty"`
	Password  string `json:"password,omitempty"`
}

func hotspotCommand(ctx context.Context) *exec.Cmd {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, path, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", hotspotScript)
	hideWindow(cmd)
	return cmd
}

// Only the daemon can nominate a source. Windows checks the adapter type,
// address and connection profile again immediately before sharing.
func hotspotTarget(st VPNStatusResult, tun config.TUNConfig) (hotspotRequest, error) {
	if !st.OK || !st.CoreRunning || !st.TUNEnabled || st.SystemTUNInterface == "" || tun.IP == "" {
		return hotspotRequest{}, errors.New("NoTunnel")
	}
	if len(st.PublicRouteConflicts) != 0 || (tun.Name != "" && !strings.EqualFold(tun.Name, st.SystemTUNInterface)) {
		return hotspotRequest{}, errors.New("RouteConflict")
	}
	return hotspotRequest{Interface: st.SystemTUNInterface, Address: tun.IP}, nil
}

func (s *Service) hotspotSource() (hotspotRequest, error) {
	if runtime.GOOS != "windows" {
		return hotspotRequest{}, errors.New("Unsupported")
	}
	cfg, err := config.LoadConfig(s.configPath)
	if err != nil || !cfg.Core.TUNEnabled {
		return hotspotRequest{}, errors.New("NoTunnel")
	}
	return hotspotTarget(s.GetVPNStatus(), cfg.TUN)
}

func (s *Service) GetHotspotStatus() HotspotStatus {
	h := &s.hotspot
	h.mu.Lock()
	status := h.status
	h.mu.Unlock()
	if status.State == "" {
		status.State = "off"
	}
	return status
}

// CheckHotspot is a read-only capability check, not a request to enable Wi-Fi.
func (s *Service) CheckHotspot() HotspotStatus {
	if status := s.GetHotspotStatus(); status.State != "off" {
		return status
	}
	req, err := s.hotspotSource()
	if err != nil {
		return HotspotStatus{State: "off", Error: err.Error()}
	}
	return checkHotspot(req)
}

func checkHotspot(req hotspotRequest) HotspotStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := hotspotCommand(ctx)
	req.Action = "check"
	input, _ := json.Marshal(req)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	var result HotspotStatus
	if err != nil || json.Unmarshal(out, &result) != nil || result.State == "" {
		return HotspotStatus{State: "off", Error: "Unavailable"}
	}
	result.Interface = req.Interface
	return result
}

// GetHotspotPassword is separate from status so polling never carries a key.
func (s *Service) GetHotspotPassword(ssid string) string {
	h := &s.hotspot
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status.State == "on" && h.status.SSID == ssid {
		return h.password
	}
	return ""
}

func (r *hotspotRequest) setCredentials(ssid, password string) error {
	if ssid == "" {
		ssid = "CrossLink-" + rand.Text()[:5]
	} else if len(ssid) > 32 || !utf8.ValidString(ssid) || strings.TrimSpace(ssid) == "" || strings.IndexFunc(ssid, unicode.IsControl) >= 0 {
		return errors.New("InvalidSSID")
	}
	if password == "" {
		password = rand.Text()[:16]
	} else {
		if len(password) < 8 || len(password) > 63 || strings.TrimSpace(password) == "" {
			return errors.New("InvalidPassword")
		}
		for _, c := range password {
			if c < ' ' || c > '~' {
				return errors.New("InvalidPassword")
			}
		}
	}
	r.SSID, r.Password = ssid, password
	return nil
}

func (s *Service) StartHotspot(ssid, password string, reusePassword bool) HotspotStatus {
	h := &s.hotspot
	h.changeMu.Lock()
	defer h.changeMu.Unlock()
	req, err := s.hotspotSource()
	if err != nil {
		return HotspotStatus{State: "off", Error: err.Error()}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.done != nil {
		return h.status
	}
	if err := s.fillHotspotCredentials(&req, ssid, password, reusePassword); err != nil {
		return HotspotStatus{State: "ready", Interface: req.Interface, Error: err.Error()}
	}
	h.status = h.startLocked(req)
	return h.status
}

// A Windows tethering manager belongs to one adapter generation. Close that
// lease before a GUI-initiated rebuild, then bind only to the verified new TUN.
func (h *hotspotSession) withTunnelChange(change func() (*daemonipc.Response, error), source func() (hotspotRequest, error), launch func(hotspotRequest) HotspotStatus) (*daemonipc.Response, error) {
	h.changeMu.Lock()
	defer h.changeMu.Unlock()
	h.mu.Lock()
	if h.status.State != "on" && h.status.State != "starting" {
		h.mu.Unlock()
		return change()
	}
	ssid, password, done := h.status.SSID, h.password, h.done
	h.stopLocked()
	h.status.State = "restarting"
	h.mu.Unlock()
	select {
	case <-done:
	case <-time.After(25 * time.Second):
		h.mu.Lock()
		h.stopLocked()
		h.mu.Unlock()
		return nil, errors.New("Windows hotspot did not stop before network change")
	}

	resp, err := change()
	// A manual stop or app exit may revoke the lease during either IPC call.
	var req hotspotRequest
	var targetErr error
	if err == nil && resp.OK {
		req, targetErr = source()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.status.State != "restarting" {
		return resp, err
	}
	switch {
	case err != nil || !resp.OK:
		h.status = HotspotStatus{State: "off", Error: "TunnelChanged"}
	case targetErr != nil:
		h.status = HotspotStatus{State: "off", Error: targetErr.Error()}
	default:
		req.SSID, req.Password = ssid, password
		h.status = launch(req)
	}
	return resp, err
}

func (h *hotspotSession) startLocked(req hotspotRequest) HotspotStatus {
	req.Action = "start"
	cmd := hotspotCommand(context.Background())
	in, err := cmd.StdinPipe()
	if err != nil {
		return HotspotStatus{State: "off", Error: "Unavailable"}
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return HotspotStatus{State: "off", Error: "Unavailable"}
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return HotspotStatus{State: "off", Error: "Unavailable"}
	}
	h.input = in
	h.done = make(chan struct{})
	h.password = req.Password
	// No user input or credentials on the command line, in a file or in logs.
	if err := json.NewEncoder(in).Encode(req); err != nil {
		in.Close()
	}
	go h.observe(cmd, out)
	return HotspotStatus{State: "starting", Interface: req.Interface, SSID: req.SSID}
}

func (h *hotspotSession) observe(cmd *exec.Cmd, out io.Reader) {
	problem := "Interrupted"
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		var update HotspotStatus
		if json.Unmarshal(scanner.Bytes(), &update) != nil {
			continue
		}
		if update.State == "off" {
			problem = update.Error
		} else if update.State == "on" {
			h.mu.Lock()
			if h.status.State == "starting" || h.status.State == "on" {
				h.status.State = "on"
				h.status.Clients, h.status.Limit = update.Clients, update.Limit
			}
			h.mu.Unlock()
		}
	}
	if err := cmd.Wait(); err != nil {
		problem = "Interrupted"
	}
	h.finish(problem)
}

func (h *hotspotSession) finish(problem string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status.State != "restarting" || problem != "" {
		h.status = HotspotStatus{State: "off", Error: problem}
	}
	h.input = nil
	h.password = ""
	close(h.done)
	h.done = nil
}

func (h *hotspotSession) stopLocked() {
	if h.done != nil {
		h.status.State = "stopping"
	} else if h.status.State == "restarting" {
		h.status = HotspotStatus{State: "off"}
	}
	if h.input != nil {
		h.input.Close()
		h.input = nil
		h.password = ""
	}
}

func (s *Service) StopHotspot() HotspotStatus {
	h := &s.hotspot
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopLocked()
	if h.done == nil {
		return HotspotStatus{State: "off"}
	}
	return h.status
}

// Wails calls this on application exit, not when hiding the window to tray.
func (s *Service) ServiceShutdown() error {
	h := &s.hotspot
	h.mu.Lock()
	h.closed = true
	h.stopLocked()
	done := h.done
	h.mu.Unlock()
	if done != nil {
		select {
		case <-done:
			if problem := s.GetHotspotStatus().Error; problem != "" {
				return errors.New("hotspot: " + problem)
			}
		case <-time.After(25 * time.Second):
			return errors.New("Windows hotspot shutdown has not completed")
		}
	}
	return nil
}
