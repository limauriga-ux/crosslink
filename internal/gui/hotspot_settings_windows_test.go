package gui

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestHotspotWindowsPreferences(t *testing.T) {
	const name = "\u5bb6\u5ead;WiFi"
	const password = " z:9;Test,\\! "
	const dirVar = "CROSSLINK_TEST_SETTINGS_DIR"
	if dir := os.Getenv(dirVar); dir != "" {
		s := NewService(Options{ConfigPath: filepath.Join(dir, "config.json")})
		saved, err := s.GetHotspotSettings()
		if err != nil || saved.SSID != name {
			t.Fatal("saved SSID not restored")
		}
		var req hotspotRequest
		if err := s.fillHotspotCredentials(&req, saved.SSID, "", true); err != nil || req.Password != password {
			t.Fatal("saved key did not survive process restart")
		}
		return
	}
	dir := filepath.Join(t.TempDir(), ".crosslink")
	s := NewService(Options{ConfigPath: filepath.Join(dir, "config.json")})
	if initial, err := s.GetHotspotSettings(); err != nil || initial.SSID != "" {
		t.Fatal("unexpected initial preferences")
	}
	saved, err := s.SaveHotspotSettings(name, password, false)
	if err != nil || saved.SSID != name {
		t.Fatalf("save failed: %v", err)
	}
	file := filepath.Join(dir, hotspotSettingsFile)
	ciphertext, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(name)) || bytes.Contains(ciphertext, []byte("Test,")) {
		t.Fatal("unprotected credentials")
	}
	metadata, err := json.Marshal(saved)
	if err != nil || bytes.Contains(metadata, []byte("Test,")) {
		t.Fatal("preferences returned a key")
	}
	if _, err := s.SaveHotspotSettings(name, "short", false); err == nil {
		t.Fatal("invalid edit replaced saved password")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHotspotWindowsPreferences$")
	cmd.Env = append(os.Environ(), dirVar+"="+dir)
	if err := cmd.Run(); err != nil {
		t.Fatalf("cross-process restore: %v", err)
	}
	if _, err := s.SaveHotspotSettings("New", "", true); err != nil {
		t.Fatal(err)
	}
	creds, err := s.readHotspotCredentials()
	if err != nil || creds.SSID != "New" || creds.Password != password {
		t.Fatal("renaming changed the stored key")
	}
	s.hotspot.status = HotspotStatus{State: "on", SSID: "Temporary"}
	s.hotspot.password = "generated-test-key"
	if _, err := s.SaveCurrentHotspotSettings(); err != nil {
		t.Fatal(err)
	}
	creds, err = s.readHotspotCredentials()
	if err != nil || creds.SSID != "Temporary" || creds.Password != s.hotspot.password {
		t.Fatal("current session was not saved")
	}
	if err := os.WriteFile(file, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHotspotSettings(); err == nil {
		t.Fatal("corrupt credentials were accepted")
	}
	if err := s.ClearHotspotSettings(); err != nil {
		t.Fatal(err)
	}
	if saved, err := s.GetHotspotSettings(); err != nil || saved.SSID != "" {
		t.Fatal("settings were not cleared")
	}
	if err := s.fillHotspotCredentials(&hotspotRequest{}, name, "", true); err == nil {
		t.Fatal("missing key was silently randomized")
	}
	if s.GetHotspotPassword("Temporary") != "generated-test-key" {
		t.Fatal("forgetting changed the active password")
	}
}
