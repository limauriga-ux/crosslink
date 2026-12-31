package gui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/limauriga-ux/crosslink/internal/managedfs"
)

const hotspotSettingsFile = "hotspot.dat"

// Only return the SSID to the settings form. The saved key stays in Go.
type HotspotSettings struct {
	SSID string `json:"ssid"`
}

type hotspotCredentials struct {
	SSID     string
	Password string
}

func (s *Service) readHotspotCredentials() (hotspotCredentials, error) {
	dir := s.runtimePaths.DataDir
	root, err := managedfs.Open(dir, false)
	if err != nil {
		return hotspotCredentials{}, err
	}
	defer root.Close()
	data, err := root.ReadFile(filepath.Join(dir, hotspotSettingsFile), 8192)
	if err != nil {
		return hotspotCredentials{}, err
	}
	plain, err := protectHotspot(data, true)
	if err != nil {
		return hotspotCredentials{}, err
	}
	defer clear(plain)
	var creds hotspotCredentials
	if json.Unmarshal(plain, &creds) != nil || creds.SSID == "" || creds.Password == "" {
		return hotspotCredentials{}, errors.New("invalid hotspot settings")
	}
	return creds, nil
}

func (s *Service) GetHotspotSettings() (HotspotSettings, error) {
	creds, err := s.readHotspotCredentials()
	if errors.Is(err, os.ErrNotExist) {
		return HotspotSettings{}, nil
	}
	return HotspotSettings{SSID: creds.SSID}, err
}

func (s *Service) fillHotspotCredentials(req *hotspotRequest, ssid, password string, reusePassword bool) error {
	if reusePassword {
		creds, err := s.readHotspotCredentials()
		if err != nil {
			return errors.New("SavedKeyUnavailable")
		}
		password = creds.Password
	}
	return req.setCredentials(ssid, password)
}

func (s *Service) SaveHotspotSettings(ssid, password string, reusePassword bool) (HotspotSettings, error) {
	var req hotspotRequest
	if err := s.fillHotspotCredentials(&req, ssid, password, reusePassword); err != nil {
		return HotspotSettings{}, err
	}
	return s.storeHotspotCredentials(hotspotCredentials{SSID: req.SSID, Password: req.Password})
}

func (s *Service) SaveCurrentHotspotSettings() (HotspotSettings, error) {
	h := &s.hotspot
	h.mu.Lock()
	if h.status.State != "on" {
		h.mu.Unlock()
		return HotspotSettings{}, errors.New("hotspot is not active")
	}
	creds := hotspotCredentials{SSID: h.status.SSID, Password: h.password}
	h.mu.Unlock()
	return s.storeHotspotCredentials(creds)
}

func (s *Service) storeHotspotCredentials(creds hotspotCredentials) (HotspotSettings, error) {
	plain, err := json.Marshal(creds)
	if err != nil {
		return HotspotSettings{}, err
	}
	defer clear(plain)
	ciphertext, err := protectHotspot(plain, false)
	if err != nil {
		return HotspotSettings{}, err
	}
	dir := s.runtimePaths.DataDir
	root, err := managedfs.Open(dir, true)
	if err != nil {
		return HotspotSettings{}, err
	}
	defer root.Close()
	if err := root.WriteFileAtomic(filepath.Join(dir, hotspotSettingsFile), ciphertext, 0600); err != nil {
		return HotspotSettings{}, err
	}
	return HotspotSettings{SSID: creds.SSID}, nil
}

func (s *Service) ClearHotspotSettings() error {
	dir := s.runtimePaths.DataDir
	root, err := managedfs.Open(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(filepath.Join(dir, hotspotSettingsFile))
}
