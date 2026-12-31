//go:build !windows

package gui

import "errors"

func protectHotspot([]byte, bool) ([]byte, error) {
	return nil, errors.New("hotspot settings require Windows")
}
