package core

import (
	"log"
	"strings"

	boxlog "github.com/sagernet/sing-box/log"
)

// singBoxLogBridge forwards embedded sing-box log messages into Go's standard
// logger (which the daemon routes to its rotating crosslink.log). Without this
// bridge, Windows services — which have no attached console stderr — drop all
// sing-box / sing-openvpn / wintun / network-monitor diagnostics.
type singBoxLogBridge struct {
	maxLevel boxlog.Level
	sink     func(format string, args ...any)
}

func newSingBoxLogBridge(levelName string) *singBoxLogBridge {
	level := boxlog.LevelInfo
	if parsed, err := boxlog.ParseLevel(strings.TrimSpace(levelName)); err == nil {
		level = parsed
	}
	return &singBoxLogBridge{
		maxLevel: level,
		sink:     log.Printf,
	}
}

func (b *singBoxLogBridge) WriteMessage(level boxlog.Level, message string) {
	if b == nil || level > b.maxLevel {
		return
	}
	clean := strings.TrimSpace(stripANSI(message))
	if clean == "" {
		return
	}
	sink := b.sink
	if sink == nil {
		sink = log.Printf
	}
	sink("[sing-box] %s", clean)
}

// stripANSI removes ANSI CSI escape sequences (e.g. "\x1b[36m", "\x1b[0m")
// emitted by sing-box's platformFormatter so log files stay plain text.
func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7e) {
				i++
			}
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}
