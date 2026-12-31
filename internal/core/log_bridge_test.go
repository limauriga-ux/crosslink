package core

import (
	"fmt"
	"strings"
	"testing"

	boxlog "github.com/sagernet/sing-box/log"
)

func TestSingBoxLogBridgeFiltersAndStripsANSI(t *testing.T) {
	var lines []string
	bridge := newSingBoxLogBridge("info")
	bridge.sink = func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	// Debug and trace are above LevelInfo numerically and must be filtered out.
	bridge.WriteMessage(boxlog.LevelDebug, "DEBUG[0001] verbose packet detail")
	bridge.WriteMessage(boxlog.LevelTrace, "TRACE[0001] trace detail")
	if len(lines) != 0 {
		t.Fatalf("expected debug/trace to be filtered at info level, got %v", lines)
	}

	// Colored info/warn/error lines should be forwarded as plain text.
	bridge.WriteMessage(boxlog.LevelInfo, "\x1b[36mINFO\x1b[0m[0003] \x1b[38;5;45m[12 0ms]\x1b[0m network: updated default interface WLAN\n")
	bridge.WriteMessage(boxlog.LevelWarn, "\x1b[33mWARN\x1b[0m[0004] openvpn: session restart\n")
	bridge.WriteMessage(boxlog.LevelError, "   ")

	if len(lines) != 2 {
		t.Fatalf("got %d lines (%v), want 2", len(lines), lines)
	}
	if lines[0] != "[sing-box] INFO[0003] [12 0ms] network: updated default interface WLAN" {
		t.Fatalf("line 0 = %q", lines[0])
	}
	if lines[1] != "[sing-box] WARN[0004] openvpn: session restart" {
		t.Fatalf("line 1 = %q", lines[1])
	}
	for _, line := range lines {
		if strings.ContainsRune(line, '\x1b') {
			t.Fatalf("ANSI escape leaked into log line: %q", line)
		}
	}
}

func TestSingBoxLogBridgeDefaultLevelFallback(t *testing.T) {
	bridge := newSingBoxLogBridge("not-a-real-level")
	if bridge.maxLevel != boxlog.LevelInfo {
		t.Fatalf("maxLevel = %d, want LevelInfo (%d)", bridge.maxLevel, boxlog.LevelInfo)
	}
}
