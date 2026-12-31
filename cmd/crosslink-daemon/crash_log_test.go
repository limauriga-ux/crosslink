package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestCrashLogPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   filepath.Join("tmp", "crosslink.log"),
			want: filepath.Join("tmp", "crosslink-crash.log"),
		},
		{
			in:   filepath.Join("tmp", "daemon"),
			want: filepath.Join("tmp", "daemon-crash.log"),
		},
		{
			in:   filepath.Join("var", "log", "crosslink.log"),
			want: filepath.Join("var", "log", "crosslink-crash.log"),
		},
	}
	for _, tc := range cases {
		if got := crashLogPath(tc.in); got != tc.want {
			t.Errorf("crashLogPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestConfigureCrashOutputCreatesAndTruncatesOversizedFile(t *testing.T) {
	t.Cleanup(func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
	})

	dir := t.TempDir()
	crashPath := filepath.Join(dir, "crosslink-crash.log")

	if err := configureCrashOutput(crashPath); err != nil {
		t.Fatalf("configureCrashOutput(new) error: %v", err)
	}
	if _, err := os.Stat(crashPath); err != nil {
		t.Fatalf("expected crash file to exist: %v", err)
	}

	// Pre-populate beyond maxCrashLogBytes and verify it gets truncated on next setup.
	oversized := make([]byte, maxCrashLogBytes+1024)
	if err := os.WriteFile(crashPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := configureCrashOutput(crashPath); err != nil {
		t.Fatalf("configureCrashOutput(oversized) error: %v", err)
	}
	info, err := os.Stat(crashPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("oversized crash log size = %d, want 0 after truncation", info.Size())
	}
}
