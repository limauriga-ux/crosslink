// Package testutil holds filesystem fixtures shared across the Go test suites.
package testutil

import (
	"os"
	"runtime"
	"testing"
)

// SetHome redirects os.UserHomeDir without touching the real desktop profile.
func SetHome(t testing.TB, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", dir)
	}
}

// CheckMode verifies the file kind on every OS. Windows reports synthetic
// POSIX permissions; the only writable attribute Go exposes is read-only.
func CheckMode(t testing.TB, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode := info.Mode()
	if mode.Type() != want.Type() {
		t.Fatalf("%s type = %v, want %v", path, mode.Type(), want.Type())
	}
	mask := os.ModePerm
	if runtime.GOOS == "windows" {
		mask = 0o200
	}
	if mode&mask != want&mask {
		t.Fatalf("%s permissions = %o, want %o (mask %o)", path, mode.Perm(), want.Perm(), mask)
	}
}
