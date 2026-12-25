//go:build darwin

package netroute

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useSplitDNSTestDir(t *testing.T) (string, *int) {
	t.Helper()
	previousDir := splitDNSResolverDir
	previousFlush := flushSplitDNSCache
	previousPending := splitDNSFlushPending
	dir := t.TempDir()
	flushes := 0
	splitDNSFlushPending = false
	splitDNSResolverDir = dir
	flushSplitDNSCache = func() error {
		flushes++
		return nil
	}
	t.Cleanup(func() {
		splitDNSResolverDir = previousDir
		flushSplitDNSCache = previousFlush
		splitDNSFlushPending = previousPending
	})
	return dir, &flushes
}

func TestSyncManagedSplitDNSAdoptsLegacyAndRemovesOnlyOwnedFiles(t *testing.T) {
	dir, flushes := useSplitDNSTestDir(t)
	legacy := []byte("nameserver 10.0.1.88\nport 53\ntimeout 2\n")
	if err := os.WriteFile(filepath.Join(dir, "org.example"), legacy, 0o644); err != nil {
		t.Fatal(err)
	}
	custom := []byte("nameserver 192.0.2.53\n")
	if err := os.WriteFile(filepath.Join(dir, "custom.example"), custom, 0o644); err != nil {
		t.Fatal(err)
	}

	policies := map[string][]netip.Addr{
		".org.example.":     {netip.MustParseAddr("10.0.1.88")},
		"affiliate.example": {netip.MustParseAddr("10.0.5.21"), netip.MustParseAddr("10.0.5.20")},
	}
	if err := SyncManagedSplitDNS(policies); err != nil {
		t.Fatal(err)
	}
	if *flushes != 1 {
		t.Fatalf("flushes = %d, want 1", *flushes)
	}
	installed, err := os.ReadFile(filepath.Join(dir, "org.example"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(installed), splitDNSMarker) || !strings.Contains(string(installed), "nameserver 10.0.1.88") {
		t.Fatalf("installed resolver = %q", installed)
	}
	if preserved, err := os.ReadFile(filepath.Join(dir, "custom.example")); err != nil || string(preserved) != string(custom) {
		t.Fatalf("custom resolver changed: content=%q err=%v", preserved, err)
	}

	if err := SyncManagedSplitDNS(policies); err != nil {
		t.Fatal(err)
	}
	if *flushes != 1 {
		t.Fatalf("unchanged policy flushed cache: %d", *flushes)
	}

	delete(policies, ".org.example.")
	if err := SyncManagedSplitDNS(policies); err != nil {
		t.Fatal(err)
	}
	if *flushes != 2 {
		t.Fatalf("stale removal flushes = %d, want 2", *flushes)
	}
	if _, err := os.Stat(filepath.Join(dir, "org.example")); !os.IsNotExist(err) {
		t.Fatalf("stale managed resolver still exists: %v", err)
	}
	if preserved, err := os.ReadFile(filepath.Join(dir, "custom.example")); err != nil || string(preserved) != string(custom) {
		t.Fatalf("custom resolver removed: content=%q err=%v", preserved, err)
	}
}

// The daemon reconciles an empty policy before anything connects, to clear
// resolver files a crashed predecessor left pointing at an unreachable
// corporate DNS. Foreign resolver files must survive that sweep.
func TestSyncManagedSplitDNSSweepsAllOwnedFilesForEmptyPolicy(t *testing.T) {
	dir, flushes := useSplitDNSTestDir(t)
	owned := []byte(splitDNSMarker + "nameserver 10.0.1.88\nport 53\ntimeout 2\n")
	if err := os.WriteFile(filepath.Join(dir, "org.example"), owned, 0o644); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("nameserver 192.0.2.53\n")
	if err := os.WriteFile(filepath.Join(dir, "custom.example"), foreign, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := SyncManagedSplitDNS(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "org.example")); !os.IsNotExist(err) {
		t.Fatalf("stale managed resolver survived the sweep: %v", err)
	}
	if preserved, err := os.ReadFile(filepath.Join(dir, "custom.example")); err != nil || string(preserved) != string(foreign) {
		t.Fatalf("foreign resolver changed: content=%q err=%v", preserved, err)
	}
	if *flushes != 1 {
		t.Fatalf("sweep flushes = %d, want 1", *flushes)
	}
}

func TestSyncManagedSplitDNSReportsChangesAndFlushDNSCache(t *testing.T) {
	_, flushes := useSplitDNSTestDir(t)
	policy := map[string][]netip.Addr{"corp.example": {netip.MustParseAddr("10.0.0.53")}}
	changed, err := SyncManagedSplitDNSWithResult(policy)
	if err != nil || !changed || *flushes != 1 {
		t.Fatalf("first sync: changed=%v flushes=%d err=%v", changed, *flushes, err)
	}
	changed, err = SyncManagedSplitDNSWithResult(policy)
	if err != nil || changed || *flushes != 1 {
		t.Fatalf("unchanged sync: changed=%v flushes=%d err=%v", changed, *flushes, err)
	}
	if err := FlushDNSCache(); err != nil || *flushes != 2 {
		t.Fatalf("explicit flush: flushes=%d err=%v", *flushes, err)
	}
}

func TestSyncManagedSplitDNSRetriesFailedCacheFlush(t *testing.T) {
	useSplitDNSTestDir(t)
	attempts := 0
	flushSplitDNSCache = func() error {
		attempts++
		if attempts == 1 {
			return errors.New("temporary failure")
		}
		return nil
	}
	policy := map[string][]netip.Addr{"corp.example": {netip.MustParseAddr("10.0.0.53")}}
	if err := SyncManagedSplitDNS(policy); err == nil || !strings.Contains(err.Error(), "temporary failure") {
		t.Fatalf("first error = %v", err)
	}
	if err := SyncManagedSplitDNS(policy); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
	if err := SyncManagedSplitDNS(policy); err != nil {
		t.Fatalf("unchanged: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("unchanged policy retried successful flush: %d", attempts)
	}
}

func TestSyncManagedSplitDNSRejectsConflictsSymlinksAndPublicSuffixes(t *testing.T) {
	dir, flushes := useSplitDNSTestDir(t)
	conflictPath := filepath.Join(dir, "org.example")
	conflict := []byte("nameserver 192.0.2.53\n")
	if err := os.WriteFile(conflictPath, conflict, 0o644); err != nil {
		t.Fatal(err)
	}
	policy := map[string][]netip.Addr{"org.example": {netip.MustParseAddr("10.0.1.88")}}
	if err := SyncManagedSplitDNS(policy); err == nil || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("conflict error = %v", err)
	}
	if current, err := os.ReadFile(conflictPath); err != nil || string(current) != string(conflict) {
		t.Fatalf("conflicting resolver changed: content=%q err=%v", current, err)
	}
	if *flushes != 0 {
		t.Fatalf("conflict flushed cache: %d", *flushes)
	}

	if err := os.Remove(conflictPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, conflictPath); err != nil {
		t.Fatal(err)
	}
	if err := SyncManagedSplitDNS(policy); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink error = %v", err)
	}

	mixed := map[string][]netip.Addr{
		"cn":             {netip.MustParseAddr("114.114.114.114")},
		"tenant.example": {netip.MustParseAddr("10.0.1.88")},
	}
	if err := SyncManagedSplitDNS(mixed); err != nil {
		t.Fatalf("public suffix blocked sync: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cn")); !os.IsNotExist(err) {
		t.Fatalf("public suffix resolver installed: %v", err)
	}
	installed, err := os.ReadFile(filepath.Join(dir, "tenant.example"))
	if err != nil || !strings.Contains(string(installed), "nameserver 10.0.1.88") {
		t.Fatalf("enterprise resolver = %q, err = %v", installed, err)
	}
}

func TestSyncManagedSplitDNSRejectsResolverFileSymlink(t *testing.T) {
	dir, flushes := useSplitDNSTestDir(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("do not replace"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "corp.example")); err != nil {
		t.Fatal(err)
	}
	err := SyncManagedSplitDNS(map[string][]netip.Addr{"corp.example": {netip.MustParseAddr("10.0.0.53")}})
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("error = %v", err)
	}
	content, readErr := os.ReadFile(target)
	if readErr != nil || string(content) != "do not replace" {
		t.Fatalf("target content = %q, error = %v", content, readErr)
	}
	if *flushes != 0 {
		t.Fatalf("flushes = %d, want 0", *flushes)
	}
}

func TestSyncManagedSplitDNSRejectsResolverDirectorySymlink(t *testing.T) {
	previousDir := splitDNSResolverDir
	previousFlush := flushSplitDNSCache
	t.Cleanup(func() {
		splitDNSResolverDir = previousDir
		flushSplitDNSCache = previousFlush
	})
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "resolver")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	splitDNSResolverDir = link
	flushSplitDNSCache = func() error { return nil }
	err := SyncManagedSplitDNS(map[string][]netip.Addr{"corp.example": {netip.MustParseAddr("10.0.0.53")}})
	if err == nil || !strings.Contains(err.Error(), "not a real directory") {
		t.Fatalf("error = %v", err)
	}
	entries, readErr := os.ReadDir(target)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("target entries = %v, error = %v", entries, readErr)
	}
}
