//go:build darwin

package netroute

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/limauriga-ux/crosslink/internal/boundedexec"
	"golang.org/x/net/publicsuffix"
)

const splitDNSMarker = "# Managed by CrossLink. Do not edit.\n"

var (
	splitDNSResolverDir = "/etc/resolver"
	flushSplitDNSCache  = func() error {
		return errors.Join(
			boundedexec.Run("dscacheutil", "-flushcache"),
			boundedexec.Run("killall", "-HUP", "mDNSResponder"),
		)
	}
	splitDNSMu           sync.Mutex
	splitDNSFlushPending bool
)

// SyncManagedSplitDNS atomically reconciles CrossLink-owned macOS resolver
// files. Existing resolver files not owned by CrossLink are never replaced,
// except for an identical legacy file created by an older CrossLink build.
func SyncManagedSplitDNS(policies map[string][]netip.Addr) error {
	_, err := SyncManagedSplitDNSWithResult(policies)
	return err
}

// FlushDNSCache clears the macOS resolver/mDNS cache so a negative answer
// cached while a tunnel was down cannot outlive the reconnect.
func FlushDNSCache() error {
	splitDNSMu.Lock()
	defer splitDNSMu.Unlock()
	if err := flushSplitDNSCache(); err != nil {
		splitDNSFlushPending = true
		return err
	}
	splitDNSFlushPending = false
	return nil
}

// SyncManagedSplitDNSWithResult reports whether resolver files changed or a
// pending flush completed. The daemon uses this to avoid a duplicate cache
// flush when files already changed, while still flushing on reconnect when a
// resolver policy becomes active without changing any file.
func SyncManagedSplitDNSWithResult(policies map[string][]netip.Addr) (bool, error) {
	splitDNSMu.Lock()
	defer splitDNSMu.Unlock()
	desired := make(map[string][]byte, len(policies))
	for rawDomain, rawServers := range policies {
		domain, err := normalizeResolverDomain(rawDomain)
		if err != nil {
			// One unrepresentable suffix must not strand the previous tunnel's
			// resolver files: skip it and reconcile everything else. The abort
			// is reserved for filesystem faults below.
			log.Printf("[split-dns] skipping unusable suffix: %v", err)
			continue
		}
		servers := canonicalResolverServers(rawServers)
		if len(servers) == 0 {
			continue
		}
		desired[domain] = resolverContent(servers)
	}

	if err := os.MkdirAll(splitDNSResolverDir, 0o755); err != nil {
		return false, fmt.Errorf("create split DNS resolver directory: %w", err)
	}
	dirInfo, err := os.Lstat(splitDNSResolverDir)
	if err != nil {
		return false, fmt.Errorf("inspect split DNS resolver directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return false, fmt.Errorf("split DNS resolver path is not a real directory")
	}
	entries, err := os.ReadDir(splitDNSResolverDir)
	if err != nil {
		return false, fmt.Errorf("read split DNS resolver directory: %w", err)
	}

	existing := make(map[string][]byte, len(entries))
	owned := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		path := filepath.Join(splitDNSResolverDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return false, fmt.Errorf("inspect split DNS resolver %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if _, wanted := desired[name]; wanted {
				return false, fmt.Errorf("split DNS resolver %q is a symbolic link", name)
			}
			continue
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return false, fmt.Errorf("read split DNS resolver %q: %w", name, err)
		}
		existing[name] = content
		owned[name] = bytes.HasPrefix(content, []byte(splitDNSMarker))
	}

	for domain, content := range desired {
		if current, exists := existing[domain]; exists && !owned[domain] && !legacyResolverEquivalent(current, content) {
			return false, fmt.Errorf("split DNS resolver %q exists and is not managed by CrossLink", domain)
		}
	}

	changed := false
	for domain, content := range desired {
		if bytes.Equal(existing[domain], content) {
			continue
		}
		if err := writeResolverAtomic(filepath.Join(splitDNSResolverDir, domain), content); err != nil {
			return false, err
		}
		changed = true
	}
	for domain, isOwned := range owned {
		if !isOwned {
			continue
		}
		if _, keep := desired[domain]; keep {
			continue
		}
		if err := os.Remove(filepath.Join(splitDNSResolverDir, domain)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("remove stale split DNS resolver %q: %w", domain, err)
		}
		changed = true
	}
	if changed {
		splitDNSFlushPending = true
	}
	if splitDNSFlushPending {
		if err := flushSplitDNSCache(); err != nil {
			return false, fmt.Errorf("flush macOS DNS cache: %w", err)
		}
		splitDNSFlushPending = false
		return true, nil
	}
	return changed, nil
}

func normalizeResolverDomain(raw string) (string, error) {
	domain := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "."), ".")
	if domain == "" || strings.ContainsAny(domain, "/\\") {
		return "", fmt.Errorf("invalid split DNS domain %q", raw)
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("invalid split DNS domain %q", raw)
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", fmt.Errorf("invalid split DNS domain %q", raw)
			}
		}
	}
	if suffix, icann := publicsuffix.PublicSuffix(domain); icann && suffix == domain {
		return "", fmt.Errorf("split DNS domain %q is an ICANN public suffix", raw)
	}
	return domain, nil
}

func canonicalResolverServers(raw []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(raw))
	servers := make([]netip.Addr, 0, len(raw))
	for _, server := range raw {
		server = server.Unmap()
		if !server.IsValid() || server.IsUnspecified() || server.IsMulticast() {
			continue
		}
		if _, exists := seen[server]; exists {
			continue
		}
		seen[server] = struct{}{}
		servers = append(servers, server)
	}
	slices.SortFunc(servers, func(left, right netip.Addr) int { return left.Compare(right) })
	return servers
}

func resolverContent(servers []netip.Addr) []byte {
	var content strings.Builder
	content.WriteString(splitDNSMarker)
	for _, server := range servers {
		content.WriteString("nameserver ")
		content.WriteString(server.String())
		content.WriteByte('\n')
	}
	content.WriteString("port 53\ntimeout 2\n")
	return []byte(content.String())
}

func legacyResolverEquivalent(current, desired []byte) bool {
	strip := func(content []byte) []string {
		lines := make([]string, 0)
		for _, raw := range strings.Split(string(content), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lines = append(lines, line)
		}
		slices.Sort(lines)
		return lines
	}
	return slices.Equal(strip(current), strip(desired))
}

func writeResolverAtomic(path string, content []byte) (err error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".crosslink-resolver-*")
	if err != nil {
		return fmt.Errorf("create temporary split DNS resolver: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		temporary.Close()
		if err != nil {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err = temporary.Chmod(0o644); err != nil {
		return fmt.Errorf("set split DNS resolver permissions: %w", err)
	}
	if _, err = temporary.Write(content); err != nil {
		return fmt.Errorf("write split DNS resolver: %w", err)
	}
	if err = temporary.Sync(); err != nil {
		return fmt.Errorf("sync split DNS resolver: %w", err)
	}
	if err = temporary.Close(); err != nil {
		return fmt.Errorf("close split DNS resolver: %w", err)
	}
	if err = os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install split DNS resolver %q: %w", filepath.Base(path), err)
	}
	return nil
}
