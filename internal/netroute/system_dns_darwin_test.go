//go:build darwin

package netroute

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSystemDNS struct {
	servers map[string][]string
	sets    int
}

func useFakeSystemDNS(t *testing.T, initial map[string][]string) (*fakeSystemDNS, *int) {
	t.Helper()
	previousCan := systemDNSCanConfigure
	previousNetworksetup := systemDNSNetworksetup
	previousRoute := systemDNSDefaultRoute
	previousFlush := systemDNSFlushCache
	previousState := systemDNSStatePath
	t.Cleanup(func() {
		systemDNSCanConfigure = previousCan
		systemDNSNetworksetup = previousNetworksetup
		systemDNSDefaultRoute = previousRoute
		systemDNSFlushCache = previousFlush
		systemDNSStatePath = previousState
	})
	if err := ConfigureSystemDNSState(filepath.Join(t.TempDir(), "system-dns.json")); err != nil {
		t.Fatal(err)
	}
	fake := &fakeSystemDNS{servers: make(map[string][]string, len(initial))}
	for service, servers := range initial {
		fake.servers[service] = append([]string(nil), servers...)
	}
	flushes := 0
	systemDNSCanConfigure = func() bool { return true }
	systemDNSDefaultRoute = func() ([]byte, error) {
		return []byte("destination: default\ngateway: 10.0.0.1\ninterface: en0\n"), nil
	}
	systemDNSNetworksetup = func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, errors.New("missing command")
		}
		switch args[0] {
		case "-listnetworkserviceorder":
			return []byte("(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB LAN\n(Hardware Port: USB LAN, Device: en7)\n"), nil
		case "-getdnsservers":
			if len(args) < 2 {
				return nil, errors.New("missing service")
			}
			servers := fake.servers[args[1]]
			if len(servers) == 0 {
				return []byte("There aren't any DNS Servers set on " + args[1] + ".\n"), nil
			}
			return []byte(strings.Join(servers, "\n") + "\n"), nil
		case "-setdnsservers":
			if len(args) < 3 {
				return nil, errors.New("missing service or server")
			}
			service := args[1]
			if _, known := fake.servers[service]; !known {
				return nil, errors.New("unknown service")
			}
			fake.sets++
			if len(args) == 3 && args[2] == "Empty" {
				fake.servers[service] = nil
				return nil, nil
			}
			fake.servers[service] = append([]string(nil), args[2:]...)
			return nil, nil
		default:
			return nil, errors.New("unexpected networksetup command")
		}
	}
	systemDNSFlushCache = func() error {
		flushes++
		return nil
	}
	return fake, &flushes
}

func TestSystemDNSOverridePersistsRestoresAndIsIdempotent(t *testing.T) {
	fake, flushes := useFakeSystemDNS(t, map[string][]string{
		"Wi-Fi":   {"10.0.0.53", "10.0.0.54"},
		"USB LAN": nil,
	})
	if err := ApplySystemDNS("172.30.77.2"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fake.servers["Wi-Fi"], ","); got != "172.30.77.2" {
		t.Fatalf("applied Wi-Fi DNS = %q", got)
	}
	if fake.sets != 1 || *flushes != 1 {
		t.Fatalf("apply sets=%d flushes=%d", fake.sets, *flushes)
	}
	path, err := systemDNSStatePathLocked()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("system DNS state missing: %v", err)
	}
	if err := ApplySystemDNS("172.30.77.2"); err != nil {
		t.Fatal(err)
	}
	if fake.sets != 1 || *flushes != 1 {
		t.Fatalf("idempotent apply sets=%d flushes=%d", fake.sets, *flushes)
	}
	if err := RestoreSystemDNS(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fake.servers["Wi-Fi"], ","); got != "10.0.0.53,10.0.0.54" {
		t.Fatalf("restored Wi-Fi DNS = %q", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state survived restore: %v", err)
	}
	if fake.sets != 2 || *flushes != 2 {
		t.Fatalf("restore sets=%d flushes=%d", fake.sets, *flushes)
	}
	if err := RestoreSystemDNS(); err != nil {
		t.Fatal(err)
	}
	if fake.sets != 2 || *flushes != 2 {
		t.Fatalf("no-op restore sets=%d flushes=%d", fake.sets, *flushes)
	}
}

func TestSystemDNSRestoresDHCPEmptyAndRecoversStaleOverride(t *testing.T) {
	fake, flushes := useFakeSystemDNS(t, map[string][]string{"Wi-Fi": nil})
	if err := ApplySystemDNS("172.30.77.2"); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: only the persisted state survives, and the next daemon
	// startup restores DHCP Empty before applying a new core generation.
	systemDNSCanConfigure = func() bool { return true }
	if err := RestoreSystemDNS(); err != nil {
		t.Fatal(err)
	}
	if fake.servers["Wi-Fi"] != nil {
		t.Fatalf("DHCP Wi-Fi DNS was not restored to Empty: %#v", fake.servers["Wi-Fi"])
	}
	if fake.sets != 2 || *flushes != 2 {
		t.Fatalf("crash recovery sets=%d flushes=%d", fake.sets, *flushes)
	}
}

func TestParseNetworkServiceOrder(t *testing.T) {
	got := parseNetworkServiceOrder("(1) iPhone USB\n(Hardware Port: iPhone USB, Device: en10)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n")
	if got["en10"] != "iPhone USB" || got["en0"] != "Wi-Fi" || len(got) != 2 {
		t.Fatalf("services = %#v", got)
	}
}
