//go:build darwin

package netroute

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseDHCPDNSServers(t *testing.T) {
	packet := `op = BOOTREPLY
options:
domain_name_server (ip_mult): {10.35.227.4, 10.35.227.5}
domain_name_server (ip_mult): {10.35.227.4, 10.35.227.6}
`
	got := parseDHCPDNSServers(packet)
	want := []string{"10.35.227.4", "10.35.227.5", "10.35.227.6"}
	if len(got) != len(want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
	for index := range want {
		if got[index].String() != want[index] {
			t.Fatalf("servers = %v, want %v", got, want)
		}
	}
	if got := parseDHCPDNSServers("domain_name_server (ip_mult): {}\n"); len(got) != 0 {
		t.Fatalf("empty DHCP DNS = %v", got)
	}
}

func TestCurrentLocalDNSServersPrefersSavedManualDNS(t *testing.T) {
	useFakeSystemDNS(t, map[string][]string{
		"Wi-Fi":   {"10.0.0.53", "10.0.0.54"},
		"USB LAN": nil,
	})
	previousIPConfig := systemDNSIPConfig
	systemDNSIPConfig = func(args ...string) ([]byte, error) {
		return []byte("domain_name_server (ip_mult): {10.99.0.1}\n"), nil
	}
	defer func() { systemDNSIPConfig = previousIPConfig }()
	if err := ApplySystemDNS("172.30.77.2"); err != nil {
		t.Fatal(err)
	}
	got, err := CurrentLocalDNSServers("en0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "10.0.0.53" || got[1].String() != "10.0.0.54" {
		t.Fatalf("local DNS = %v", got)
	}
}

func TestCurrentLocalDNSServersUsesDHCPWhenStateWasDHCP(t *testing.T) {
	useFakeSystemDNS(t, map[string][]string{"Wi-Fi": nil})
	previousIPConfig := systemDNSIPConfig
	systemDNSIPConfig = func(args ...string) ([]byte, error) {
		if len(args) != 2 || args[0] != "getpacket" || args[1] != "en0" {
			return nil, errors.New("unexpected ipconfig args")
		}
		return []byte("domain_name_server (ip_mult): {10.35.227.4, 10.35.227.5}\n"), nil
	}
	defer func() { systemDNSIPConfig = previousIPConfig }()
	if err := ApplySystemDNS("172.30.77.2"); err != nil {
		t.Fatal(err)
	}
	got, err := CurrentLocalDNSServers("en0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "10.35.227.4" || got[1].String() != "10.35.227.5" {
		t.Fatalf("local DNS = %v", got)
	}
}

func TestCurrentLocalDNSServersReadsConfiguredDNSWithoutOverride(t *testing.T) {
	useFakeSystemDNS(t, map[string][]string{"Wi-Fi": {"10.0.0.53"}})
	previousIPConfig := systemDNSIPConfig
	systemDNSIPConfig = func(args ...string) ([]byte, error) {
		t.Fatal("ipconfig should not be needed for manual DNS")
		return nil, errors.New("unexpected ipconfig")
	}
	defer func() { systemDNSIPConfig = previousIPConfig }()
	got, err := CurrentLocalDNSServers("en0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].String() != "10.0.0.53" {
		t.Fatalf("local DNS = %v", got)
	}
}

func TestParseDNSAddressesDeduplicatesAndUnmaps(t *testing.T) {
	got := parseDNSAddresses([]string{"10.0.0.1", "10.0.0.1", "::ffff:10.0.0.2", "not-an-ip"})
	want := []string{"10.0.0.1", "10.0.0.2"}
	if !reflect.DeepEqual([]string{got[0].String(), got[1].String()}, want) || len(got) != 2 {
		t.Fatalf("parsed = %v, want %v", got, want)
	}
}
