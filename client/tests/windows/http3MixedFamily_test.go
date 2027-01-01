package main

import (
	"crypto/x509"
	"net"
	"net/netip"
	"testing"

	"amnezia.local/windows-probes/testsupport/http3probe"
)

func TestHTTP3MixedFamily(t *testing.T) {
	certificate, roots := http3probe.TLS(t, netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback())
	v4 := http3probe.Loopback(t, "udp4", certificate)
	v6 := http3probe.Loopback(t, "udp6", certificate)
	t.Run("FirstRequests", func(t *testing.T) {
		for range 3 {
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			client, closeClient := http3probe.Client(conn, roots, true)
			got := http3probe.Concurrent(t, client, [2]netip.AddrPort{v4, v6})
			closeClient()
			if got != [2]uint16{port, port} {
				t.Fatalf("concurrent HTTP/3 ports=%v, want %d for both", got, port)
			}
		}
	})
	t.Run("IPv4MappedThenIPv6", func(t *testing.T) {
		checkHTTP3Sequence(t, roots, v4, v6)
	})
	t.Run("IPv6ThenIPv4Mapped", func(t *testing.T) {
		checkHTTP3Sequence(t, roots, v6, v4)
	})
}

func checkHTTP3Sequence(t *testing.T, roots *x509.CertPool, destinations ...netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if local.Addr() != netip.IPv6Unspecified() || local.Port() == 0 {
		t.Fatal("HTTP/3 socket did not bind to an IPv6 wildcard with an ephemeral port")
	}
	client, closeClient := http3probe.Client(conn, roots, true)
	defer closeClient()
	for _, destination := range destinations {
		if port := http3probe.Request(t, client, destination); port != local.Port() {
			t.Fatal("HTTP/3 server observed a different source port")
		}
	}
}
