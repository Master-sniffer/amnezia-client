package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestHTTP3MixedFamily(t *testing.T) {
	certificate, roots := probeTLS(t)
	v4 := http3Loopback(t, "udp4", netip.MustParseAddr("127.0.0.1"), certificate)
	v6 := http3Loopback(t, "udp6", netip.IPv6Loopback(), certificate)
	t.Run("IPv4MappedThenIPv6", func(t *testing.T) {
		checkHTTP3Sequence(t, roots, v4, v6)
	})
	t.Run("IPv6ThenIPv4Mapped", func(t *testing.T) {
		checkHTTP3Sequence(t, roots, v6, v4)
	})
}

func probeTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, roots
}

func http3Loopback(t *testing.T, network string, ip netip.Addr, certificate tls.Certificate) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		Handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			source, err := netip.ParseAddrPort(request.RemoteAddr)
			if err != nil || source.Addr().Unmap() != ip || request.ProtoMajor != 3 {
				http.Error(response, "unexpected source or HTTP version", http.StatusBadRequest)
				return
			}
			response.Header().Set("Probe-Source-Port", strconv.Itoa(int(source.Port())))
			io.WriteString(response, request.URL.Query().Get("request"))
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(conn) }()
	t.Cleanup(func() {
		server.Close()
		conn.Close()
		<-done
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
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
	wire := &quic.Transport{Conn: conn}
	defer wire.Close()
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		Dial: func(ctx context.Context, address string, config *tls.Config, settings *quic.Config) (*quic.Conn, error) {
			peer, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			if peer.Addr().Is4() {
				peer = netip.AddrPortFrom(netip.AddrFrom16(peer.Addr().As16()), peer.Port())
			}
			return wire.DialEarly(ctx, net.UDPAddrFromAddrPort(peer), config, settings)
		},
	}
	defer transport.Close()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for index, destination := range destinations {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			t.Fatal(err)
		}
		id := strconv.Itoa(index) + hex.EncodeToString(random[:])
		response, err := client.Get("https://" + destination.String() + "/?request=" + id)
		if err != nil {
			t.Fatalf("HTTP/3 request %d: %v", index+1, err)
		}
		reply, err := io.ReadAll(io.LimitReader(response.Body, int64(len(id)+1)))
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || response.ProtoMajor != 3 || string(reply) != id {
			t.Fatalf("HTTP/3 request %d: invalid response", index+1)
		}
		if response.Header.Get("Probe-Source-Port") != strconv.Itoa(int(local.Port())) {
			t.Fatalf("HTTP/3 request %d: server observed a different source port", index+1)
		}
	}
}
