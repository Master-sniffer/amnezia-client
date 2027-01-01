package http3probe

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

func TLS(t *testing.T, addresses ...netip.Addr) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, address := range addresses {
		template.IPAddresses = append(template.IPAddresses, address.AsSlice())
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

func Loopback(t *testing.T, network string, certificate tls.Certificate) netip.AddrPort {
	t.Helper()
	ip := netip.IPv6Loopback()
	if network == "udp4" {
		ip = netip.MustParseAddr("127.0.0.1")
	}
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
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(conn)
	}()
	t.Cleanup(func() {
		server.Close()
		conn.Close()
		<-done
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func Client(conn net.PacketConn, roots *x509.CertPool, mapIPv4 bool) (*http.Client, func()) {
	wire := &quic.Transport{Conn: conn}
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		Dial: func(ctx context.Context, address string, config *tls.Config, settings *quic.Config) (*quic.Conn, error) {
			peer, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			if mapIPv4 && peer.Addr().Is4() {
				peer = netip.AddrPortFrom(netip.AddrFrom16(peer.Addr().As16()), peer.Port())
			}
			return wire.DialEarly(ctx, net.UDPAddrFromAddrPort(peer), config, settings)
		},
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}, func() {
		transport.Close()
		wire.Close()
	}
}

func Request(t *testing.T, client *http.Client, peer netip.AddrPort) uint16 {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(nonce[:])
	response, err := client.Get("https://" + peer.String() + "/?request=" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(response.Body, int64(len(id)+1)))
	if err != nil || response.StatusCode != http.StatusOK || response.ProtoMajor != 3 || string(reply) != id {
		t.Fatal("invalid HTTP/3 response")
	}
	port, err := strconv.ParseUint(response.Header.Get("Probe-Source-Port"), 10, 16)
	if err != nil || port == 0 {
		t.Fatal("HTTP/3 response did not report the sender's UDP port")
	}
	return uint16(port)
}

func Concurrent(t *testing.T, client *http.Client, peers [2]netip.AddrPort) [2]uint16 {
	t.Helper()
	var ports [2]uint16
	t.Run("concurrent", func(t *testing.T) {
		for i, peer := range peers {
			t.Run(peer.String(), func(t *testing.T) {
				t.Parallel()
				ports[i] = Request(t, client, peer)
			})
		}
	})
	return ports
}
