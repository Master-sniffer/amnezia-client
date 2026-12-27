package core

import (
	"io"
	"net"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestUDPReusedPort(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) { checkUDPReusedPort(t, ipv4.ProtocolNumber, header.IPv4Loopback) })
	t.Run("IPv6", func(t *testing.T) { checkUDPReusedPort(t, ipv6.ProtocolNumber, header.IPv6Loopback) })
}

type udpErrorEndpoint struct {
	tcpip.Endpoint
	duringError func()
}

// gonet asks for the local address while constructing the first net.OpError.
func (e *udpErrorEndpoint) GetLocalAddress() (tcpip.FullAddress, tcpip.Error) {
	if next := e.duringError; next != nil {
		e.duringError = nil
		next()
	}
	return e.Endpoint.GetLocalAddress()
}

func checkUDPReusedPort(t *testing.T, protocol tcpip.NetworkProtocolNumber, addr tcpip.Address) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatal(err)
	}
	local := tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: addr.WithPrefix()}
	if err := s.AddProtocolAddress(1, local, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{NIC: 1, Destination: addr.WithPrefix().Subnet()}})

	relayAddr := tcpip.FullAddress{Addr: addr, Port: 443}
	peerAddr := tcpip.FullAddress{Addr: addr, Port: 41000}
	var q waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, protocol, &q)
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.Bind(relayAddr); err != nil {
		t.Fatal(err)
	}
	if err := ep.Connect(peerAddr); err != nil {
		t.Fatal(err)
	}
	endpoint := &udpErrorEndpoint{Endpoint: ep}
	relay := &udpConn{UDPConn: gonet.NewUDPConn(&q, endpoint)}
	defer relay.Close()

	dial := func() *gonet.UDPConn {
		t.Helper()
		c, err := gonet.DialUDP(s, &peerAddr, &relayAddr, protocol)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	send := func(sender net.PacketConn, msg string) {
		t.Helper()
		if n, err := sender.WriteTo([]byte(msg), nil); err != nil || n != len(msg) {
			t.Fatalf("send %s: bytes=%d err=%v", msg, n, err)
		}
	}
	receive := func(receiver net.PacketConn, msg string, source tcpip.FullAddress) {
		t.Helper()
		if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [32]byte
		n, from, err := receiver.ReadFrom(buf[:])
		want := net.UDPAddr{IP: source.Addr.AsSlice(), Port: int(source.Port)}
		if err != nil || string(buf[:n]) != msg || from == nil || from.String() != want.String() {
			t.Fatalf("read %s: bytes=%d from=%v err=%v", msg, n, from, err)
		}
	}

	peer := dial()
	afterTwoRefusals := func(after func()) {
		t.Helper()
		peer.Close()
		send(relay, "late")
		endpoint.duringError = func() {
			send(relay, "late")
			after()
		}
	}
	afterTwoRefusals(func() {
		peer = dial()
		send(peer, "request")
	})
	receive(relay, "request", peerAddr)
	afterTwoRefusals(func() { peer = dial() })
	send(relay, "reply")
	receive(peer, "reply", relayAddr)

	afterTwoRefusals(func() { relay.Close() })
	if _, _, err := relay.ReadFrom(nil); err != io.EOF {
		t.Fatalf("read after close: %v", err)
	}
	icmp := s.Stats().ICMP
	if icmp.V4.PacketsReceived.DstUnreachable.Value()+icmp.V6.PacketsReceived.DstUnreachable.Value() != 6 {
		t.Fatal("expected six ICMP port unreachable errors")
	}
}
