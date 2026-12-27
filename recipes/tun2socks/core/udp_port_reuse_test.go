package core

import (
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
)

func TestUDPReusedPort(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) { checkUDPReusedPort(t, ipv4.ProtocolNumber, header.IPv4Loopback) })
	t.Run("IPv6", func(t *testing.T) { checkUDPReusedPort(t, ipv6.ProtocolNumber, header.IPv6Loopback) })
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

	dial := func(from, to uint16) *gonet.UDPConn {
		t.Helper()
		src, dst := tcpip.FullAddress{Addr: addr, Port: from}, tcpip.FullAddress{Addr: addr, Port: to}
		c, err := gonet.DialUDP(s, &src, &dst, protocol)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	relay := &udpConn{UDPConn: dial(443, 41000)}
	defer relay.Close()
	peer := dial(41000, 443)
	reopen := func() {
		t.Helper()
		peer.Close()
		if _, err := relay.WriteTo([]byte("late"), nil); err != nil {
			t.Fatal(err)
		}
		peer = dial(41000, 443)
	}
	exchange := func(sender, receiver net.PacketConn, message string) {
		t.Helper()
		if _, err := sender.WriteTo([]byte(message), nil); err != nil {
			t.Fatalf("write %s: %v", message, err)
		}
		if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [32]byte
		n, from, err := receiver.ReadFrom(buf[:])
		if err != nil || string(buf[:n]) != message || from == nil || from.String() != sender.LocalAddr().String() {
			t.Fatalf("read %s: bytes=%d err=%v", message, n, err)
		}
	}

	reopen()
	exchange(peer, relay, "request")
	reopen()
	exchange(relay, peer, "reply")
	peer.Close()
	icmp := s.Stats().ICMP
	if icmp.V4.PacketsReceived.DstUnreachable.Value()+icmp.V6.PacketsReceived.DstUnreachable.Value() != 2 {
		t.Fatal("expected two ICMP port unreachable errors")
	}
}
