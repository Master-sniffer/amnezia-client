package direct

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestNativeWireInstalledPID(t *testing.T) {
	for family, network := range []string{"udp4", "udp6"} {
		addr := netip.IPv4Unspecified()
		if family == 1 {
			addr = netip.IPv6Unspecified()
		}
		loopback := netip.MustParseAddr("127.0.0.1")
		if family == 1 {
			loopback = netip.IPv6Loopback()
		}
		socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
		if err != nil {
			t.Fatal(err)
		}
		flow := Flow{
			Source:      netip.AddrPortFrom(loopback, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()),
			Destination: netip.AddrPortFrom(nativeTargets[family], nativeHTTP3Port),
			Protocol:    udpProtocol,
		}
		pid := uint32(os.Getpid())
		for _, test := range []struct {
			pid  uint32
			want bool
		}{{pid, true}, {0, false}, {pid ^ (1 << 31), false}} {
			w := nativeWire{serverPID: test.pid}
			if got := w.checkInstalledFlow(flow); got != test.want {
				t.Errorf("%s: PID %d: got %v, want %v", network, test.pid, got, test.want)
			}
		}
		w := nativeWire{serverPID: pid}
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
		if w.checkInstalledFlow(flow) {
			t.Errorf("%s: closed source socket still accepted", network)
		}
	}
}
