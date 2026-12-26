package direct

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestFlowBinding(t *testing.T) {
	first := Identity{PID: 1, SocketCreated: 1}
	second := Identity{PID: 1, SocketCreated: 2}
	owner, selected := first, true
	p := &policy{resolve: func(Flow) (Identity, bool) { return owner, selected }}
	mux := &Mux{}
	s := session{mux: mux, policy: p, ctx: context.Background(), flows: make(map[Flow]binding)}
	mux.active.Store(&s)
	flow := Flow{Source: netip.MustParseAddrPort("192.0.2.1:40000"),
		Destination: netip.MustParseAddrPort("192.0.2.2:443"), Protocol: tcpProtocol}
	assertRoute := func(syn, wantDirect, wantDrop bool) {
		t.Helper()
		direct, drop := s.route(flow, syn)
		if direct != wantDirect || drop != wantDrop {
			t.Fatalf("direct=%v drop=%v, want %v %v", direct, drop, wantDirect, wantDrop)
		}
	}
	assertRoute(false, false, false)
	assertRoute(true, true, false)
	owner = second
	assertRoute(true, false, true)
	s.retire(flow, first)
	assertRoute(false, false, true)
	assertRoute(true, true, false)

	flow.Protocol = udpProtocol
	owner = first
	assertRoute(false, true, false)
	owner = second
	assertRoute(false, false, true)
	if _, ok := s.claim(flow); ok {
		t.Fatal("changed socket still owns direct flow")
	}
	s.retire(flow, first)
	assertRoute(false, true, false)
	if identity, ok := s.claim(flow); !ok || identity != second {
		t.Fatal("new UDP socket did not get a fresh binding")
	}

	flow.Destination = netip.MustParseAddrPort("192.0.2.3:443")
	flow.Protocol = tcpProtocol
	selected = false
	assertRoute(true, false, false)
	selected = true
	assertRoute(true, false, false)

	flow.Protocol = udpProtocol
	owner, selected = first, false
	assertRoute(false, false, false)
	owner, selected = second, true
	assertRoute(false, true, false)
	if identity, ok := s.claim(flow); !ok || identity != second {
		t.Fatal("UDP port reuse retained an unselected socket's routing decision")
	}
}

func TestDirectAtFlowLimit(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		flow, _, ok := packetFlow(udpPacket(ipv6, 443))
		if !ok {
			t.Fatal("invalid UDP/443 packet")
		}
		selected := false
		s := session{
			flows: make(map[Flow]binding),
			policy: &policy{resolve: func(Flow) (Identity, bool) {
				return firstTestOwner, selected
			}},
		}
		ordinary := flow
		ordinary.Protocol = tcpProtocol
		for port := 1; port <= maxFlows; port++ {
			ordinary.Source = netip.AddrPortFrom(flow.Source.Addr(), uint16(port))
			if direct, drop := s.route(ordinary, true); direct || drop {
				t.Fatal("ordinary TCP did not stay on the tunnel")
			}
		}
		selected = true
		for port := 1; port <= maxDirectRelays; port++ {
			flow.Source = netip.AddrPortFrom(flow.Source.Addr(), uint16(port))
			if direct, drop := s.route(flow, false); !direct || drop {
				t.Fatalf("ordinary TCP starved UDP/443 relay %d (IPv6=%v)", port, ipv6)
			}
		}
		last := flow
		flow.Source = netip.AddrPortFrom(flow.Source.Addr(), 53000)
		for _, protocol := range []uint8{udpProtocol, tcpProtocol} {
			flow.Protocol = protocol
			for _, selected = range []bool{true, false} {
				direct, drop := s.route(flow, protocol == tcpProtocol)
				if direct || drop != selected || len(s.flows) != maxFlows {
					t.Fatalf("full table: protocol=%d selected=%v direct=%v drop=%v size=%d",
						protocol, selected, direct, drop, len(s.flows))
				}
			}
		}
		s.retire(last, firstTestOwner)
		selected = true
		flow.Protocol = udpProtocol
		if direct, drop := s.route(flow, false); !direct || drop {
			t.Fatal("UDP/443 did not recover when a slot became available")
		}
	}
}

func TestPacketFlow(t *testing.T) {
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, udpProtocol
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:20], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(packet[20:22], 40000)
	binary.BigEndian.PutUint16(packet[22:24], 443)
	binary.BigEndian.PutUint16(packet[24:26], 8)
	if flow, syn, ok := packetFlow(packet); !ok || syn || flow.Protocol != udpProtocol ||
		flow.Destination != netip.MustParseAddrPort("192.0.2.2:443") {
		t.Fatalf("invalid IPv4 flow: %#v", flow)
	}
	packet[6] = 0x20
	if _, _, ok := packetFlow(packet); ok {
		t.Fatal("classified IPv4 fragment")
	}

	packet = make([]byte, 60)
	packet[0], packet[6] = 0x60, tcpProtocol
	binary.BigEndian.PutUint16(packet[4:6], 20)
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2001:db8::2").As16()
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	binary.BigEndian.PutUint16(packet[40:42], 40000)
	binary.BigEndian.PutUint16(packet[42:44], 443)
	packet[52], packet[53] = 0x50, 0x02
	if flow, syn, ok := packetFlow(packet); !ok || !syn || flow.Protocol != tcpProtocol ||
		flow.Destination != netip.MustParseAddrPort("[2001:db8::2]:443") {
		t.Fatalf("invalid IPv6 flow: %#v", flow)
	}
	packet[6] = 44
	if _, _, ok := packetFlow(packet); ok {
		t.Fatal("classified IPv6 fragment")
	}
}

type memoryTun struct {
	input  chan []byte
	output chan []byte
	done   chan struct{}
}

func (m *memoryTun) MTU() (int, error) { return 1500, nil }
func (m *memoryTun) Close() error      { close(m.done); return nil }
func (m *memoryTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-m.input:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	case <-m.done:
		return 0, io.EOF
	}
}
func (m *memoryTun) Write(bufs [][]byte, offset int) (int, error) {
	m.output <- append([]byte(nil), bufs[0][offset:]...)
	return 1, nil
}

type variableMTUTun struct {
	*memoryTun
	mtu int
}

func (m *variableMTUTun) MTU() (int, error) { return m.mtu, nil }

func TestDirectQUICReplyOnSmallTunnel(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			device := &variableMTUTun{&memoryTun{output: make(chan []byte, 2), done: make(chan struct{})}, 1280}
			mux := &Mux{device: device}
			defer mux.Close()
			app, peer := net.Pipe()
			defer peer.Close()
			disable, err := mux.activate(&policy{
				resolve: func(Flow) (Identity, bool) { return firstTestOwner, true },
				dial:    func(context.Context, Flow) (net.Conn, error) { return app, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer disable()
			s := mux.active.Load()
			if mtu, err := mux.MTU(); err != nil || mtu != 1280 {
				t.Fatalf("changed tunnel MTU: device=%d error=%v", mtu, err)
			}
			request := udpPacket(family == "IPv6", 443)
			if !s.handle(request) {
				t.Fatal("selected UDP/443 request went to the VPN")
			}
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			want := bytes.Repeat([]byte{0x12, 0x34}, 640)
			if _, err := peer.Write(want); err != nil {
				t.Fatal(err)
			}
			select {
			case packet := <-device.output:
				flow, _, _ := packetFlow(request)
				reply, _, ok := packetFlow(packet)
				if !ok || reply.Source != flow.Destination || reply.Destination != flow.Source || !bytes.HasSuffix(packet, want) {
					t.Fatal("incomplete or misdirected UDP/443 reply")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing 1280-byte UDP/443 reply")
			}
			device.mtu = 1420
			if !s.handle(udpDatagram(family == "IPv6", 443, want)) {
				t.Fatal("larger UDP/443 request went to the VPN after the MTU increased")
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("missing or truncated UDP/443 request after the MTU increased: %v", err)
			}
		})
	}
}

func udpPacket(ipv6 bool, port uint16) []byte {
	return udpDatagram(ipv6, port, []byte{'x'})
}

func udpDatagram(ipv6 bool, port uint16, data []byte) []byte {
	offset := 20
	if ipv6 {
		offset = 40
	}
	packet := make([]byte, offset+8+len(data))
	payload := packet[offset:]
	binary.BigEndian.PutUint16(payload, 53000)
	binary.BigEndian.PutUint16(payload[2:], port)
	binary.BigEndian.PutUint16(payload[4:], uint16(len(payload)))
	copy(payload[8:], data)
	if ipv6 {
		packet[0] = 0x60
		packet[6], packet[7] = 17, 64
		binary.BigEndian.PutUint16(packet[4:], uint16(len(payload)))
		copy(packet[8:24], []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		copy(packet[24:40], []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
		pseudo := header.PseudoHeaderChecksum(17, tcpip.AddrFrom16([16]byte(packet[8:24])), tcpip.AddrFrom16([16]byte(packet[24:40])), uint16(len(payload)))
		binary.BigEndian.PutUint16(payload[6:], ^checksum.Checksum(payload, pseudo))
	} else {
		packet[0] = 0x45
		packet[8], packet[9] = 64, 17
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		copy(packet[12:], []byte{192, 0, 2, 1, 192, 0, 2, 2})
		binary.BigEndian.PutUint16(packet[10:], ^checksum.Checksum(packet[:offset], 0))
	}
	return packet
}

func TestDirectEchoAndVPNFallback(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		device := &memoryTun{input: make(chan []byte, 2), output: make(chan []byte, 2), done: make(chan struct{})}
		mux := &Mux{device: device}
		p := &policy{
			resolve: func(flow Flow) (Identity, bool) {
				return Identity{PID: 1, Created: 1, NativePath: "test", SocketCreated: 1}, flow.Destination.Port() == 12345
			},
			dial: func(context.Context, Flow) (net.Conn, error) {
				app, peer := net.Pipe()
				go func() {
					defer peer.Close()
					_, _ = io.Copy(peer, peer)
				}()
				return app, nil
			},
		}
		disable, err := mux.activate(p)
		if err != nil {
			t.Fatal(err)
		}
		direct, vpn := udpPacket(ipv6, 12345), udpPacket(ipv6, 23456)
		device.input <- direct
		device.input <- vpn
		buffer := [][]byte{make([]byte, 1500)}
		sizes := []int{0}
		n, err := mux.Read(buffer, sizes, 16)
		if err != nil || n != 1 || !bytes.Equal(buffer[0][16:16+sizes[0]], vpn) {
			t.Errorf("ordinary VPN packet changed, n=%d error=%v", n, err)
		}
		select {
		case packet := <-device.output:
			request, _, _ := packetFlow(direct)
			reply, _, ok := packetFlow(packet)
			if !ok || reply.Source != request.Destination || reply.Destination != request.Source ||
				packet[len(packet)-1] != 'x' {
				t.Errorf("wrong gVisor reply: %#v", reply)
			}
		case <-time.After(2 * time.Second):
			t.Error("missing gVisor reply")
		}
		disable()
		device.input <- direct
		n, err = mux.Read(buffer, sizes, 16)
		if err != nil || n != 1 || !bytes.Equal(buffer[0][16:16+sizes[0]], direct) {
			t.Errorf("native VPN path changed after teardown, n=%d error=%v", n, err)
		}
		if err := mux.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
