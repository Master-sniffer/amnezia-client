package direct

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"amnezia.local/windows-probes/testsupport/http3probe"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const directQUICPort = 40000

type quicTestDevice struct {
	input chan []byte
	stop  chan struct{}
	reply *net.UDPConn
}

func (d *quicTestDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-d.input:
		sizes[0] = copy(bufs[0][offset:], packet)
		if sizes[0] != len(packet) {
			return 0, io.ErrShortBuffer
		}
		return 1, nil
	case <-d.stop:
		return 0, io.EOF
	}
}

func (d *quicTestDevice) Write(bufs [][]byte, offset int) (int, error) {
	for index, packet := range bufs {
		if _, err := d.reply.Write(packet[offset:]); err != nil {
			return index, err
		}
	}
	return len(bufs), nil
}

func (d *quicTestDevice) MTU() (int, error) { return 1500, nil }
func (d *quicTestDevice) Close() error {
	close(d.stop)
	return d.reply.Close()
}

type bufferedPacketConn interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type quicMuxSocket struct {
	bufferedPacketConn
	device           *quicTestDevice
	source4, source6 netip.Addr
}

func (s *quicMuxSocket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv6unspecified, Port: directQUICPort}
}

func (s *quicMuxSocket) source(virtualPeer netip.Addr, port uint16) netip.AddrPort {
	address := s.source6
	if virtualPeer.Is4() {
		address = s.source4
	}
	return netip.AddrPortFrom(address, port)
}

func (s *quicMuxSocket) WriteTo(payload []byte, peer net.Addr) (int, error) {
	address, err := netip.ParseAddrPort(peer.String())
	if err != nil {
		return 0, err
	}
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	packet := quicUDPFrame(s.source(address.Addr(), directQUICPort), address, payload)
	select {
	case s.device.input <- packet:
		return len(payload), nil
	case <-s.device.stop:
		return 0, net.ErrClosed
	}
}

func (s *quicMuxSocket) ReadFrom(payload []byte) (int, net.Addr, error) {
	var packet [1500]byte
	count, _, err := s.bufferedPacketConn.ReadFrom(packet[:])
	if err != nil {
		return 0, nil, err
	}
	flow, _, ok := packetFlow(packet[:count])
	if !ok || flow.Protocol != udpProtocol || flow.Destination != s.source(flow.Source.Addr(), directQUICPort) {
		return 0, nil, fmt.Errorf("mux reply did not preserve the virtual UDP tuple")
	}
	offset := 48
	if flow.Source.Addr().Is4() {
		offset = 28
	}
	length := copy(payload, packet[offset:count])
	if length != count-offset {
		return 0, nil, io.ErrShortBuffer
	}
	return length, net.UDPAddrFromAddrPort(flow.Source), nil
}

func quicUDPFrame(source, destination netip.AddrPort, payload []byte) []byte {
	src := tcpip.AddrFrom16(source.Addr().As16())
	dst := tcpip.AddrFrom16(destination.Addr().As16())
	ipSize := header.IPv6MinimumSize
	if source.Addr().Is4() {
		src = tcpip.AddrFrom4(source.Addr().As4())
		dst = tcpip.AddrFrom4(destination.Addr().As4())
		ipSize = header.IPv4MinimumSize
	}
	packet := make([]byte, ipSize+header.UDPMinimumSize+len(payload))
	lenUDP := uint16(len(packet) - ipSize)
	if source.Addr().Is4() {
		ip := header.IPv4(packet)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), TTL: 64, Protocol: udpProtocol, SrcAddr: src, DstAddr: dst})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(packet).Encode(&header.IPv6Fields{PayloadLength: lenUDP, HopLimit: 64, TransportProtocol: udpProtocol, SrcAddr: src, DstAddr: dst})
	}
	udp := header.UDP(packet[ipSize:])
	udp.Encode(&header.UDPFields{SrcPort: source.Port(), DstPort: destination.Port(), Length: lenUDP})
	copy(udp.Payload(), payload)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, lenUDP)
	sum := ^udp.CalculateChecksum(checksum.Checksum(payload, pseudo))
	if sum == 0 {
		sum = 0xffff
	}
	udp.SetChecksum(sum)
	return packet
}

func TestDirectlyMuxHTTP3(t *testing.T) {
	virtual4 := netip.MustParseAddrPort("198.51.100.2:443")
	virtual6 := netip.MustParseAddrPort("[2001:db8::2]:443")
	certificate, roots := http3probe.TLS(t, virtual4.Addr(), virtual6.Addr())
	server4 := http3probe.Loopback(t, "udp4", certificate).String()
	server6 := http3probe.Loopback(t, "udp6", certificate).String()
	endpoints := map[netip.AddrPort]string{virtual4: server4, virtual6: server6}
	for _, order := range []struct {
		name          string
		first, second netip.AddrPort
	}{
		{"IPv4ThenIPv6", virtual4, virtual6},
		{"IPv6ThenIPv4", virtual6, virtual4},
	} {
		t.Run(order.name, func(t *testing.T) {
			checkMuxHTTP3(t, roots, endpoints, false, order.first, order.second)
		})
		t.Run(order.name+"After10049", func(t *testing.T) {
			checkMuxHTTP3(t, roots, endpoints, true, order.first, order.second)
		})
	}
}

func checkMuxHTTP3(t *testing.T, roots *x509.CertPool, endpoints map[netip.AddrPort]string, failFirstDial bool, peers ...netip.AddrPort) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	inbound, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	device := &quicTestDevice{input: make(chan []byte, 64), stop: make(chan struct{}), reply: inbound}
	socket := &quicMuxSocket{
		bufferedPacketConn: listener, device: device,
		source4: netip.MustParseAddr("192.0.2.1"), source6: netip.MustParseAddr("2001:db8::1"),
	}
	mux := &Mux{device: device}
	defer mux.Close()
	var mu sync.Mutex
	dials := map[Flow]int{}
	missedOwner := map[Flow]bool{}
	disable, err := mux.activate(&policy{
		resolve: func(flow Flow) (Identity, bool) {
			_, known := endpoints[flow.Destination]
			if !known || flow.Protocol != udpProtocol || flow.Source != socket.source(flow.Destination.Addr(), directQUICPort) {
				return Identity{}, false
			}
			mu.Lock()
			defer mu.Unlock()
			if failFirstDial && dials[flow] == 1 && !missedOwner[flow] {
				missedOwner[flow] = true
				return Identity{}, false
			}
			return Identity{PID: 21, Created: 5, SocketCreated: 10, NativePath: `\Device\Volume\test.exe`}, true
		},
		dial: func(ctx context.Context, flow Flow) (net.Conn, error) {
			target, ok := endpoints[flow.Destination]
			if !ok || flow.Source.Port() != directQUICPort {
				return nil, fmt.Errorf("unrecognized flow reached Directly")
			}
			mu.Lock()
			dials[flow]++
			fail := failFirstDial && dials[flow] == 1
			mu.Unlock()
			if fail {
				return nil, syscall.Errno(10049)
			}
			network := "udp6"
			if flow.Destination.Addr().Is4() {
				network = "udp4"
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer disable()

	tunnel := make(chan []byte, 16)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		buffers, sizes := [][]byte{make([]byte, 1500)}, []int{0}
		for {
			count, err := mux.Read(buffers, sizes, 0)
			if err != nil || count != 1 {
				return
			}
			select {
			case tunnel <- append([]byte(nil), buffers[0][:sizes[0]]...):
			case <-device.stop:
				return
			}
		}
	}()
	defer func() {
		mux.Close()
		<-loopDone
	}()

	checkControl := func(peer netip.AddrPort) {
		t.Helper()
		unknown := quicUDPFrame(socket.source(peer.Addr(), directQUICPort+1), peer, []byte("unattributed control"))
		device.input <- unknown
		select {
		case got := <-tunnel:
			if !bytes.Equal(got, unknown) {
				t.Fatal("unexpected UDP packet reached the VPN path")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("unattributed UDP packet did not reach the VPN path")
		}
	}
	checkControl(peers[0])

	client, closeClient := http3probe.Client(socket, roots, false)
	defer closeClient()
	for _, peer := range peers {
		http3probe.Request(t, client, peer)
	}
	checkControl(peers[1])
	mu.Lock()
	defer mu.Unlock()
	wantDials := 1
	if failFirstDial {
		wantDials++
	}
	for _, peer := range peers {
		flow := Flow{Source: socket.source(peer.Addr(), directQUICPort), Destination: peer, Protocol: udpProtocol}
		if len(dials) != len(peers) || dials[flow] != wantDials || missedOwner[flow] != failFirstDial {
			t.Fatalf("unexpected relay history for %v: dials=%v missed owner=%v", flow, dials, missedOwner)
		}
	}
}
