package direct

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/http3"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nativePort = 49276
const nativeHTTP3Port = 443
const nativeReplySize = 1280

var nativeTargets = [2]netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8:2::10")}
var nativeUplinkAddrs = [2]netip.Addr{nativeTargets[0].Next(), nativeTargets[1].Next()}

func nativeTestFlow(flow Flow) bool {
	return flow.Protocol == udpProtocol && (flow.Destination.Port() == nativePort || flow.Destination.Port() == nativeHTTP3Port) &&
		(flow.Destination.Addr() == nativeTargets[0] || flow.Destination.Addr() == nativeTargets[1])
}

type nativeWire struct {
	device       Device
	serverPID    uint32
	endpoint     *channel.Endpoint
	stack        *stack.Stack
	grants       sync.Map
	seen         sync.Map
	replied      sync.Map
	echo         [2]atomic.Int32
	http3        [2]atomic.Int32
	receipts     [2]atomic.Int32
	failures     chan<- error
	ctx          context.Context
	cancel       context.CancelFunc
	workers      sync.WaitGroup
	listeners    []io.Closer
	removeConfig func()
}

func newNativeWire(t *testing.T, device Device, certificate tls.Certificate, failures chan<- error, removeConfig func(), serverPID uint32) *nativeWire {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	wire := &nativeWire{
		device: device, serverPID: serverPID, endpoint: channel.New(128, 1500, ""), failures: failures, ctx: ctx, cancel: cancel, removeConfig: removeConfig,
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		}),
	}
	t.Cleanup(wire.close)
	const nic tcpip.NICID = 1
	if err := wire.stack.CreateNIC(nic, wire.endpoint); err != nil {
		t.Fatalf("create isolated uplink endpoint: %s", err)
	}
	var routes []tcpip.Route
	for family, target := range nativeTargets {
		addr := tcpip.AddrFromSlice(target.AsSlice())
		prefix := netip.PrefixFrom(target, target.BitLen()-1).Masked()
		protocol := nativeIPProtocol(target)
		if err := wire.stack.AddProtocolAddress(nic, tcpip.ProtocolAddress{
			Protocol: protocol, AddressWithPrefix: addr.WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("configure isolated uplink endpoint: %s", err)
		}
		subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(prefix.Addr().AsSlice()), tcpip.MaskFromBytes(net.CIDRMask(prefix.Bits(), target.BitLen())))
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, tcpip.Route{Destination: subnet, NIC: nic})
		for _, port := range [...]uint16{nativePort, nativeHTTP3Port} {
			listener, err := gonet.DialUDP(wire.stack, &tcpip.FullAddress{NIC: nic, Addr: addr, Port: port}, nil, protocol)
			if err != nil {
				t.Fatal(err)
			}
			wire.listeners = append(wire.listeners, listener)
			if port == nativePort {
				wire.start(func() { wire.echoUDP(listener) })
			} else {
				server := &http3.Server{
					TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
					Handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
						source, err := netip.ParseAddrPort(request.RemoteAddr)
						tuple := Flow{source, netip.AddrPortFrom(target, nativeHTTP3Port), udpProtocol}
						_, seen := wire.seen.Load(tuple)
						if err != nil || source.Addr() != nativeUplinkAddrs[family] || !seen || request.ProtoMajor != 3 {
							http.Error(response, "unexpected source or HTTP version", http.StatusBadRequest)
							return
						}
						wire.receipts[family].Add(1)
						response.Header().Set("Probe-Source-Port", strconv.Itoa(int(source.Port())))
						_, _ = io.WriteString(response, request.URL.Query().Get("request"))
					}),
				}
				wire.listeners = append(wire.listeners, server)
				wire.start(func() { wire.fail(server.Serve(listener)) })
			}
		}
	}
	wire.stack.SetRouteTable(routes)
	wire.start(wire.read)
	wire.start(wire.write)
	return wire
}

func (w *nativeWire) start(run func()) {
	w.workers.Add(1)
	go func() {
		defer w.workers.Done()
		run()
	}()
}

func reportNativeFailure(failures chan<- error, err error) {
	select {
	case failures <- err:
	default:
	}
}

func (w *nativeWire) fail(err error) {
	if err != nil && w.ctx.Err() == nil {
		reportNativeFailure(w.failures, fmt.Errorf("test uplink: %w", err))
	}
}

func (w *nativeWire) close() {
	w.cancel()
	for i := len(w.listeners) - 1; i >= 0; i-- {
		_ = w.listeners[i].Close()
	}
	w.stack.Close()
	w.endpoint.Close()
	if w.removeConfig != nil {
		w.removeConfig()
	}
	_ = w.device.Close()
	w.workers.Wait()
	w.stack.Wait()
}

func (w *nativeWire) allow(conn net.Conn, dst netip.AddrPort) error {
	source, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return errors.New("expected a real UDP socket on the uplink")
	}
	addr := source.AddrPort()
	flow := Flow{netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), dst, udpProtocol}
	family := nativeFamily(dst.Addr())
	if flow.Source.Addr() != nativeUplinkAddrs[family] || flow.Source.Port() == 0 {
		return fmt.Errorf("socket bound to unexpected source %s for %s", flow.Source, dst)
	}
	w.grants.Store(flow, conn)
	return nil
}

func (w *nativeWire) checkInstalledFlow(flow Flow) bool {
	if w.serverPID <= 4 || !nativeTestFlow(flow) {
		return false
	}
	owner, ok := lookupSocket(flow)
	return ok && owner.pid == w.serverPID
}

func (w *nativeWire) observe(flow Flow) bool {
	grant := any(flow)
	if w.serverPID == 0 {
		var ok bool
		if grant, ok = w.grants.Load(flow); !ok {
			return false
		}
	} else if !w.checkInstalledFlow(flow) {
		return false
	}
	if previous, seen := w.seen.Swap(flow, grant); !seen || previous != grant {
		family := nativeFamily(flow.Destination.Addr())
		if flow.Destination.Port() == nativePort {
			w.echo[family].Add(1)
		} else {
			w.http3[family].Add(1)
		}
	}
	return true
}

type nativeTestSocket struct {
	net.Conn
	local *net.UDPAddr
}

func (s *nativeTestSocket) LocalAddr() net.Addr { return s.local }

func TestNativeWireReusedPort(t *testing.T) {
	var wire nativeWire
	for family, target := range nativeTargets {
		source := netip.AddrPortFrom(nativeUplinkAddrs[family], 51000)
		for _, port := range []uint16{nativePort, nativeHTTP3Port} {
			flow := Flow{source, netip.AddrPortFrom(target, port), udpProtocol}
			if wire.observe(flow) {
				t.Fatal("unapproved uplink socket accepted")
			}
			for range 2 {
				socket := &nativeTestSocket{local: net.UDPAddrFromAddrPort(source)}
				if err := wire.allow(socket, flow.Destination); err != nil {
					t.Fatal(err)
				}
				if !wire.observe(flow) || !wire.observe(flow) {
					t.Fatal("approved uplink socket rejected")
				}
				if grant, _ := wire.seen.Load(flow); grant != socket {
					t.Fatal("reply would be attributed to the wrong socket")
				}
			}
		}
		if wire.echo[family].Load() != 2 || wire.http3[family].Load() != 2 {
			t.Fatalf("expected two sockets per protocol for %s", target)
		}
	}
}

func (w *nativeWire) read() {
	var storage [1500]byte
	bufs := [][]byte{storage[:]}
	var sizes [1]int
	for {
		n, err := w.device.Read(bufs, sizes[:], 0)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				w.fail(err)
			}
			return
		}
		if w.ctx.Err() != nil {
			return
		}
		if n != 1 {
			continue
		}
		packet := storage[:sizes[0]]
		flow, _, ok := packetFlow(packet)
		if !ok || !nativeTestFlow(flow) {
			continue
		}
		family := nativeFamily(flow.Destination.Addr())
		if flow.Source.Addr() != nativeUplinkAddrs[family] || !nativeUDPChecksum(packet, flow, true) {
			w.fail(fmt.Errorf("unexpected packet on uplink: %v", flow))
			continue
		}
		if !w.observe(flow) {
			w.fail(fmt.Errorf("unexpected socket owner on uplink: %v", flow))
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
		w.endpoint.InjectInbound(nativeIPProtocol(flow.Destination.Addr()), pkt)
		pkt.DecRef()
	}
}

func (w *nativeWire) write() {
	for {
		pkt := w.endpoint.ReadContext(w.ctx)
		if pkt == nil {
			return
		}
		buf := pkt.ToBuffer()
		data := buf.Flatten()
		flow, _, ok := packetFlow(data)
		reverse := Flow{flow.Destination, flow.Source, flow.Protocol}
		grant, seen := w.seen.Load(reverse)
		if !ok || !seen || !nativeUDPChecksum(data, flow, false) {
			w.fail(fmt.Errorf("unexpected reply from uplink receiver: %v", flow))
		} else if n, err := w.device.Write([][]byte{data}, 0); err != nil || n != 1 {
			w.fail(fmt.Errorf("inject uplink reply: %d packets, %v", n, err))
		} else {
			w.replied.Store(grant, struct{}{})
		}
		buf.Release()
		pkt.DecRef()
	}
}

func (w *nativeWire) echoUDP(listener net.PacketConn) {
	var data [nativeReplySize]byte
	for {
		n, remote, err := listener.ReadFrom(data[:])
		if err != nil {
			w.fail(err)
			return
		}
		clear(data[n:])
		if _, err := listener.WriteTo(data[:], remote); err != nil {
			w.fail(err)
			return
		}
	}
}

func nativeFamily(addr netip.Addr) int {
	if addr.Is4() {
		return 0
	}
	return 1
}

func nativeIPProtocol(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is4() {
		return header.IPv4ProtocolNumber
	}
	return header.IPv6ProtocolNumber
}

func nativeUDPChecksum(packet []byte, flow Flow, allowZeroIPv4 bool) bool {
	offset := header.IPv6MinimumSize
	if flow.Source.Addr().Is4() {
		offset = header.IPv4MinimumSize
		if checksum.Checksum(packet[:offset], 0) != 0xffff {
			return false
		}
		if allowZeroIPv4 && binary.BigEndian.Uint16(packet[offset+6:]) == 0 {
			return true
		}
	}
	data := packet[offset:]
	if binary.BigEndian.Uint16(data[6:8]) == 0 {
		return false
	}
	src := tcpip.AddrFromSlice(flow.Source.Addr().AsSlice())
	dst := tcpip.AddrFromSlice(flow.Destination.Addr().AsSlice())
	return checksum.Checksum(data, header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(data)))) == 0xffff
}
