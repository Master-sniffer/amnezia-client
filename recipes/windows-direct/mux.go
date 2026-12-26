package direct

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	tcpProtocol     = 6
	udpProtocol     = 17
	maxFlows        = 16384
	minimumRelayMTU = 1500
	flowIdle        = 2 * time.Minute
)

type Flow struct {
	Source, Destination netip.AddrPort
	Protocol            uint8
}

type Device interface {
	Read([][]byte, []int, int) (int, error)
	Write([][]byte, int) (int, error)
	MTU() (int, error)
	Close() error
}

type Mux struct {
	device    Device
	listener  io.Closer
	active    atomic.Pointer[session]
	lifecycle sync.Mutex
	write     sync.Mutex
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

type binding struct {
	owner    Identity
	expires  time.Time
	direct   bool
	retired  bool
	reserved bool
}

type retiredSocket struct {
	owner   socketOwner
	expires time.Time
}

type session struct {
	mux       *Mux
	policy    *policy
	ctx       context.Context
	cancel    context.CancelFunc
	transport *transport
	stack     *stack.Stack
	endpoint  *directLink
	input     sync.Mutex
	relayMTU  int

	mu        sync.Mutex
	flows     map[Flow]binding
	retired   map[Flow]retiredSocket
	nextSweep time.Time
}

func New(device Device, luid uint64) *Mux {
	m := &Mux{device: device}
	m.listener = listen(m, luid)
	return m
}

func (m *Mux) activate(p *policy) (func(), error) {
	if p == nil || p.resolve == nil || p.dial == nil {
		return nil, errors.New("invalid Directly policy")
	}
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if m.closed {
		return nil, io.ErrClosedPipe
	}
	if m.active.Load() != nil {
		return nil, errors.New("Directly policy is already active")
	}
	mtu, err := m.device.MTU()
	if err != nil {
		return nil, err
	}
	if mtu < 1280 || mtu > 65535 {
		return nil, errors.New("unsupported Directly MTU")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{mux: m, policy: p, ctx: ctx, cancel: cancel,
		relayMTU: max(mtu, minimumRelayMTU), flows: make(map[Flow]binding)}
	s.transport = newTransport(ctx, p, s.claim, s.retire)
	s.endpoint = &directLink{Endpoint: channel.New(0, uint32(s.relayMTU), ""), session: s}
	s.stack, err = core.CreateStack(&core.Config{LinkEndpoint: s.endpoint, TransportHandler: s.transport})
	if err != nil {
		s.stop()
		return nil, err
	}
	m.active.Store(s)
	return func() { m.deactivate(s) }, nil
}

func (m *Mux) deactivate(s *session) {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	m.write.Lock()
	detached := s != nil && m.active.Load() == s
	if detached {
		s.cancel()
		m.active.Store(nil)
	}
	m.write.Unlock()
	if detached {
		s.stop()
	}
}

func (s *session) stop() {
	s.cancel()
	s.input.Lock()
	s.input.Unlock()
	if s.stack != nil {
		s.stack.Close()
	}
	if s.endpoint != nil {
		s.endpoint.Close()
		s.endpoint.Wait()
	}
	s.transport.close()
	if s.stack != nil {
		s.stack.Wait()
	}
}

func (m *Mux) MTU() (int, error) { return m.device.MTU() }

func (m *Mux) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := m.device.Read(bufs, sizes, offset)
		s := m.active.Load()
		if s == nil || n == 0 {
			return n, err
		}
		forwarded := 0
		for i := 0; i < n; i++ {
			packet := bufs[i][offset : offset+sizes[i]]
			if s.handle(packet) {
				continue
			}
			if forwarded != i {
				copy(bufs[forwarded][offset:], packet)
			}
			sizes[forwarded] = sizes[i]
			forwarded++
		}
		if forwarded > 0 || err != nil {
			return forwarded, err
		}
	}
}

func (m *Mux) Write(bufs [][]byte, offset int) (int, error) {
	m.write.Lock()
	defer m.write.Unlock()
	return m.device.Write(bufs, offset)
}

func (m *Mux) Close() error {
	m.closeOnce.Do(func() {
		m.lifecycle.Lock()
		m.closed = true
		m.lifecycle.Unlock()
		if m.listener != nil {
			m.closeErr = m.listener.Close()
		}
		m.deactivate(m.active.Load())
		m.write.Lock()
		m.closeErr = errors.Join(m.closeErr, m.device.Close())
		m.write.Unlock()
	})
	return m.closeErr
}

func (s *session) handle(packet []byte) bool {
	flow, syn, ok := packetFlow(packet)
	if !ok {
		return false
	}
	direct, drop := s.route(flow, syn)
	if direct && len(packet) <= s.relayMTU {
		s.input.Lock()
		if s.ctx.Err() == nil {
			s.inject(packet)
		}
		s.input.Unlock()
	}
	return direct || drop
}

func bindingExpiry(now time.Time, flow Flow, direct bool) time.Time {
	if direct && flow.Protocol == tcpProtocol {
		return now.Add(tcpIdleLimit + relayCheckEvery + relayWriteLimit)
	}
	return now.Add(flowIdle)
}

func (s *session) retireLocked(flow Flow, entry binding, now time.Time) {
	if s.retired == nil {
		s.retired = make(map[Flow]retiredSocket)
	}
	delete(s.flows, flow)
	s.retired[flow] = retiredSocket{
		owner:   socketOwner{pid: entry.owner.PID, created: entry.owner.SocketCreated},
		expires: now.Add(flowIdle),
	}
}

func (s *session) expireLocked(flow Flow, entry binding, now time.Time) {
	if entry.reserved {
		entry.retired = true
		s.flows[flow] = entry
	} else if entry.direct {
		s.retireLocked(flow, entry, now)
	} else {
		delete(s.flows, flow)
	}
}

func (s *session) route(flow Flow, syn bool) (direct, drop bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextSweep) {
		for candidate, socket := range s.retired {
			if !now.Before(socket.expires) {
				delete(s.retired, candidate)
			}
		}
		for candidate, entry := range s.flows {
			if !now.Before(entry.expires) {
				s.expireLocked(candidate, entry, now)
			}
		}
		s.nextSweep = now.Add(5 * time.Second)
	}
	entry, exists := s.flows[flow]
	if exists && !now.Before(entry.expires) {
		s.expireLocked(flow, entry, now)
		entry, exists = s.flows[flow]
	}
	if exists && entry.retired {
		if !syn {
			return false, true
		}
		delete(s.flows, flow)
		exists = false
	}
	if exists {
		entry.expires = bindingExpiry(now, flow, entry.direct)
		if entry.direct && (flow.Protocol == udpProtocol || syn) {
			identity, ok := s.policy.resolve(flow)
			entry.retired = !ok || identity != entry.owner
		}
		s.flows[flow] = entry
		return entry.direct && !entry.retired, entry.retired
	}
	previous, retired := s.retired[flow]
	retired = retired && now.Before(previous.expires)
	if retired {
		previous.expires = now.Add(flowIdle)
		s.retired[flow] = previous
	}
	if flow.Protocol == tcpProtocol && !syn {
		return false, retired
	}
	identity, selected := s.policy.resolve(flow)
	if retired && !selected && flow.Protocol == udpProtocol {
		socket := socketOwner{pid: identity.PID, created: identity.SocketCreated}
		if socket.pid == 0 || socket.created == 0 || socket == previous.owner {
			return false, true
		}
	}
	if len(s.flows) >= maxFlows || (!retired && len(s.flows)+len(s.retired) >= 2*maxFlows) {
		return false, selected
	}
	delete(s.retired, flow)
	if selected || (flow.Protocol == tcpProtocol && len(s.flows) < maxFlows-maxDirectRelays) {
		s.flows[flow] = binding{owner: identity, direct: selected, expires: bindingExpiry(now, flow, selected)}
	}
	return selected, false
}

func (s *session) claim(flow Flow) (Identity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.flows[flow]; flow.Protocol == udpProtocol && entry.direct && !entry.reserved {
		entry.reserved = true
		s.flows[flow] = entry
	}
	return s.claimLocked(flow)
}

func (s *session) claimLocked(flow Flow) (Identity, bool) {
	entry, exists := s.flows[flow]
	if !exists || !entry.direct || s.mux.active.Load() != s || s.ctx.Err() != nil {
		return Identity{}, false
	}
	return entry.owner, !entry.retired && time.Now().Before(entry.expires)
}

func (s *session) retire(flow Flow, owner Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.flows[flow]; ok && entry.direct && entry.owner == owner {
		s.retireLocked(flow, entry, time.Now())
	}
}

func (s *session) inject(data []byte) {
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), data...)),
	})
	protocol := header.IPv4ProtocolNumber
	if data[0]>>4 == 6 {
		protocol = header.IPv6ProtocolNumber
	}
	s.endpoint.InjectInbound(protocol, packet)
	packet.DecRef()
}

type directLink struct {
	*channel.Endpoint
	session *session
}

func (l *directLink) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	for i, packet := range packets.AsSlice() {
		data := packet.ToBuffer()
		_, err := l.session.Write(data.Flatten())
		data.Release()
		if err != nil {
			return i, &tcpip.ErrInvalidEndpointState{}
		}
	}
	return packets.Len(), nil
}

func (s *session) Write(packet []byte) (int, error) {
	if s.ctx.Err() != nil || s.mux.active.Load() != s {
		return 0, io.ErrClosedPipe
	}
	reply, _, ok := packetFlow(packet)
	if !ok {
		return len(packet), nil
	}
	flow := Flow{Source: reply.Destination, Destination: reply.Source, Protocol: reply.Protocol}
	s.mu.Lock()
	owner, granted := s.claimLocked(flow)
	s.mu.Unlock()
	if !granted {
		return len(packet), nil
	}
	identity, current := s.policy.resolve(flow)
	if !current || owner != identity {
		return len(packet), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mux.write.Lock()
	defer s.mux.write.Unlock()
	if s.mux.active.Load() != s {
		return 0, io.ErrClosedPipe
	}
	if grant, ok := s.claimLocked(flow); !ok || grant != owner {
		return len(packet), nil
	}
	n, err := s.mux.device.Write([][]byte{packet}, 0)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, io.ErrShortWrite
	}
	return len(packet), nil
}

func packetFlow(packet []byte) (Flow, bool, bool) {
	var source, destination netip.Addr
	var offset, length int
	var protocol uint8
	if len(packet) < 20 {
		return Flow{}, false, false
	}
	switch packet[0] >> 4 {
	case 4:
		offset = int(packet[0]&15) * 4
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if offset != 20 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return Flow{}, false, false
		}
		protocol = packet[9]
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 {
			return Flow{}, false, false
		}
		offset = 40
		length = offset + int(binary.BigEndian.Uint16(packet[4:6]))
		protocol = packet[6]
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return Flow{}, false, false
	}
	if length != len(packet) || source.IsUnspecified() || !destination.IsGlobalUnicast() ||
		destination.IsLoopback() || destination.Is4In6() ||
		(protocol != tcpProtocol && protocol != udpProtocol) {
		return Flow{}, false, false
	}
	minimum := 8
	if protocol == tcpProtocol {
		minimum = 20
	}
	if length < offset+minimum {
		return Flow{}, false, false
	}
	transport := packet[offset:]
	sourcePort, destinationPort := binary.BigEndian.Uint16(transport), binary.BigEndian.Uint16(transport[2:])
	if sourcePort == 0 || destinationPort == 0 {
		return Flow{}, false, false
	}
	syn := false
	if protocol == tcpProtocol {
		headerLength := int(transport[12]>>4) * 4
		if headerLength < minimum || headerLength > len(transport) {
			return Flow{}, false, false
		}
		syn = transport[13]&0x17 == 0x02
	} else if int(binary.BigEndian.Uint16(transport[4:])) != len(transport) {
		return Flow{}, false, false
	}
	return Flow{netip.AddrPortFrom(source, sourcePort), netip.AddrPortFrom(destination, destinationPort), protocol}, syn, true
}
