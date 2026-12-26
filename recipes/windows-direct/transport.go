package direct

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	maxDirectRelays = 128
	relayCheckEvery = 500 * time.Millisecond
	relayDialLimit  = 5 * time.Second
	relayWriteLimit = 5 * time.Second
	tcpIdleLimit    = 5 * time.Minute
	udpIdleLimit    = 30 * time.Second
)

type policy struct {
	resolve func(Flow) (Identity, bool)
	dial    func(context.Context, Flow) (net.Conn, error)
}

type transport struct {
	ctx    context.Context
	cancel context.CancelFunc
	policy *policy
	claim  func(Flow) (Identity, bool)
	retire func(Flow, Identity)

	mu     sync.Mutex
	closed bool
	active map[Flow]struct{}
	done   sync.WaitGroup
}

func newTransport(ctx context.Context, p *policy, claim func(Flow) (Identity, bool), retire func(Flow, Identity)) *transport {
	ctx, cancel := context.WithCancel(ctx)
	return &transport{
		ctx: ctx, cancel: cancel, policy: p, claim: claim, retire: retire,
		active: make(map[Flow]struct{}),
	}
}

func (t *transport) close() {
	t.mu.Lock()
	t.closed = true
	t.cancel()
	t.mu.Unlock()
	t.done.Wait()
}

func (t *transport) HandleTCP(conn adapter.TCPConn) {
	t.accept(conn, endpointFlow(conn.ID(), 6))
}

func (t *transport) HandleUDP(conn adapter.UDPConn) {
	t.accept(conn, endpointFlow(conn.ID(), 17))
}

func endpointFlow(id *stack.TransportEndpointID, protocol uint8) Flow {
	if id == nil {
		return Flow{}
	}
	source, sourceOK := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	destination, destinationOK := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !sourceOK || !destinationOK || id.RemotePort == 0 || id.LocalPort == 0 {
		return Flow{}
	}
	return Flow{
		Source:      netip.AddrPortFrom(source, id.RemotePort),
		Destination: netip.AddrPortFrom(destination, id.LocalPort),
		Protocol:    protocol,
	}
}

func (t *transport) accept(app net.Conn, flow Flow) {
	if !flow.Source.IsValid() || !flow.Destination.IsValid() {
		app.Close()
		return
	}
	t.mu.Lock()
	identity, granted := t.claim(flow)
	_, duplicate := t.active[flow]
	identified := granted && identity.PID != 0 && identity.Created != 0 &&
		identity.SocketCreated != 0 && identity.NativePath != ""
	accepted := identified && !t.closed && t.ctx.Err() == nil && !duplicate && len(t.active) < maxDirectRelays
	if accepted {
		t.active[flow] = struct{}{}
		t.done.Add(1)
	}
	t.mu.Unlock()
	if !accepted {
		app.Close()
		if !duplicate && flow.Protocol == udpProtocol && (granted || identity.PID != 0) {
			t.mu.Lock()
			if _, active := t.active[flow]; !active {
				t.retire(flow, identity)
			}
			t.mu.Unlock()
		}
		return
	}
	go func() {
		defer t.done.Done()
		defer func() {
			t.mu.Lock()
			delete(t.active, flow)
			t.retire(flow, identity)
			t.mu.Unlock()
		}()
		t.relay(app, flow, identity)
	}()
}

func (t *transport) current(flow Flow, identity Identity) bool {
	if t.ctx.Err() != nil {
		return false
	}
	owner, granted := t.claim(flow)
	if !granted || owner != identity {
		return false
	}
	owner, resolved := t.policy.resolve(flow)
	if !resolved || owner != identity || t.ctx.Err() != nil {
		return false
	}
	owner, granted = t.claim(flow)
	return granted && owner == identity
}

func (t *transport) relay(app net.Conn, flow Flow, identity Identity) {
	defer app.Close()
	stopClosingApp := context.AfterFunc(t.ctx, func() { app.Close() })
	defer stopClosingApp()

	current := func() bool { return t.current(flow, identity) }
	if !current() {
		return
	}
	dialContext, cancelDial := context.WithTimeout(t.ctx, relayDialLimit)
	peer, err := t.policy.dial(dialContext, flow)
	cancelDial()
	if peer != nil {
		defer peer.Close()
	}
	if err != nil || peer == nil || !current() {
		return
	}
	stopClosingPeer := context.AfterFunc(t.ctx, func() { peer.Close() })
	defer stopClosingPeer()

	datagrams := flow.Protocol == 17
	start := time.Now()
	var lastActivity atomic.Int64
	relayDone := make(chan error, 2)
	transfer := func(destination, source net.Conn) {
		relayDone <- pumpDirect(destination, source, datagrams, start, &lastActivity, current)
	}
	go transfer(peer, app)
	go transfer(app, peer)

	result := <-relayDone
	if datagrams || result != nil {
		app.Close()
		peer.Close()
	}
	<-relayDone
}

type closeWriter interface {
	CloseWrite() error
}

func pumpDirect(destination, source net.Conn, datagrams bool, start time.Time, lastActivity *atomic.Int64, current func() bool) error {
	size, idleLimit := 32*1024, tcpIdleLimit
	if datagrams {
		size, idleLimit = 65535, udpIdleLimit
	}
	buffer := make([]byte, size)

	for {
		if err := source.SetReadDeadline(time.Now().Add(relayCheckEvery)); err != nil {
			return err
		}
		n, readErr := source.Read(buffer)
		if n > 0 || (datagrams && readErr == nil) {
			if err := writeDirect(destination, buffer[:n], datagrams, current); err != nil {
				return err
			}
			lastActivity.Store(int64(time.Since(start)))
		}
		if readErr == nil {
			continue
		}
		var timeout net.Error
		if errors.As(readErr, &timeout) && timeout.Timeout() && time.Since(start)-time.Duration(lastActivity.Load()) < idleLimit {
			if !current() {
				return net.ErrClosed
			}
			continue
		}
		if !datagrams && errors.Is(readErr, io.EOF) && current() {
			if writer, ok := destination.(closeWriter); ok {
				return writer.CloseWrite()
			}
		}
		return readErr
	}
}

func writeDirect(destination net.Conn, data []byte, datagram bool, current func() bool) error {
	for {
		if err := destination.SetWriteDeadline(time.Now().Add(relayWriteLimit)); err != nil {
			return err
		}
		if !current() {
			return net.ErrClosed
		}
		n, err := destination.Write(data)
		if err != nil {
			return err
		}
		if n == len(data) {
			return nil
		}
		if n <= 0 || datagram {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
}

var _ adapter.TransportHandler = (*transport)(nil)
