package direct

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var firstTestOwner = Identity{PID: 21, Created: 100, NativePath: "\\Device\\Volume\\app.exe", SocketCreated: 200}

func testFlow(ipv6 bool, protocol uint8) Flow {
	source, destination := "192.0.2.2:41000", "198.51.100.2:443"
	if ipv6 {
		source, destination = "[2001:db8::2]:41000", "[2001:db8:1::2]:443"
	}
	return Flow{Source: netip.MustParseAddrPort(source), Destination: netip.MustParseAddrPort(destination), Protocol: protocol}
}

func makeEndpointID(flow Flow) *stack.TransportEndpointID {
	return &stack.TransportEndpointID{
		RemoteAddress: tcpip.AddrFromSlice(flow.Source.Addr().AsSlice()),
		RemotePort:    flow.Source.Port(),
		LocalAddress:  tcpip.AddrFromSlice(flow.Destination.Addr().AsSlice()),
		LocalPort:     flow.Destination.Port(),
	}
}

type testTCPEndpoint struct {
	net.Conn
	id *stack.TransportEndpointID
}

func (e testTCPEndpoint) ID() *stack.TransportEndpointID { return e.id }
func (e testTCPEndpoint) CloseWrite() error {
	if writer, ok := e.Conn.(closeWriter); ok {
		return writer.CloseWrite()
	}
	return net.ErrClosed
}

type testUDPEndpoint struct {
	net.Conn
	id *stack.TransportEndpointID
}

func (e testUDPEndpoint) ID() *stack.TransportEndpointID { return e.id }
func (e testUDPEndpoint) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := e.Read(p)
	return n, e.RemoteAddr(), err
}
func (e testUDPEndpoint) WriteTo(p []byte, _ net.Addr) (int, error) { return e.Write(p) }

func TestDirectRelayOverLoopback(t *testing.T) {
	for _, tc := range []struct {
		name, network, loopback string
		ipv6                    bool
		protocol                uint8
	}{
		{"TCP4", "tcp4", "127.0.0.1:0", false, 6},
		{"TCP6", "tcp6", "[::1]:0", true, 6},
		{"UDP4", "udp4", "127.0.0.1:0", false, 17},
		{"UDP6", "udp6", "[::1]:0", true, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow := testFlow(tc.ipv6, tc.protocol)
			var peerAddress net.Addr
			if tc.protocol == 6 {
				listener, err := net.Listen(tc.network, tc.loopback)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				peerAddress = listener.Addr()
				go func() {
					conn, err := listener.Accept()
					if err == nil {
						defer conn.Close()
						io.Copy(conn, conn)
					}
				}()
			} else {
				listener, err := net.ListenPacket(tc.network, tc.loopback)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				peerAddress = listener.LocalAddr()
				go func() {
					buffer := make([]byte, 1500)
					for {
						n, addr, err := listener.ReadFrom(buffer)
						if err != nil {
							return
						}
						listener.WriteTo(buffer[:n], addr)
					}
				}()
			}
			var retired atomic.Bool
			resolve := func(candidate Flow) (Identity, bool) {
				return firstTestOwner, candidate == flow && !retired.Load()
			}
			tr := newTransport(context.Background(), &policy{
				resolve: resolve,
				dial: func(ctx context.Context, received Flow) (net.Conn, error) {
					if received != flow {
						return nil, errors.New("dial requested for unexpected endpoint")
					}
					return new(net.Dialer).DialContext(ctx, tc.network, peerAddress.String())
				},
			}, resolve, func(Flow, Identity) { retired.Store(true) })
			defer tr.close()

			app, endpoint := net.Pipe()
			defer app.Close()
			if tc.protocol == 6 {
				tr.HandleTCP(testTCPEndpoint{endpoint, makeEndpointID(flow)})
			} else {
				tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(flow)})
			}
			app.SetDeadline(time.Now().Add(5 * time.Second))
			want := bytes.Repeat([]byte{29, 37}, 640)
			if _, err := app.Write(want); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(app, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("wrong echoed payload: %v", err)
			}
			tr.close()
			if !retired.Load() {
				t.Fatal("transport returned before retiring the flow")
			}
			if _, err := app.Write(want); err == nil {
				t.Fatal("application endpoint remained open after cancellation")
			}
		})
	}
}

func TestDirectUDPRejectsReplyAfterSocketReuse(t *testing.T) {
	flow := testFlow(true, 17)
	var identity atomic.Value
	identity.Store(firstTestOwner)
	resolve := func(Flow) (Identity, bool) { return identity.Load().(Identity), true }
	claim := func(Flow) (Identity, bool) { return firstTestOwner, true }
	peer, network := net.Pipe()
	defer network.Close()
	tr := newTransport(context.Background(), &policy{
		resolve: resolve,
		dial:    func(context.Context, Flow) (net.Conn, error) { return peer, nil },
	}, claim, func(Flow, Identity) {})
	defer tr.close()

	app, endpoint := net.Pipe()
	defer app.Close()
	tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(flow)})
	app.SetDeadline(time.Now().Add(5 * time.Second))
	network.SetDeadline(time.Now().Add(5 * time.Second))

	go app.Write([]byte("out"))
	buf := make([]byte, 32)
	if n, err := network.Read(buf); err != nil || string(buf[:n]) != "out" {
		t.Fatalf("initial UDP request: bytes=%d, error=%v", n, err)
	}
	reusedOwner := firstTestOwner
	reusedOwner.SocketCreated++
	identity.Store(reusedOwner)
	network.Write([]byte("stale reply"))
	if n, err := app.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("stale datagram delivered or endpoint stayed open: bytes=%d, error=%v", n, err)
	}
}

func TestDirectUDPRejectedEndpoint(t *testing.T) {
	flow := testFlow(true, udpProtocol)
	owner := firstTestOwner
	visible := true
	p := &policy{resolve: func(Flow) (Identity, bool) { return owner, visible }}
	s := &session{mux: &Mux{}, ctx: context.Background(), policy: p, flows: make(map[Flow]binding)}
	s.mux.active.Store(s)
	tr := newTransport(s.ctx, p, s.claim, s.retire)
	defer tr.close()
	reject := func() {
		t.Helper()
		app, endpoint := net.Pipe()
		defer app.Close()
		tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(flow)})
		app.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("rejected UDP endpoint remained open: %v", err)
		}
	}
	for i := range maxDirectRelays {
		other := flow
		other.Source = netip.AddrPortFrom(flow.Source.Addr(), uint16(30000+i))
		tr.active[other] = struct{}{}
	}
	if direct, drop := s.route(flow, false); !direct || drop {
		t.Fatal("initial UDP flow was not selected")
	}
	reject()
	clear(tr.active)
	owner.SocketCreated++
	if direct, drop := s.route(flow, false); !direct || drop {
		t.Fatal("a rejected relay blocked a new UDP socket after capacity recovered")
	}
	visible = false
	if direct, drop := s.route(flow, false); direct || !drop {
		t.Fatal("missing owner did not revoke the pending UDP grant")
	}
	reject()
	visible = true
	if direct, drop := s.route(flow, false); !direct || drop {
		t.Fatal("closed unclaimed UDP endpoint kept blocking a verified retry")
	}
	tr.active[flow] = struct{}{}
	reject()
	if grant, ok := s.claim(flow); !ok || grant != owner {
		t.Fatal("duplicate endpoint revoked the new socket's active relay")
	}
}

func TestDirectUDPExpiryDuringDial(t *testing.T) {
	flow := testFlow(true, udpProtocol)
	dialing, resume := make(chan struct{}), make(chan struct{})
	p := &policy{
		resolve: func(Flow) (Identity, bool) { return firstTestOwner, true },
		dial: func(ctx context.Context, _ Flow) (net.Conn, error) {
			close(dialing)
			select {
			case <-resume:
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	s := &session{mux: &Mux{}, ctx: context.Background(), policy: p, flows: make(map[Flow]binding)}
	s.mux.active.Store(s)
	tr := newTransport(s.ctx, p, s.claim, s.retire)
	defer tr.close()
	if direct, drop := s.route(flow, false); !direct || drop {
		t.Fatal("initial UDP datagram was not selected")
	}
	app, endpoint := net.Pipe()
	defer app.Close()
	tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(flow)})
	select {
	case <-dialing:
	case <-time.After(time.Second):
		t.Fatal("UDP dial did not start")
	}
	s.mu.Lock()
	entry := s.flows[flow]
	entry.expires = time.Now().Add(-time.Second)
	s.flows[flow] = entry
	s.mu.Unlock()
	if direct, drop := s.route(flow, false); direct || !drop || tr.current(flow, firstTestOwner) {
		t.Error("a retry revived the expired relay before its endpoint closed")
	}
	close(resume)
	tr.done.Wait()
	if direct, drop := s.route(flow, false); !direct || drop {
		t.Fatal("verified UDP retry blocked after relay cleanup")
	}
}

func TestDirectRelayDoesNotDialUnknownOrReusedGrant(t *testing.T) {
	flow := testFlow(false, 6)
	for _, tc := range []struct {
		name      string
		isGranted bool
		current   Identity
	}{
		{"missing grant", false, firstTestOwner},
		{"reused process", true, Identity{PID: firstTestOwner.PID, Created: firstTestOwner.Created + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed atomic.Bool
			tr := newTransport(context.Background(), &policy{
				resolve: func(Flow) (Identity, bool) { return tc.current, true },
				dial: func(context.Context, Flow) (net.Conn, error) {
					dialed.Store(true)
					return nil, nil
				},
			}, func(Flow) (Identity, bool) { return firstTestOwner, tc.isGranted }, func(Flow, Identity) {})
			defer tr.close()

			app, endpoint := net.Pipe()
			defer app.Close()
			tr.HandleTCP(testTCPEndpoint{endpoint, makeEndpointID(flow)})
			app.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || dialed.Load() {
				t.Fatalf("unexpected dial or live stale endpoint: dialed=%t error=%v", dialed.Load(), err)
			}
		})
	}
}

func TestDirectRelayCancelsPendingDial(t *testing.T) {
	flow := testFlow(true, 6)
	entered := make(chan struct{})
	shutdown := make(chan struct{})
	resolve := func(Flow) (Identity, bool) { return firstTestOwner, true }
	tr := newTransport(context.Background(), &policy{
		resolve: resolve,
		dial: func(ctx context.Context, _ Flow) (net.Conn, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}, resolve, func(Flow, Identity) {})
	defer tr.close()

	app, endpoint := net.Pipe()
	defer app.Close()
	tr.HandleTCP(testTCPEndpoint{endpoint, makeEndpointID(flow)})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not start")
	}
	go func() {
		tr.close()
		close(shutdown)
	}()
	select {
	case <-shutdown:
	case <-time.After(5 * time.Second):
		t.Fatal("transport did not shut down while dialing")
	}
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("endpoint remained open after dial cancellation: %v", err)
	}
}

func TestDirectRelayClosesDialCompletedAfterRevocation(t *testing.T) {
	flow := testFlow(true, 17)
	entered := make(chan struct{})
	allowReturn := make(chan struct{})
	var invalid atomic.Bool
	resolve := func(Flow) (Identity, bool) { return firstTestOwner, !invalid.Load() }
	peer, network := net.Pipe()
	defer network.Close()
	tr := newTransport(context.Background(), &policy{
		resolve: resolve,
		dial: func(ctx context.Context, _ Flow) (net.Conn, error) {
			close(entered)
			select {
			case <-allowReturn:
				return peer, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}, resolve, func(Flow, Identity) {})
	defer tr.close()

	app, endpoint := net.Pipe()
	defer app.Close()
	tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(flow)})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not start")
	}
	invalid.Store(true)
	close(allowReturn)
	for _, conn := range []net.Conn{app, network} {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("revoked relay connection remained open: %v", err)
		}
	}
}

func TestDirectTCPPreservesHalfClose(t *testing.T) {
	flow := testFlow(true, 6)
	appListener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer appListener.Close()
	app, err := net.DialTCP("tcp6", nil, appListener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	endpoint, err := appListener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()

	peerListener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer peerListener.Close()
	go func() {
		conn, err := peerListener.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := io.ReadAll(conn)
		if err == nil {
			conn.Write(request)
		}
	}()

	resolve := func(Flow) (Identity, bool) { return firstTestOwner, true }
	tr := newTransport(context.Background(), &policy{
		resolve: resolve,
		dial: func(ctx context.Context, _ Flow) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp6", peerListener.Addr().String())
		},
	}, resolve, func(Flow, Identity) {})
	defer tr.close()

	tr.HandleTCP(testTCPEndpoint{endpoint, makeEndpointID(flow)})
	app.SetDeadline(time.Now().Add(5 * time.Second))
	want := []byte("response follows application FIN")
	if _, err := app.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(app)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("half-closed relay returned %d bytes: %v", len(got), err)
	}
}
