package direct

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestDirectReplyRejectsGrantRevokedDuringResolution(t *testing.T) {
	for _, reason := range []string{"retired-flow", "deactivated-session"} {
		t.Run(reason, func(t *testing.T) {
			device := &memoryTun{output: make(chan []byte, 1)}
			mux := &Mux{device: device}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			packet := udpPacket(false, 443)
			reply, _, ok := packetFlow(packet)
			if !ok {
				t.Fatal("invalid test reply")
			}
			flow := Flow{Source: reply.Destination, Destination: reply.Source, Protocol: reply.Protocol}
			owner := Identity{PID: 20, Created: 100, SocketCreated: 200, NativePath: `\Device\Volume\app.exe`}
			resolving := make(chan struct{})
			resume := make(chan struct{})
			finished := make(chan struct{})
			s := &session{
				mux:   mux,
				ctx:   ctx,
				flows: map[Flow]binding{flow: {owner: owner, direct: true, expires: time.Now().Add(time.Minute)}},
				policy: &policy{resolve: func(Flow) (Identity, bool) {
					close(resolving)
					<-resume
					return owner, true
				}},
			}
			mux.active.Store(s)
			go func() {
				defer close(finished)
				s.Write(packet)
			}()
			defer close(resume)
			select {
			case <-resolving:
			case <-time.After(time.Second):
				t.Fatal("reply did not enter owner resolution")
			}
			if reason == "retired-flow" {
				s.retire(flow, owner)
			} else {
				mux.active.CompareAndSwap(s, nil)
				if _, ok := s.claim(flow); ok {
					t.Error("a detached session could still open a relay")
				}
				cancel()
			}
			resume <- struct{}{}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("reply write did not finish")
			}
			select {
			case <-device.output:
				t.Fatal("reply reached Wintun after its Directly grant was revoked")
			default:
			}
		})
	}
}

func TestDirectIdleAndLostUplink(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		identity, selected := firstTestOwner, true
		s := &session{mux: &Mux{}, ctx: context.Background(), flows: make(map[Flow]binding),
			policy: &policy{resolve: func(Flow) (Identity, bool) { return identity, selected }},
		}
		s.mux.active.Store(s)
		tcp := testFlow(v6, tcpProtocol)
		if direct, drop := s.route(tcp, true); !direct || drop {
			t.Fatal("SYN was not selected")
		}
		now := time.Now()
		if !s.flows[tcp].expires.After(now.Add(tcpIdleLimit)) {
			t.Error("a Directly TCP grant can expire before the transport's idle timeout")
		}
		entry := s.flows[tcp]
		entry.expires = now.Add(-time.Second)
		s.flows[tcp] = entry
		s.nextSweep = time.Time{}
		if direct, drop := s.route(tcp, false); direct || !drop {
			t.Error("expired Directly TCP data was forwarded to the ordinary VPN")
		}
		retired := s.retired[tcp]
		retired.expires = now.Add(time.Second)
		s.retired[tcp] = retired
		if direct, drop := s.route(tcp, false); direct || !drop || !s.retired[tcp].expires.After(retired.expires) {
			t.Error("continued TCP retransmissions lost protection against VPN fallback")
		}
		if direct, drop := s.route(tcp, true); !direct || drop {
			t.Fatal("new TCP connection did not recover")
		}

		udp := testFlow(v6, udpProtocol)
		if direct, drop := s.route(udp, false); !direct || drop {
			t.Fatal("UDP was not selected")
		}
		dialed := false
		s.policy.dial = func(context.Context, Flow) (net.Conn, error) {
			dialed = true
			return nil, syscall.Errno(10049)
		}
		tr := newTransport(s.ctx, s.policy, s.claim, s.retire)
		app, endpoint := net.Pipe()
		tr.HandleUDP(testUDPEndpoint{endpoint, makeEndpointID(udp)})
		tr.done.Wait()
		tr.close()
		app.Close()
		if !dialed {
			t.Fatal("UDP relay did not attempt the uplink")
		}
		if _, ok := s.claim(udp); ok {
			t.Fatal("closed relay retained its UDP grant")
		}
		selected = false
		for _, identity = range []Identity{firstTestOwner, {}} {
			retired := s.retired[udp]
			retired.expires = time.Now().Add(time.Second)
			s.retired[udp] = retired
			if direct, drop := s.route(udp, false); direct || !drop || !s.retired[udp].expires.After(retired.expires) {
				t.Error("unverified UDP retries lost protection against VPN fallback after a failed dial")
			}
		}
		identity, selected = firstTestOwner, true
		if direct, drop := s.route(udp, false); !direct || drop {
			t.Fatal("verified UDP socket could not retry after its uplink returned")
		}
		s.retire(udp, firstTestOwner)
		identity.SocketCreated++
		selected = false
		if direct, drop := s.route(udp, false); direct || drop {
			t.Fatal("a different unselected UDP socket lost the ordinary VPN path")
		}
		if _, ok := s.retired[udp]; ok {
			t.Fatal("the old UDP sender survived confirmed port reuse")
		}
	}
}

func TestDirectRetriesWithManyRetiredSockets(t *testing.T) {
	flow := testFlow(false, udpProtocol)
	s := &session{
		flows: make(map[Flow]binding), retired: make(map[Flow]retiredSocket),
		policy: &policy{resolve: func(Flow) (Identity, bool) { return firstTestOwner, true }},
	}
	expires := time.Now().Add(flowIdle)
	for port := 1; port <= 2*maxFlows; port++ {
		other := flow
		other.Source = netip.AddrPortFrom(flow.Source.Addr(), uint16(port))
		s.retired[other] = retiredSocket{expires: expires}
	}
	flow.Source = netip.AddrPortFrom(flow.Source.Addr(), 53001)
	if direct, drop := s.route(flow, false); direct || !drop {
		t.Fatal("a new flow bypassed the limit on active and retired sockets")
	}
	flow.Source = netip.AddrPortFrom(flow.Source.Addr(), 1)
	for i := 0; i < 2; i++ {
		if direct, drop := s.route(flow, false); !direct || drop {
			t.Fatal("a verified UDP sender could not recover at capacity")
		}
		s.retire(flow, firstTestOwner)
	}
}
