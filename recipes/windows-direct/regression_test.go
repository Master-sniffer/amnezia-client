package direct

import (
	"context"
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
