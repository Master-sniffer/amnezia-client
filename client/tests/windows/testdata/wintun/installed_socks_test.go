package direct

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

var errUnexpectedDatagram = errors.New("unexpected UDP datagram")

func TestNativeSOCKSBackgroundBroadcast(t *testing.T) {
	failures := make(chan error, 1)
	endpoint, count := newNativeSOCKS(t, failures)
	client, err := proxy.NewSocks5(strings.TrimPrefix(endpoint, "socks5://"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialUDP(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(target netip.AddrPort, payload []byte) {
		t.Helper()
		if _, err := conn.WriteTo(payload, net.UDPAddrFromAddrPort(target)); err != nil {
			t.Fatal(err)
		}
	}
	send(netip.MustParseAddrPort("169.254.255.255:137"), make([]byte, 68))
	target := netip.AddrPortFrom(nativeTargets[0], nativePort)
	want := []byte("wintun-test-0-0")
	send(target, want)
	var reply [128]byte
	n, source, err := conn.ReadFrom(reply[:])
	if err != nil || source.String() != target.String() || !bytes.Equal(reply[:n], want) || count.Load() != 1 {
		t.Fatalf("expected one ordinary echo, got %d bytes from %v, count=%d err=%v", n, source, count.Load(), err)
	}
	select {
	case err := <-failures:
		t.Fatal(err)
	default:
	}
	send(target, make([]byte, 1200))
	select {
	case err := <-failures:
		if !errors.Is(err, errUnexpectedDatagram) || count.Load() != 1 {
			t.Fatalf("unexpected rejection: count=%d err=%v", count.Load(), err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unexpected traffic to the test target was not reported")
	}
}

func newNativeSOCKS(t *testing.T, failures chan<- error) (string, *atomic.Int32) {
	t.Helper()
	loopback := netip.MustParseAddr("127.0.0.1")
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	allowed := make(map[string]struct{}, 4)
	for family, target := range nativeTargets {
		address := socks5.ParseAddr(net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, nativePort)))
		for sequence := range 2 {
			packet, err := socks5.EncodeUDPPacket(address, fmt.Appendf(nil, "wintun-test-%d-%d", sequence, family))
			if err != nil {
				listener.Close()
				t.Fatal(err)
			}
			allowed[string(packet)] = struct{}{}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	count := new(atomic.Int32)
	report := func(err error) {
		if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			reportNativeFailure(failures, fmt.Errorf("local SOCKS5 fixture: %w", err))
		}
	}
	go func() {
		defer close(done)
		var sessions sync.WaitGroup
		defer sessions.Wait()
		for {
			control, err := listener.AcceptTCP()
			if err != nil {
				report(err)
				return
			}
			sessions.Add(1)
			go func() {
				defer sessions.Done()
				defer control.Close()
				stop := context.AfterFunc(ctx, func() { control.Close() })
				defer stop()
				report(nativeSOCKSAssociation(control, loopback, allowed, count, report))
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		listener.Close()
		<-done
	})
	return "socks5://" + listener.Addr().String(), count
}

func nativeSOCKSAssociation(control *net.TCPConn, loopback netip.Addr, allowed map[string]struct{},
	count *atomic.Int32, report func(error)) error {
	if err := control.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var request [10]byte
	if _, err := io.ReadFull(control, request[:3]); err != nil {
		return err
	}
	if !bytes.Equal(request[:3], []byte{5, 1, 0}) {
		return errors.New("expected the tun2socks no-auth greeting")
	}
	if _, err := control.Write([]byte{5, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(control, request[:]); err != nil {
		return err
	}
	if request != [10]byte{5, 3, 0, 1} {
		return errors.New("expected UDP ASSOCIATE for 0.0.0.0:0")
	}
	relay, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return err
	}
	defer relay.Close()
	reply := append([]byte{5, 0, 0}, socks5.ParseAddr(relay.LocalAddr())...)
	if _, err := control.Write(reply); err != nil {
		return err
	}
	if err := control.SetDeadline(time.Time{}); err != nil {
		return err
	}
	apipaBroadcast := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("169.254.255.255:137"))
	netbiosHeader, err := socks5.EncodeUDPPacket(socks5.ParseAddr(apipaBroadcast), nil)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [65535]byte
		var sender netip.AddrPort
		for {
			n, source, err := relay.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				report(err)
				return
			}
			if source.Addr() != loopback || (sender.IsValid() && source != sender) {
				report(errUnexpectedDatagram)
				continue
			}
			if bytes.HasPrefix(packet[:n], netbiosHeader) {
				continue
			}
			if _, ok := allowed[string(packet[:n])]; !ok {
				report(errUnexpectedDatagram)
				continue
			}
			sender = source
			count.Add(1)
			if _, err := relay.WriteToUDPAddrPort(packet[:n], sender); err != nil {
				report(err)
				return
			}
		}
	}()
	_, err = control.Read(request[:1])
	relay.Close()
	<-done
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("unexpected bytes on UDP association control connection")
	}
	return err
}
