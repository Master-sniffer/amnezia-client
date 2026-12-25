package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

const winsockAddressNotAvailable = syscall.Errno(10049)

type destination struct {
	label string
	peer  netip.AddrPort
}

type socketSequence struct {
	name    string
	network string
	bind    netip.Addr
	peers   []destination
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "UDP probe:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("udpMixedFamilyProbe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	selfTest := flags.Bool("self-test", false, "run against local IPv4 and IPv6 echo listeners")
	ipv4 := flags.String("ipv4", "", "IPv4 echo host address")
	ipv6 := flags.String("ipv6", "", "IPv6 echo host address")
	port := flags.Int("port", 0, "UDP echo port for both families")
	bindIPv4 := flags.String("bind-ipv4", "", "optional local IPv4 address for the AF_INET control")
	timeout := flags.Duration("timeout", 3*time.Second, "deadline for a request and response")
	usage := "usage: udpMixedFamilyProbe [-self-test | -ipv4 ADDRESS -ipv6 ADDRESS -port PORT [-bind-ipv4 ADDRESS]] [-timeout 3s]"
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New(usage)
	}
	if *timeout <= 0 || *timeout > time.Minute {
		return errors.New("timeout must be greater than zero and at most 1m")
	}

	v4, v6 := netip.IPv4Unspecified(), netip.IPv6Unspecified()
	controlLocal := netip.IPv4Unspecified()
	if *selfTest {
		if *ipv4 != "" || *ipv6 != "" || *port != 0 || *bindIPv4 != "" {
			return errors.New(usage)
		}
		v4, v6 = netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
		echo6, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(v6, 0)))
		if err != nil {
			return socketError("IPv6 loopback", "bind echo listener", err)
		}
		defer echo6.Close()
		*port = echo6.LocalAddr().(*net.UDPAddr).Port
		echo4, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(v4, uint16(*port))))
		if err != nil {
			return socketError("IPv4 loopback", "bind echo listener", err)
		}
		defer echo4.Close()
		go echo(echo6)
		go echo(echo4)
	} else {
		var err4, err6 error
		v4, err4 = netip.ParseAddr(*ipv4)
		v6, err6 = netip.ParseAddr(*ipv6)
		if err4 != nil || err6 != nil || !v4.Is4() || !v6.Is6() || v6.Is4In6() ||
			v4.IsUnspecified() || v6.IsUnspecified() || v4.IsMulticast() || v6.IsMulticast() ||
			*port < 1 || *port > 65535 {
			return errors.New(usage)
		}
		if *bindIPv4 != "" {
			controlLocal, err4 = netip.ParseAddr(*bindIPv4)
			if err4 != nil || !controlLocal.Is4() ||
				(!controlLocal.IsGlobalUnicast() && !controlLocal.IsLoopback() && !controlLocal.IsLinkLocalUnicast()) {
				return errors.New("AF_INET control requires a local unicast IPv4 address")
			}
		}
	}

	receiverPort := uint16(*port)
	mapped := destination{"IPv4-mapped", netip.AddrPortFrom(netip.AddrFrom16(v4.As16()), receiverPort)}
	native := destination{"IPv6", netip.AddrPortFrom(v6, receiverPort)}
	control := destination{"IPv4", netip.AddrPortFrom(v4, receiverPort)}
	sequences := []socketSequence{
		{"dual-stack IPv4-mapped then IPv6", "udp", netip.IPv6Unspecified(), []destination{mapped, native}},
		{"dual-stack IPv6 then IPv4-mapped", "udp", netip.IPv6Unspecified(), []destination{native, mapped}},
		{"AF_INET control", "udp4", controlLocal, []destination{control, control}},
	}
	if *selfTest {
		sequences = append(sequences, socketSequence{"AF_INET bound control", "udp4", v4, []destination{control, control}})
	}
	failed := false
	for _, sequence := range sequences {
		err := probe(sequence.network, sequence.bind, sequence.peers, *timeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", sequence.name, err)
			failed = true
		} else {
			fmt.Printf("PASS %s\n", sequence.name)
		}
	}
	if failed {
		return errors.New("one or more socket sequences failed")
	}
	return nil
}

func echo(conn *net.UDPConn) {
	var payload [64]byte
	for {
		size, peer, err := conn.ReadFromUDPAddrPort(payload[:])
		if err != nil {
			return
		}
		if _, err := conn.WriteToUDPAddrPort(payload[:size], peer); err != nil {
			return
		}
	}
}

func probe(network string, bind netip.Addr, peers []destination, timeout time.Duration) error {
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(bind, 0)))
	if err != nil {
		return socketError(network, "bind", err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if local.Port() == 0 || local.Addr().Is4() != bind.Is4() || (!bind.IsUnspecified() && local.Addr() != bind) {
		return errors.New("socket did not bind to the requested address and an ephemeral port")
	}

	var failures []error
	if bind == netip.IPv6Unspecified() && !local.Addr().IsUnspecified() {
		failures = append(failures, errors.New("dual-stack wildcard was changed to a specific address"))
	}
	for index, dest := range peers {
		if err := exchange(conn, dest, byte(index), timeout); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func exchange(conn *net.UDPConn, dest destination, requestIndex byte, timeout time.Duration) error {
	var request [17]byte
	request[0] = requestIndex
	if _, err := rand.Read(request[1:]); err != nil {
		return socketError(dest.label, "generate request ID", err)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return socketError(dest.label, "set deadline", err)
	}
	size, err := conn.WriteToUDPAddrPort(request[:], dest.peer)
	if err != nil {
		return socketError(dest.label, "send", err)
	}
	if size != len(request) {
		return fmt.Errorf("%s send: incomplete datagram", dest.label)
	}
	var reply [64]byte
	size, peer, err := conn.ReadFromUDPAddrPort(reply[:])
	if err != nil {
		return socketError(dest.label, "receive", err)
	}
	if peer != dest.peer {
		return fmt.Errorf("%s receive: reply address, family or port differs from the receiver", dest.label)
	}
	if !bytes.Equal(reply[:size], request[:]) {
		return fmt.Errorf("%s receive: reply does not match the request ID", dest.label)
	}
	return nil
}

func socketError(label, operation string, err error) error {
	if errors.Is(err, winsockAddressNotAvailable) {
		return fmt.Errorf("%s %s: WSAEADDRNOTAVAIL (10049)", label, operation)
	}
	var netError net.Error
	if errors.As(err, &netError) && netError.Timeout() {
		return fmt.Errorf("%s %s: timed out", label, operation)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Errorf("%s %s: socket error %d", label, operation, errno)
	}
	return fmt.Errorf("%s %s: failed", label, operation)
}
