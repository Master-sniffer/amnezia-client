package direct

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"amnezia.local/windows-probes/testsupport/http3probe"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

//go:embed network.ps1
var nativeNetwork string

const (
	nativeBoth byte = iota + 1
	nativeNeither
	nativeIPv4Only
	nativeColdHTTP3
)

const coldRounds = 3

func nativePS(action, name string, index uint32, extraEnv ...string) ([]byte, error) {
	timeout := time.Minute
	if action == "driver" {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", nativeNetwork)
	cmd.Env = append(os.Environ(), "AMNEZIA_TEST_ACTION="+action, "AMNEZIA_TEST_ALIAS="+name,
		fmt.Sprintf("AMNEZIA_TEST_INDEX=%d", index))
	cmd.Env = append(cmd.Env, extraEnv...)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	fmt.Fprintf(os.Stderr, "Wintun %s took %s\n", action, time.Since(start).Round(time.Millisecond))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("Wintun %s timed out after %s: %w", action, timeout, ctx.Err())
		}
		return nil, fmt.Errorf("%s temporary Wintun adapter: %w\n%s", action, err, out)
	}
	return out, nil
}

func nativeDriverCount() (uint64, error) {
	out, err := nativePS("driver", "", 0)
	if err != nil {
		return 0, err
	}
	digits, found := bytes.CutPrefix(bytes.TrimSpace(out), []byte("wintun-packages="))
	count, err := strconv.ParseUint(string(digits), 10, 32)
	if !found || err != nil {
		return 0, errors.New("invalid Wintun driver inventory")
	}
	return count, nil
}

func nativeAdapterName() string {
	return fmt.Sprintf("AmneziaDirectCI-%d-%d", os.Getpid(), time.Now().UnixNano())
}

func nativeAdapter(t *testing.T) (*tun.NativeTun, uint32, string) {
	t.Helper()
	name := nativeAdapterName()
	device, err := tun.CreateTUN(name, 1500)
	if err != nil {
		t.Fatal(err)
	}
	native := device.(*tun.NativeTun)
	var index uint32
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
		if index != 0 {
			if _, err := nativePS("verify-removed", name, index); err != nil {
				t.Error(err)
			}
		}
	})
	luid := native.LUID()
	convert := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceLuidToIndex")
	status, _, _ := convert.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
	if status != 0 || index == 0 {
		t.Fatalf("ConvertInterfaceLuidToIndex: %d", status)
	}
	return native, index, name
}

func nativeSecondAdapter(t *testing.T, primaryName string, primaryIndex uint32, primaryLUID uint64) (*tun.NativeTun, uint32, string, func()) {
	t.Helper()
	second, secondIndex, secondName := nativeAdapter(t)
	removeUplink := sync.OnceFunc(func() {
		if _, err := nativePS("remove-uplink", secondName, secondIndex); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(removeUplink)
	if _, err := nativePS("add-uplink", secondName, secondIndex); err != nil {
		t.Fatal(err)
	}
	if _, err := nativePS("verify-primary", primaryName, primaryIndex); err != nil {
		t.Fatal(err)
	}
	u := uplink(second.LUID())
	if uint64(u) == primaryLUID || primaryIndex == secondIndex {
		t.Fatal("expected distinct test interfaces")
	}
	requireNativeUplink(t, u, secondIndex)
	return second, secondIndex, secondName, removeUplink
}

func minimumNativeMTU(t *testing.T, primaryName string, primaryIndex uint32, primaryLUID uint64) {
	t.Helper()
	if _, err := nativePS("minimum-mtu", primaryName, primaryIndex); err != nil {
		t.Fatal(err)
	}
	requireNativeMTU(t, primaryIndex, primaryLUID)
}

func requireNativeMTU(t *testing.T, primaryIndex uint32, primaryLUID uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, family := range [...]uint16{windows.AF_INET, windows.AF_INET6} {
		for {
			row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: primaryLUID}
			err := windows.GetIpInterfaceEntry(&row)
			if err == nil && row.InterfaceIndex == primaryIndex && row.NlMtu == 1280 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("primary family %d: index=%d MTU=%d want index=%d MTU=1280, err=%v",
					family, row.InterfaceIndex, row.NlMtu, primaryIndex, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func requireNativeUplink(t *testing.T, u uplink, index uint32) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		err := checkUplink(uint64(u))
		for family, target := range nativeTargets {
			ip, routeIndex, sourceErr := u.source(target)
			got, _ := netip.AddrFromSlice(ip)
			if sourceErr != nil || routeIndex != index || got.Unmap() != nativeUplinkAddrs[family] {
				err = fmt.Errorf("GetBestRoute2 to %s selected %s on index %d: %v", target, ip, routeIndex, sourceErr)
				break
			}
		}
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("second Wintun uplink was not accepted: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func nativeInterfaces(fd windows.Handle, index uint32) error {
	const unicastIf = 31
	return errors.Join(
		windows.SetsockoptInt(fd, windows.IPPROTO_IP, unicastIf, int(bits.ReverseBytes32(index))),
		windows.SetsockoptInt(fd, windows.IPPROTO_IPV6, unicastIf, int(index)))
}

func nativeBoundIPv6Control(t *testing.T, index uint32) {
	t.Helper()
	fd, err := windows.Socket(windows.AF_INET6, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.Closesocket(fd)
	if err := windows.SetsockoptInt(fd, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 0); err != nil {
		t.Fatal(err)
	}
	if err := nativeInterfaces(fd, index); err != nil {
		t.Fatal(err)
	}
	if err := windows.Bind(fd, &windows.SockaddrInet6{Addr: nativeUplinkAddrs[1].As16()}); err != nil {
		t.Fatal(err)
	}
	target := &windows.SockaddrInet6{Addr: nativeTargets[0].As16(), Port: nativePort}
	if err := windows.Sendto(fd, []byte("bound-ipv6-control"), 0, target); !errors.Is(err, windows.WSAEADDRNOTAVAIL) {
		t.Fatalf("IPv4-mapped send from a specific IPv6 address: expected Winsock 10049, got %v", err)
	}
	t.Log("reproduced Winsock 10049 with a dual-stack socket bound to a specific IPv6 address")
}

func TestNativeWintunDirectly(t *testing.T) {
	if os.Getenv("AMNEZIA_NATIVE_WINTUN") != "1" {
		t.Skip("requires a disposable Windows runner and verified Wintun DLL")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("AMNEZIA_TEST_RUNNER") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Windows" || os.Getenv("RUNNER_ARCH") != "X64" {
		t.Fatal("requires a GitHub-hosted Windows x64 runner")
	}
	baseline, err := nativeDriverCount()
	if err != nil {
		t.Fatal(err)
	}
	if baseline == 0 {
		t.Cleanup(func() {
			after, err := nativeDriverCount()
			if err != nil {
				t.Error(err)
				return
			}
			if after == 0 {
				return
			}
			if err := wintun.Uninstall(); err != nil {
				t.Errorf("clean temporary Wintun driver: %v", err)
				return
			}
			if remaining, err := nativeDriverCount(); err != nil {
				t.Error(err)
			} else if remaining > 0 {
				t.Errorf("%d temporary Wintun driver packages remain", remaining)
			}
		})
	}

	primary, primaryIndex, primaryName := nativeAdapter(t)
	var ordinary atomic.Int32
	var active atomic.Bool
	failures := make(chan error, 1)
	mux := &Mux{device: primary}
	var pumpDone chan struct{}
	t.Cleanup(func() {
		if err := mux.Close(); err != nil {
			t.Error(err)
		}
		if pumpDone != nil {
			select {
			case <-pumpDone:
			case <-time.After(5 * time.Second):
				t.Error("primary Wintun reader did not stop")
			}
		}
	})
	t.Cleanup(func() {
		if _, err := nativePS("remove", primaryName, primaryIndex); err != nil {
			t.Error(err)
		}
	})
	if _, err := nativePS("add", primaryName, primaryIndex); err != nil {
		t.Fatal(err)
	}

	second, secondIndex, secondName, removeUplink := nativeSecondAdapter(t, primaryName, primaryIndex, primary.LUID())
	u := uplink(second.LUID())
	nativeBoundIPv6Control(t, secondIndex)
	certificate, _ := http3probe.TLS(t, nativeTargets[:]...)
	wire := newNativeWire(t, second, certificate, failures, removeUplink, 0)

	pumpDone = make(chan struct{})
	go func() {
		defer close(pumpDone)
		nativePump(mux, &active, &ordinary, failures)
	}()

	nativeChild(t, primaryIndex, nativeBoth, nil, nil, failures)
	if total := ordinary.Load(); total != 4 {
		t.Fatalf("ordinary VPN count=%d, want 4", total)
	}
	prepare := func(dial func(context.Context, Flow) (net.Conn, error)) func(uint32) func() {
		return func(pid uint32) func() {
			proc, err := openProcess(pid)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(proc.handle)
			match := resolver([]string{proc.NativePath})
			disable, err := mux.activate(&policy{
				resolve: func(flow Flow) (Identity, bool) {
					owner, ok := match(flow)
					return owner, ok && owner.PID == pid
				},
				dial: func(ctx context.Context, flow Flow) (net.Conn, error) {
					if !nativeTestFlow(flow) {
						return nil, errors.New("refusing non-test destination")
					}
					return dial(ctx, flow)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			return disable
		}
	}
	active.Store(true)
	if wire.echo[0].Load()+wire.echo[1].Load()+wire.http3[0].Load()+wire.http3[1].Load() != 0 {
		t.Fatal("unexpected traffic on secondary Wintun before Directly dial")
	}

	available := func(ctx context.Context, flow Flow) (net.Conn, error) {
		if err := checkUplink(uint64(u)); err != nil {
			wire.fail(err)
			return nil, err
		}
		dst := flow.Destination.Addr()
		source, index, err := u.source(dst)
		address, _ := netip.AddrFromSlice(source)
		if err != nil || index != secondIndex || address.Unmap() != nativeUplinkAddrs[nativeFamily(dst)] {
			err := fmt.Errorf("refusing route to %s from %s on index %d: %v", dst, source, index, err)
			wire.fail(err)
			return nil, err
		}
		conn, err := u.dial(ctx, flow)
		if err != nil {
			wire.fail(err)
			return nil, err
		}
		if err := wire.allow(conn, flow.Destination); err != nil {
			_ = conn.Close()
			wire.fail(err)
			return nil, err
		}
		return conn, nil
	}
	var refused atomic.Int32
	unavailable := func(ctx context.Context, flow Flow) (net.Conn, error) {
		conn, err := u.dial(ctx, flow)
		if !errors.Is(err, errNoUplink) || conn != nil {
			if conn != nil {
				_ = conn.Close()
			}
			err = fmt.Errorf("missing uplink did not reject a socket: %v", err)
			wire.fail(err)
			return nil, err
		}
		refused.Add(1)
		return nil, err
	}
	nativeChild(t, primaryIndex, nativeBoth, certificate.Certificate[0], prepare(available), failures)
	minimumNativeMTU(t, primaryName, primaryIndex, primary.LUID())
	primary.ForceMTU(1280)
	if mtu, err := mux.MTU(); err != nil || mtu != 1280 {
		t.Fatalf("unexpected primary MTU: %d, %v", mtu, err)
	}
	nativeChild(t, primaryIndex, nativeBoth, certificate.Certificate[0], prepare(available), failures)
	t.Log("primary MTU 1280: both destination orders delivered 1280-byte UDP replies and HTTP/3")
	if _, err := nativePS("withdraw-uplink-v6", secondName, secondIndex); err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.source(nativeTargets[1]); !errors.Is(err, errNoUplink) {
		t.Fatalf("IPv6 route still usable after withdrawal: %v", err)
	}
	ipv4Only := func(ctx context.Context, flow Flow) (net.Conn, error) {
		if flow.Destination.Addr().Is6() {
			return unavailable(ctx, flow)
		}
		return available(ctx, flow)
	}
	nativeChild(t, primaryIndex, nativeIPv4Only, certificate.Certificate[0], prepare(ipv4Only), failures)
	if refused.Load() != 2 || ordinary.Load() != 4 {
		t.Fatalf("IPv4-only uplink: refused=%d ordinary=%d", refused.Load(), ordinary.Load())
	}
	removeUplink()
	for _, target := range nativeTargets {
		if _, _, err := u.source(target); !errors.Is(err, errNoUplink) {
			t.Fatalf("removed uplink route to %s still usable: %v", target, err)
		}
	}
	nativeChild(t, primaryIndex, nativeNeither, nil, prepare(unavailable), failures)
	if refused.Load() != 4 || ordinary.Load() != 4 {
		t.Fatalf("no-uplink test did not fail closed: refused=%d ordinary=%d", refused.Load(), ordinary.Load())
	}
	select {
	case err := <-failures:
		t.Fatal(err)
	default:
	}
	for family, want := range [...]int32{6, 4} {
		if wire.echo[family].Load() != want || wire.http3[family].Load() != want {
			t.Fatalf("uplink family %d: expected %d UDP and HTTP/3 flows each, got %d and %d",
				family, want, wire.echo[family].Load(), wire.http3[family].Load())
		}
	}
	var replied int
	wire.replied.Range(func(_, _ any) bool {
		replied++
		return true
	})
	if replied != 20 || ordinary.Load() != 4 {
		t.Fatalf("expected replies on twenty distinct uplink sockets and four ordinary packets, got %d and %d", replied, ordinary.Load())
	}
	t.Logf("two real Wintun adapters: ordinary=%d missing-uplink=%d Directly UDP=10 HTTP/3=10 (dual-stack and IPv4-only uplink) uplink replies=%d",
		ordinary.Load(), refused.Load(), replied)
}

func nativeChild(t *testing.T, index uint32, mode byte, certificate []byte, prepare func(uint32) func(), failures <-chan error) {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	nativeChildAt(t, path, index, mode, certificate, prepare, failures)
}

func nativeChildAt(t *testing.T, path string, index uint32, mode byte, certificate []byte, prepare func(uint32) func(), failures <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestNativeWintunUDPChild$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("AMNEZIA_NATIVE_WINTUN_CHILD=%d", index))
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if prepare != nil {
		defer prepare(uint32(cmd.Process.Pid))()
	}
	if _, err := stdin.Write(append([]byte{mode}, certificate...)); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		select {
		case pumpErr := <-failures:
			t.Fatalf("%v; dual-stack UDP child: %v\n%s", pumpErr, err, log.String())
		default:
			t.Fatalf("dual-stack UDP child: %v\n%s", err, log.String())
		}
	}
}

func TestNativeWintunUDPChild(t *testing.T) {
	rawIndex := os.Getenv("AMNEZIA_NATIVE_WINTUN_CHILD")
	if rawIndex == "" {
		t.Skip("subprocess only")
	}
	index, err := strconv.ParseUint(rawIndex, 10, 32)
	if err != nil || index == 0 {
		t.Fatal("invalid temporary interface index")
	}
	const maxCertificate = 4096
	start, err := io.ReadAll(io.LimitReader(os.Stdin, maxCertificate+2))
	if err != nil || len(start) == 0 || len(start) > maxCertificate+1 {
		t.Fatal("invalid parent authorization")
	}
	mode := start[0]
	if mode != nativeBoth && !(mode == nativeNeither && len(start) == 1) && !((mode == nativeIPv4Only || mode == nativeColdHTTP3) && len(start) > 1) {
		t.Fatal("invalid parent authorization")
	}
	var roots *x509.CertPool
	if len(start) > 1 {
		certificate, err := x509.ParseCertificate(start[1:])
		if err != nil {
			t.Fatal(err)
		}
		roots = x509.NewCertPool()
		roots.AddCert(certificate)
	}
	if mode == nativeColdHTTP3 {
		for round := range coldRounds {
			nativeSequence(t, uint32(index), round, roots, mode)
		}
		return
	}
	if mode == nativeNeither {
		nativeSequence(t, uint32(index), 0, nil, mode)
		return
	}
	for sequence := range 2 {
		nativeSequence(t, uint32(index), sequence, roots, mode)
	}
}

func nativeSequence(t *testing.T, index uint32, sequence int, roots *x509.CertPool, mode byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		flag, err := windows.GetsockoptInt(handle, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
		if err != nil || flag != 0 {
			socketErr = fmt.Errorf("expected dual-stack socket, IPV6_V6ONLY=%d: %v", flag, err)
			return
		}
		addr, err := windows.Getsockname(handle)
		local, ok := addr.(*windows.SockaddrInet6)
		if err != nil || !ok || local.Addr != [16]byte{} || local.Port == 0 {
			socketErr = fmt.Errorf("expected a wildcard IPv6 socket before the first send: %v", err)
			return
		}
		socketErr = nativeInterfaces(handle, index)
	}); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil {
		t.Fatal(socketErr)
	}
	if mode == nativeColdHTTP3 {
		client, closeClient := http3probe.Client(conn, roots, true)
		defer closeClient()
		http3probe.Concurrent(t, client, [2]netip.AddrPort{
			netip.AddrPortFrom(nativeTargets[0], nativeHTTP3Port),
			netip.AddrPortFrom(nativeTargets[1], nativeHTTP3Port),
		})
		return
	}
	for _, family := range [...]int{sequence, 1 - sequence} {
		blocked := mode == nativeNeither || (mode == nativeIPv4Only && family == 1)
		address := nativeTargets[family]
		if family == 0 {
			address = netip.AddrFrom16(address.As16())
		}
		target := netip.AddrPortFrom(address, nativePort)
		payload := []byte(fmt.Sprintf("wintun-test-%d-%d", sequence, family))
		timeout := 3 * time.Second
		if blocked {
			timeout = 750 * time.Millisecond
		}
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteToUDPAddrPort(payload, target); err != nil {
			t.Fatalf("send to %s: %v", target, err)
		}
		var reply [nativeReplySize + 1]byte
		n, remote, err := conn.ReadFromUDPAddrPort(reply[:])
		if blocked {
			if networkErr, ok := err.(net.Error); !ok || !networkErr.Timeout() {
				t.Fatalf("expected a timeout for missing uplink to %s, got %v", target, err)
			}
			continue
		}
		want := payload
		if roots != nil {
			want = make([]byte, nativeReplySize)
			copy(want, payload)
		}
		if err != nil || remote.Addr().Unmap() != target.Addr().Unmap() || remote.Port() != target.Port() ||
			!bytes.Equal(reply[:n], want) {
			t.Fatalf("unexpected UDP reply for %s from %s: got %d bytes, want %d, err=%v", target, remote, n, len(want), err)
		}
	}
	if roots != nil {
		if err := conn.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		client, closeClient := http3probe.Client(conn, roots, true)
		defer closeClient()
		for _, family := range [...]int{sequence, 1 - sequence} {
			if mode == nativeIPv4Only && family == 1 {
				continue
			}
			http3probe.Request(t, client, netip.AddrPortFrom(nativeTargets[family], nativeHTTP3Port))
		}
	}
}

func nativePump(mux *Mux, direct *atomic.Bool, ordinary *atomic.Int32, failures chan<- error) {
	var storage [1500]byte
	bufs := [][]byte{storage[:]}
	var sizes [1]int
	for {
		n, err := mux.Read(bufs, sizes[:], 0)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				reportNativeFailure(failures, fmt.Errorf("primary Wintun read: %w", err))
			}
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
		if direct.Load() {
			reportNativeFailure(failures, fmt.Errorf("Directly flow reached ordinary VPN path: %v", flow))
			return
		}
		ordinary.Add(1)
		if _, err := mux.Write([][]byte{reflectNative(packet)}, 0); err != nil {
			reportNativeFailure(failures, err)
			return
		}
	}
}

func reflectNative(packet []byte) []byte {
	offset := 20
	var source, destination tcpip.Address
	if packet[0]>>4 == 4 {
		src, dst := [4]byte(packet[12:16]), [4]byte(packet[16:20])
		copy(packet[12:16], dst[:])
		copy(packet[16:20], src[:])
		binary.BigEndian.PutUint16(packet[10:12], 0)
		binary.BigEndian.PutUint16(packet[10:12], ^checksum.Checksum(packet[:offset], 0))
		source, destination = tcpip.AddrFrom4(dst), tcpip.AddrFrom4(src)
	} else {
		offset = 40
		src, dst := [16]byte(packet[8:24]), [16]byte(packet[24:40])
		copy(packet[8:24], dst[:])
		copy(packet[24:40], src[:])
		source, destination = tcpip.AddrFrom16(dst), tcpip.AddrFrom16(src)
	}
	udp := packet[offset:]
	src, dst := binary.BigEndian.Uint16(udp[:2]), binary.BigEndian.Uint16(udp[2:4])
	binary.BigEndian.PutUint16(udp[:2], dst)
	binary.BigEndian.PutUint16(udp[2:4], src)
	binary.BigEndian.PutUint16(udp[6:8], 0)
	sum := ^checksum.Checksum(udp, header.PseudoHeaderChecksum(17, source, destination, uint16(len(udp))))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], sum)
	return packet
}
