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

const nativePort = 49276
const nativeHTTP3Port = 443

var nativeTargets = [2]netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8:2::10")}

func nativePS(action, name string, index uint32) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", nativeNetwork)
	cmd.Env = append(os.Environ(), "AMNEZIA_TEST_ACTION="+action, "AMNEZIA_TEST_ALIAS="+name,
		fmt.Sprintf("AMNEZIA_TEST_INDEX=%d", index))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s temporary Wintun adapter: %w\n%s", action, err, out)
	}
	return out, nil
}

func TestNativeWintunDirectly(t *testing.T) {
	if os.Getenv("AMNEZIA_NATIVE_WINTUN") != "1" {
		t.Skip("requires a disposable Windows runner and verified Wintun DLL")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("AMNEZIA_TEST_RUNNER") != "github-hosted" {
		t.Fatal("requires a GitHub-hosted runner")
	}
	before, err := nativePS("driver", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var baseline int
	if n, err := fmt.Sscanf(string(bytes.TrimSpace(before)), "wintun-packages=%d", &baseline); n != 1 || err != nil {
		t.Fatalf("could not determine Wintun driver package baseline: %q", before)
	}
	if baseline == 0 {
		defer func() {
			after, err := nativePS("driver", "", 0)
			if err != nil {
				t.Error(err)
			} else if string(bytes.TrimSpace(after)) != "wintun-packages=0" {
				if err := wintun.Uninstall(); err != nil {
					t.Errorf("clean temporary Wintun driver: %v", err)
				} else if remaining, err := nativePS("driver", "", 0); err != nil || string(bytes.TrimSpace(remaining)) != "wintun-packages=0" {
					t.Errorf("temporary Wintun driver package remains: %q %v", remaining, err)
				}
			}
		}()
	}
	name := fmt.Sprintf("AmneziaDirectCI-%d-%d", os.Getpid(), time.Now().UnixNano())
	dev, err := tun.CreateTUN(name, 1500)
	if err != nil {
		t.Fatal(err)
	}
	native := dev.(*tun.NativeTun)
	mux := &Mux{device: native}
	defer func() {
		if err := mux.Close(); err != nil {
			t.Error(err)
		}
	}()
	var index uint32
	luid := native.LUID()
	convert := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceLuidToIndex")
	status, _, _ := convert.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
	if status != 0 || index == 0 {
		t.Fatalf("ConvertInterfaceLuidToIndex: %d", status)
	}
	defer func() {
		if _, err := nativePS("remove", name, index); err != nil {
			t.Error(err)
		}
	}()
	if _, err := nativePS("add", name, index); err != nil {
		t.Fatal(err)
	}

	inbound4 := nativeEcho(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer inbound4.Close()
	inbound6 := nativeEcho(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback})
	defer inbound6.Close()
	certificate, _ := http3probe.TLS(t, nativeTargets[:]...)
	http3IPv4 := http3probe.Loopback(t, "udp4", certificate)
	http3IPv6 := http3probe.Loopback(t, "udp6", certificate)
	var direct, http3Flows, ordinary atomic.Int32
	var active atomic.Bool
	failures := make(chan error, 1)
	go nativePump(mux, &active, &ordinary, failures)

	nativeChild(t, index, nil, nil, failures)
	if total := ordinary.Load(); total != 4 {
		t.Fatalf("ordinary VPN count=%d, want 4", total)
	}
	active.Store(true)
	nativeChild(t, index, certificate.Certificate[0], func(pid uint32) func() {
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
				network, endpoint := "udp6", inbound6.LocalAddr().String()
				if flow.Destination.Addr().Is4() {
					network, endpoint = "udp4", inbound4.LocalAddr().String()
				}
				if flow.Destination.Port() == nativeHTTP3Port {
					http3Flows.Add(1)
					endpoint = http3IPv6.String()
					if network == "udp4" {
						endpoint = http3IPv4.String()
					}
				} else {
					direct.Add(1)
				}
				return (&net.Dialer{}).DialContext(ctx, network, endpoint)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return disable
	}, failures)
	select {
	case err := <-failures:
		t.Fatal(err)
	default:
	}
	if direct.Load() != 4 || http3Flows.Load() != 4 || ordinary.Load() != 4 {
		t.Fatalf("expected four Directly UDP flows, four HTTP/3 flows, and four control packets, got %d, %d, %d",
			direct.Load(), http3Flows.Load(), ordinary.Load())
	}
	t.Logf("mixed IPv4/IPv6 Wintun traffic: ordinary=%d Directly UDP=%d HTTP/3=%d",
		ordinary.Load(), direct.Load(), http3Flows.Load())
}

func nativeTestFlow(flow Flow) bool {
	return flow.Protocol == udpProtocol && (flow.Destination.Port() == nativePort || flow.Destination.Port() == nativeHTTP3Port) &&
		(flow.Destination.Addr() == nativeTargets[0] || flow.Destination.Addr() == nativeTargets[1])
}

func nativeEcho(t *testing.T, protocol string, address *net.UDPAddr) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(protocol, address)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var data [256]byte
		for {
			n, remote, err := conn.ReadFromUDPAddrPort(data[:])
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(data[:n], remote)
		}
	}()
	return conn
}

func nativeChild(t *testing.T, index uint32, certificate []byte, prepare func(uint32) func(), failures <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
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
	if _, err := stdin.Write(append([]byte{1}, certificate...)); err != nil {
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
	if err != nil || len(start) == 0 || len(start) > maxCertificate+1 || start[0] != 1 {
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
	for sequence := range 2 {
		nativeSequence(t, uint32(index), sequence, roots)
	}
}

func nativeSequence(t *testing.T, index uint32, sequence int, roots *x509.CertPool) {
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
		const unicastIf = 31
		socketErr = errors.Join(
			windows.SetsockoptInt(handle, windows.IPPROTO_IP, unicastIf, int(bits.ReverseBytes32(index))),
			windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, unicastIf, int(index)))
	}); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil {
		t.Fatal(socketErr)
	}
	for _, family := range [...]int{sequence, 1 - sequence} {
		address := nativeTargets[family]
		if family == 0 {
			address = netip.AddrFrom16(address.As16())
		}
		target := netip.AddrPortFrom(address, nativePort)
		payload := []byte(fmt.Sprintf("wintun-test-%d-%d", sequence, family))
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteToUDPAddrPort(payload, target); err != nil {
			t.Fatalf("send to %s: %v", target, err)
		}
		var reply [128]byte
		n, remote, err := conn.ReadFromUDPAddrPort(reply[:])
		if err != nil || remote.Addr().Unmap() != target.Addr().Unmap() || remote.Port() != target.Port() || string(reply[:n]) != string(payload) {
			t.Fatalf("unexpected UDP reply for %s from %s: %q %v", target, remote, reply[:n], err)
		}
	}
	if roots != nil {
		if err := conn.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		client, closeClient := http3probe.Client(conn, roots, true)
		defer closeClient()
		for _, family := range [...]int{sequence, 1 - sequence} {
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
			failures <- fmt.Errorf("Directly flow reached ordinary VPN path: %v", flow)
			return
		}
		ordinary.Add(1)
		if _, err := mux.Write([][]byte{reflectNative(packet)}, 0); err != nil {
			failures <- err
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
