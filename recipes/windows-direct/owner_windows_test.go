package direct

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsOwnerUDPTables(t *testing.T) {
	pid := uint32(os.Getpid())
	executable := ownerExe(t, pid)
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.IPv6Loopback()
	echo4 := ownerListenUDP(t, "udp4", v4)
	echo6 := ownerListenUDP(t, "udp6", v6)
	for _, item := range []struct {
		name, network string
		bind          netip.Addr
		receivers     []*net.UDPConn
	}{
		{"IPv4", "udp4", netip.IPv4Unspecified(), []*net.UDPConn{echo4}},
		{"IPv4 bound", "udp4", v4, []*net.UDPConn{echo4}},
		{"IPv6", "udp6", netip.IPv6Unspecified(), []*net.UDPConn{echo6}},
		{"dual-stack", "udp", netip.IPv6Unspecified(), []*net.UDPConn{echo4, echo6}},
	} {
		t.Run(item.name, func(t *testing.T) {
			client := ownerListenUDP(t, item.network, item.bind)
			port := client.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			var flows []Flow
			for _, receiver := range item.receivers {
				peer := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
				if _, err := client.WriteToUDPAddrPort([]byte{1}, peer); err != nil {
					t.Fatal(err)
				}
				flow := Flow{Source: netip.AddrPortFrom(peer.Addr(), port), Destination: peer, Protocol: ownerUDP}
				flows = append(flows, flow)
				if got, ok := resolveOwner(flow, []string{executable}, nil); !ok || got.PID != pid || got.SocketCreated == 0 {
					t.Fatal("socket owner or generation missing")
				}
				if got, ok := resolveOwner(flow, []string{executable + ".other"}, []uint32{uint32(os.Getppid())}); ok || got.PID != pid || got.SocketCreated == 0 {
					t.Fatal("unselected UDP socket was not identified")
				}
				if _, ok := resolver([]string{executable})(flow); ok {
					t.Fatal("production resolver matched its own process")
				}
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			for _, flow := range flows {
				if _, ok := resolveOwner(flow, []string{executable}, nil); ok {
					t.Fatal("closed UDP socket still granted direct access")
				}
			}
		})
	}
}

func TestWindowsOwnerTCPTables(t *testing.T) {
	pid := uint32(os.Getpid())
	path := ownerExe(t, pid)
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		listener, err := net.Listen("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		flow := Flow{Source: conn.LocalAddr().(*net.TCPAddr).AddrPort(), Destination: conn.RemoteAddr().(*net.TCPAddr).AddrPort(), Protocol: ownerTCP}
		got, ok := resolveOwner(flow, []string{path}, nil)
		if !ok || got.PID != pid || got.SocketCreated == 0 {
			t.Fatal("TCP socket owner or generation missing")
		}
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if err := accepted.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := accepted.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("half-close was not received: %v", err)
		}
		if current, ok := resolveOwner(flow, []string{path}, nil); !ok || current != got {
			t.Fatal("TCP socket owner changed during half-close")
		}
	}
}

func TestWindowsOwnerLiveParent(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copyTo := filepath.Join(t.TempDir(), "owner-test-child.exe")
	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copyTo, data, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, copyTo, "-test.run=^TestWindowsOwnerChildProcess$")
	cmd.Env = append(os.Environ(), "AMNEZIA_DIRECT_OWNER_CHILD=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	source, err := netip.ParseAddrPort(strings.TrimSpace(line))
	if err != nil {
		t.Fatal("child did not report its socket")
	}
	flow := Flow{Source: source, Protocol: ownerUDP}
	childPID := uint32(cmd.Process.Pid)
	child := ownerExe(t, childPID)
	parent := ownerExe(t, uint32(os.Getpid()))
	if strings.EqualFold(child, parent) {
		t.Fatal("child must use a distinct executable path")
	}
	if got, ok := resolveOwner(flow, []string{parent}, nil); !ok || got.PID != childPID {
		t.Fatal("failed to verify live excluded parent")
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, ok := resolveOwner(flow, []string{parent}, nil); ok {
		t.Fatal("exited child still granted direct access")
	}
}

func TestWindowsOwnerChildProcess(t *testing.T) {
	if os.Getenv("AMNEZIA_DIRECT_OWNER_CHILD") != "1" {
		return
	}
	conn := ownerListenUDP(t, "udp4", netip.MustParseAddr("127.0.0.1"))
	fmt.Fprintln(os.Stdout, conn.LocalAddr())
	io.Copy(io.Discard, os.Stdin)
}

func ownerExe(t *testing.T, pid uint32) string {
	t.Helper()
	p, err := openProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(p.handle)
	return p.NativePath
}

func ownerListenUDP(t *testing.T, network string, ip netip.Addr) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
