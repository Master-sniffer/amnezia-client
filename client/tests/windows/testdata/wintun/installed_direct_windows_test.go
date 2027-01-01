package direct

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"amnezia.local/windows-probes/testsupport/http3probe"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func installedPrimary(t *testing.T, proxy string) (windows.MibIfRow2, uint32) {
	t.Helper()
	name := nativeAdapterName()
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("temporary adapter alias already exists")
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	device := "tun://" + name + "?GUID=" + url.QueryEscape(guid.String())
	guidEnv := "AMNEZIA_TEST_GUID=" + guid.String()
	cmd := exec.Command(os.Getenv("TUN2SOCKS_BIN"), "-device", device, "-mtu", "1280", "-proxy", proxy)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var row windows.MibIfRow2
	t.Cleanup(func() {
		if row.InterfaceIndex != 0 {
			if _, err := nativePS("remove", name, row.InterfaceIndex, guidEnv); err != nil {
				t.Error(err)
			}
		}
		if err := cmd.Process.Kill(); err != nil {
			t.Errorf("installed tun2socks exited prematurely: %v", err)
		}
		_ = cmd.Wait()
		if _, err := nativePS("remove-device", name, row.InterfaceIndex, guidEnv); err != nil {
			t.Error(err)
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	for {
		if iface, err := net.InterfaceByName(name); err == nil {
			candidate := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
			if windows.GetIfEntry2Ex(0, &candidate) == nil && candidate.InterfaceLuid != 0 &&
				candidate.InterfaceGuid != (windows.GUID{}) && windows.UTF16ToString(candidate.Alias[:]) == name {
				if candidate.InterfaceGuid != guid || (row.InterfaceLuid != 0 && row.InterfaceLuid != candidate.InterfaceLuid) {
					t.Fatal("installed Wintun identity changed during startup")
				}
				row = candidate
				if candidate.OperStatus == windows.IfOperStatusUp {
					break
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("installed tun2socks did not create the requested Wintun adapter")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := nativePS("add", name, row.InterfaceIndex, guidEnv); err != nil {
		t.Fatal(err)
	}
	minimumNativeMTU(t, name, row.InterfaceIndex, row.InterfaceLuid)
	return row, uint32(cmd.Process.Pid)
}

func stopInstalledAWG(t *testing.T, tunnel *mgr.Service, pid uint32) {
	t.Helper()
	status, err := tunnel.Query()
	if err != nil || status.State != svc.Running || status.ProcessId != pid {
		t.Fatalf("the AWG service stopped or changed identity during the test: %v", err)
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if _, err := tunnel.Control(svc.Stop); err != nil {
		t.Fatal(err)
	}
	if result, err := windows.WaitForSingleObject(process, 40000); err != nil || result != windows.WAIT_OBJECT_0 {
		t.Fatalf("waiting for AWG shutdown: result=%d err=%v", result, err)
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(process, &exit); err != nil || exit != 0 {
		t.Fatalf("AWG shutdown: exit=%d err=%v", exit, err)
	}
	status, err = tunnel.Query()
	if err != nil || status.State != svc.Stopped || status.Win32ExitCode != 0 {
		t.Fatalf("AWG service shutdown: state=%v exit=%d err=%v", status.State, status.Win32ExitCode, err)
	}
}

func installedAWG(t *testing.T) (windows.MibIfRow2, uint32) {
	t.Helper()
	dir := os.Getenv("RUNNER_TEMP")
	value, err := os.ReadFile(filepath.Join(dir, "awg-guid"))
	if err != nil {
		t.Fatal(err)
	}
	guid, err := windows.GUIDFromString("{" + string(value) + "}")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { manager.Disconnect() })
	tunnel, err := manager.OpenService(filepath.Base(dir) + "-AWG")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	if err := tunnel.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		status, err := tunnel.Query()
		if err != nil {
			t.Fatal(err)
		}
		if status.State == svc.Stopped {
			t.Fatalf("AWG stopped during startup: exit=%d, service=%d", status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
		iface, lookupErr := net.InterfaceByName("AmneziaVPN")
		if status.State == svc.Running && status.ProcessId != 0 && lookupErr == nil {
			row := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
			if windows.GetIfEntry2Ex(0, &row) == nil && row.OperStatus == windows.IfOperStatusUp {
				if row.InterfaceGuid != guid || row.InterfaceLuid == 0 {
					t.Fatal("unexpected AWG adapter identity")
				}
				t.Cleanup(func() { stopInstalledAWG(t, tunnel, status.ProcessId) })
				requireNativeMTU(t, row.InterfaceIndex, row.InterfaceLuid)
				if _, err := nativePS("verify-primary", iface.Name, row.InterfaceIndex, "AMNEZIA_TEST_GUID="+guid.String()); err != nil {
					t.Fatal(err)
				}
				return row, status.ProcessId
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the installed AWG service did not activate its test interface")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func installedSession(t *testing.T, primary, uplink uint64, pid uint32, relay string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Getenv("AMNEZIA_DIRECT_SESSION_PROBE"),
		strconv.FormatUint(primary, 10), strconv.FormatUint(uplink, 10), fmt.Sprint(pid), relay)
	cmd.Stderr = os.Stderr
	reader, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(reader)
	stop := sync.OnceFunc(func() {
		_, err := io.WriteString(writer, "STOP\n")
		_ = writer.Close()
		stopped := lines.Scan() && lines.Text() == "STOPPED"
		if waitErr := cmd.Wait(); err != nil || !stopped || waitErr != nil {
			t.Errorf("stopping installed Directly session: write=%v, ack=%v, exit=%v", err, stopped, waitErr)
		}
	})
	t.Cleanup(stop)
	if !lines.Scan() || lines.Text() != fmt.Sprintf("READY %d", pid) {
		t.Fatal("no Directly activation acknowledgement from the installed relay")
	}
	return stop
}

func TestInstalledWintunDirectly(t *testing.T) {
	if os.Getenv("AMNEZIA_DIRECT_SESSION_PROBE") == "" {
		t.Skip("requires the installed Directly service probe")
	}
	system, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !system.User.Sid.IsWellKnown(windows.WinLocalSystemSid) ||
		os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("AMNEZIA_TEST_RUNNER") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Windows" || os.Getenv("RUNNER_ARCH") != "X64" {
		t.Fatal("requires the hosted Windows x64 LocalSystem test service")
	}
	if t.Run("tun2socks", func(t *testing.T) { testInstalledRelay(t, "tun2socks") }) {
		t.Run("AWG", func(t *testing.T) { testInstalledRelay(t, "awg") })
	}
}

func testInstalledRelay(t *testing.T, relay string) {
	failures := make(chan error, 1)
	var primary windows.MibIfRow2
	var pid uint32
	var ordinary *atomic.Int32
	control := nativeBoth
	if relay == "awg" {
		control = nativeNeither
		primary, pid = installedAWG(t)
	} else {
		var proxy string
		proxy, ordinary = newNativeSOCKS(t, failures)
		primary, pid = installedPrimary(t, proxy)
	}
	second, _, _, removeUplink := nativeSecondAdapter(t, windows.UTF16ToString(primary.Alias[:]), primary.InterfaceIndex, primary.InterfaceLuid)
	certificate, _ := http3probe.TLS(t, nativeTargets[:]...)
	wire := newNativeWire(t, second, certificate, failures, removeUplink, pid)
	selected := filepath.Join(os.Getenv("RUNNER_TEMP"), "selected.test.exe")
	checkOrdinary := func(want int32) {
		t.Helper()
		select {
		case err := <-failures:
			t.Fatal(err)
		default:
		}
		if ordinary != nil && ordinary.Load() != want {
			t.Fatalf("ordinary SOCKS5 count=%d, want %d", ordinary.Load(), want)
		}
	}
	nativeChildAt(t, selected, primary.InterfaceIndex, control, nil, nil, failures)
	checkOrdinary(4)
	stop := installedSession(t, primary.InterfaceLuid, second.LUID(), pid, relay)
	nativeChildAt(t, selected, primary.InterfaceIndex, nativeColdHTTP3, certificate.Certificate[0], nil, failures)
	checkOrdinary(4)
	for family := range nativeTargets {
		if received := wire.receipts[family].Load(); received != coldRounds {
			t.Fatalf("first HTTP/3 requests for family %d: got %d, want %d", family, received, coldRounds)
		}
	}
	nativeChildAt(t, selected, primary.InterfaceIndex, nativeBoth, certificate.Certificate[0], nil, failures)
	checkOrdinary(4)
	nativeChild(t, primary.InterfaceIndex, control, nil, nil, failures)
	checkOrdinary(8)
	stop()
	nativeChildAt(t, selected, primary.InterfaceIndex, control, nil, nil, failures)
	checkOrdinary(12)
	for family := range nativeTargets {
		if wire.echo[family].Load() != 2 || wire.http3[family].Load() != 2+coldRounds || wire.receipts[family].Load() != 2+coldRounds {
			t.Fatalf("unexpected installed Directly receipts for family %d: UDP=%d HTTP/3 flows=%d requests=%d", family,
				wire.echo[family].Load(), wire.http3[family].Load(), wire.receipts[family].Load())
		}
	}
	t.Logf("first HTTP/3 requests without UDP warmup: %d/%d on each family", coldRounds, coldRounds)
	if relay == "awg" {
		t.Logf("installed tunnel.dll: selected UDP=4 HTTP/3=%d, no unselected or inactive replies with the endpoint absent", 4+2*coldRounds)
	} else {
		t.Logf("installed tun2socks: selected UDP=4 HTTP/3=%d, unselected and inactive SOCKS5=12", 4+2*coldRounds)
	}
}
