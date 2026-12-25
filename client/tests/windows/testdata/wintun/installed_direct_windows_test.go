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
	"testing"
	"time"

	"amnezia.local/windows-probes/testsupport/http3probe"
	"golang.org/x/sys/windows"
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

func installedSession(t *testing.T, primary, uplink uint64, pid uint32) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Getenv("AMNEZIA_DIRECT_SESSION_PROBE"),
		strconv.FormatUint(primary, 10), strconv.FormatUint(uplink, 10), fmt.Sprint(pid))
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
		t.Fatal("no Directly activation acknowledgement from the installed tun2socks process")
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
	failures := make(chan error, 1)
	proxy, ordinary := newNativeSOCKS(t, failures)
	primary, pid := installedPrimary(t, proxy)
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
		if got := ordinary.Load(); got != want {
			t.Fatalf("ordinary SOCKS5 count=%d, want %d", got, want)
		}
	}
	nativeChildAt(t, selected, primary.InterfaceIndex, nativeBoth, nil, nil, failures)
	checkOrdinary(4)
	stop := installedSession(t, primary.InterfaceLuid, second.LUID(), pid)
	nativeChildAt(t, selected, primary.InterfaceIndex, nativeBoth, certificate.Certificate[0], nil, failures)
	checkOrdinary(4)
	nativeChild(t, primary.InterfaceIndex, nativeBoth, nil, nil, failures)
	checkOrdinary(8)
	stop()
	nativeChildAt(t, selected, primary.InterfaceIndex, nativeBoth, nil, nil, failures)
	checkOrdinary(12)
	for family := range nativeTargets {
		if wire.echo[family].Load() != 2 || wire.http3[family].Load() != 2 {
			t.Fatalf("unexpected installed Directly receipts for family %d: UDP=%d HTTP/3=%d", family,
				wire.echo[family].Load(), wire.http3[family].Load())
		}
	}
	t.Log("installed tun2socks: LocalSystem Qt pipe activated and stopped, selected UDP=4 HTTP/3=4, unselected and inactive SOCKS5=12")
}
