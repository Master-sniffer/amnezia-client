package direct

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

var directSCMMode = flag.Bool("amnezia-direct-scm", false, "run the installed Directly probe as a service")

const installedDirectTimeout = 10 * time.Minute

func TestInstalledDirectService(t *testing.T) {
	if !*directSCMMode {
		t.Skip("requires the installed Directly SCM launcher")
	}
	system, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !system.User.Sid.IsWellKnown(windows.WinLocalSystemSid) || runtime.GOARCH != "amd64" {
		t.Fatal("requires LocalSystem on Windows x64")
	}
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		t.Fatal("requires the Windows Service Control Manager")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(exe)
	name := filepath.Base(dir)
	if !strings.EqualFold(filepath.Dir(dir), programFiles) || !strings.HasPrefix(name, "AmneziaDirectProbe-") ||
		!strings.EqualFold(filepath.Base(exe), "direct.test.exe") {
		t.Fatal("unexpected service executable location")
	}
	gate, err := os.ReadFile(filepath.Join(dir, "hosted-x64"))
	if err != nil || string(gate) != "github-hosted Windows X64\n" {
		t.Fatal("the hosted runner launcher gate is missing")
	}
	if err := createDirectTestJob(); err != nil {
		t.Fatal(err)
	}
	if err := svc.Run(name, installedDirectService{exe, dir, programFiles}); err != nil {
		t.Fatal(err)
	}
}

func createDirectTestJob() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return err
	}
	return nil
}

type installedDirectService struct {
	exe, dir, programFiles string
}

func (service installedDirectService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithTimeout(context.Background(), installedDirectTimeout+15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- service.run(ctx) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	for {
		select {
		case request, open := <-requests:
			if !open {
				requests = nil
				cancel()
				continue
			}
			switch request.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.Stop, svc.Shutdown:
				running = svc.Status{State: svc.StopPending, WaitHint: 5000}
				status <- running
				cancel()
			}
		case err := <-done:
			result := "PASS\n"
			var code uint32
			if err != nil {
				result = "FAIL\n"
				code = 1
			}
			tmp := filepath.Join(service.dir, "result.tmp")
			if os.WriteFile(tmp, []byte(result), 0600) != nil || os.Rename(tmp, filepath.Join(service.dir, "result.txt")) != nil {
				return true, 2
			}
			return code != 0, code
		}
	}
}

func (service installedDirectService) run(ctx context.Context) error {
	log, err := os.Create(filepath.Join(service.dir, "direct-test.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, service.exe, "-test.run=^TestInstalledWintunDirectly$", "-test.v", "-test.timeout="+installedDirectTimeout.String())
	cmd.Dir = service.dir
	cmd.Stdout, cmd.Stderr = log, log
	windowsDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	system32 := filepath.Join(windowsDir, "System32")
	powerShell := filepath.Join(system32, "WindowsPowerShell", "v1.0")
	cmd.Env = []string{
		"SystemRoot=" + windowsDir, "WINDIR=" + windowsDir, "SystemDrive=" + filepath.VolumeName(windowsDir),
		"PATH=" + strings.Join([]string{system32, powerShell, service.dir}, ";"),
		"ComSpec=" + filepath.Join(system32, "cmd.exe"), "ProgramFiles=" + service.programFiles,
		"TEMP=" + service.dir, "TMP=" + service.dir, "RUNNER_TEMP=" + service.dir,
		"GITHUB_ACTIONS=true", "AMNEZIA_TEST_RUNNER=github-hosted", "RUNNER_OS=Windows", "RUNNER_ARCH=X64",
		"AMNEZIA_NATIVE_WINTUN=1",
		"AMNEZIA_DIRECT_SESSION_PROBE=" + filepath.Join(service.dir, "direct_session_probe.exe"),
		"TUN2SOCKS_BIN=" + filepath.Join(service.programFiles, "AmneziaVPN", "tun2socks.exe"),
	}
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(log, "Installed Directly test did not complete successfully.")
		return err
	}
	if _, err := log.Seek(0, 0); err != nil {
		return err
	}
	scanner := bufio.NewScanner(log)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "--- PASS: TestInstalledWintunDirectly (") {
			return nil
		}
	}
	return fmt.Errorf("installed Directly test did not report a pass")
}
