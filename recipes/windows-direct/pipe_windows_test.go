package direct

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func TestWindowsDirectPipeRequiresSystem(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("requires a non-LocalSystem runner")
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	luid := binary.BigEndian.Uint64(random) | 1
	if listener := listen(&Mux{}, luid); listener != nil {
		listener.Close()
		t.Fatal("non-LocalSystem process created a production Directly listener")
	}
	name, err := windows.UTF16PtrFromString(`\\.\pipe\AmneziaVPN-Direct-` + strconv.FormatUint(luid, 10))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		windows.CloseHandle(handle)
		t.Fatal("production Directly pipe was unexpectedly present")
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		t.Fatalf("expected no production pipe: %v", err)
	}
}

const directTestPipeEnv = "AMNEZIA_DIRECT_TEST_PIPE"
const directTestServerEnv = "AMNEZIA_DIRECT_TEST_SERVER_PID"

func TestWindowsDirectPipeProtocol(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	name := `\\.\pipe\AmneziaVPN-Direct-test-` + hex.EncodeToString(random)
	sid := user.User.Sid.String()
	listener, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: "O:" + sid + "D:P(A;;GA;;;" + sid + ")",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsDirectPipeClient$")
	child.Env = append(os.Environ(), directTestPipeEnv+"="+name, directTestServerEnv+"="+strconv.Itoa(os.Getpid()))
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()

	type result struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		conn, err := listener.Accept()
		accepted <- result{conn, err}
	}()
	var conn net.Conn
	select {
	case incoming := <-accepted:
		if incoming.err != nil {
			t.Fatal(incoming.err)
		}
		conn = incoming.conn
	case <-ctx.Done():
		t.Fatal("test pipe did not accept the client")
	}
	defer conn.Close()

	var clientPID uint32
	if err := windows.GetNamedPipeClientProcessId(testPipeHandle(t, conn), &clientPID); err != nil || clientPID != uint32(child.Process.Pid) {
		t.Fatal("pipe client identity did not match the test subprocess", err)
	}

	stopping, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	go func() {
		defer close(done)
		control(conn, 17, func(request request) (func(), error) {
			if request.Uplink != 42 || len(request.Applications) != 1 {
				return nil, errors.New("unexpected request")
			}
			return func() { close(stopping); <-release }, nil
		})
	}()
	marker, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(marker) != "stop acknowledgement withheld" {
		t.Fatalf("client did not observe blocked stop acknowledgement: %s (%v)", strings.TrimSpace(marker), err)
	}
	select {
	case <-stopping:
	default:
		t.Fatal("stop had not reached the controller")
	}
	unblock.Do(func() { close(release) })
	if err := child.Wait(); err != nil {
		t.Fatal("subprocess did not receive stop acknowledgement", err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("controller remained open after client exit")
	}
}

func TestWindowsDirectPipeClient(t *testing.T) {
	name := os.Getenv(directTestPipeEnv)
	if name == "" {
		return
	}
	serverPID, err := strconv.ParseUint(os.Getenv(directTestServerEnv), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var actualPID uint32
	handle := testPipeHandle(t, conn)
	if err := windows.GetNamedPipeServerProcessId(handle, &actualPID); err != nil || actualPID != uint32(serverPID) {
		t.Fatal("pipe server identity did not match the test process", err)
	}
	verifyTestPipeACL(t, handle)
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sendRequest(t, conn, validControlRequest)
	var message [1]byte
	if _, err := io.ReadFull(conn, message[:]); err != nil || message[0] != 1 {
		t.Fatal("missing start acknowledgement", err)
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	count, err := conn.Read(message[:])
	var timeout net.Error
	if count != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("controller did not defer its stop acknowledgement until teardown", err)
	}
	fmt.Println("stop acknowledgement withheld")
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, message[:]); err != nil || message[0] != 0 {
		t.Fatal("missing stop acknowledgement", err)
	}
}

func testPipeHandle(t *testing.T, conn net.Conn) windows.Handle {
	t.Helper()
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		t.Fatal("connection did not expose its native handle")
	}
	return windows.Handle(fd.Fd())
}

func verifyTestPipeACL(t *testing.T, handle windows.Handle) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		t.Fatal("test pipe owner did not match the runner token", err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("test pipe DACL was not protected", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatal("test pipe DACL did not contain exactly one ACE", err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
		t.Fatal("test pipe ACE did not grant the runner token access", err)
	}
}
