package services

import (
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-windows/v3/ringlogger"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

func TestWintunStartupStatus(t *testing.T) {
	for _, test := range []struct {
		name  string
		stage Error
		cause error
		want  uint32
	}{
		{"device unavailable", ErrorCreateWintun, windows.ERROR_DEVICE_NOT_AVAILABLE, 0x10DF},
		{"device wait timeout", ErrorCreateWintun, windows.WAIT_TIMEOUT, 0x10DF},
		{"access denied", ErrorCreateWintun, windows.ERROR_ACCESS_DENIED, 3},
		{"missing file", ErrorCreateWintun, windows.ERROR_FILE_NOT_FOUND, 3},
		{"configuration timeout", ErrorLoadConfiguration, windows.WAIT_TIMEOUT, 2},
		{"firewall unavailable", ErrorFirewall, windows.ERROR_DEVICE_NOT_AVAILABLE, 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			specific, code := DetermineErrorCode(fmt.Errorf("adapter: %w", test.cause), test.stage)
			if !specific || code != test.want {
				t.Fatalf("got specific=%v code=%d, want specific=true code=%d", specific, code, test.want)
			}
		})
	}
}

func TestWintunDeviceQuery(t *testing.T) {
	const timeout = "Timed out waiting for device query: The wait operation timed out. (Code 0x00000102)"
	const setup = "Failed to setup adapter (problem code: 0x1F, ntstatus: 0xC00002F0): The system cannot find the file specified. (Code 0x00000002)"
	missing := fmt.Errorf("Error creating interface: %w", windows.ERROR_FILE_NOT_FOUND)
	denied := fmt.Errorf("Error creating interface: %w", windows.ERROR_ACCESS_DENIED)
	logger, err := ringlogger.NewRinglogger(filepath.Join(t.TempDir(), "log.bin"), "TUN")
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	defer log.SetPrefix(log.Prefix())
	log.SetPrefix("[AmneziaVPN] ")
	var callback wintun.TimestampedWriter = logger
	for _, test := range []struct {
		name     string
		messages []string
		cause    error
		retry    bool
	}{
		{"query then setup", []string{timeout, setup}, missing, true},
		{"previous attempt", nil, missing, false},
		{"no timeout", []string{setup}, missing, false},
		{"no PnP diagnosis", []string{timeout}, missing, false},
		{"reversed", []string{setup, timeout}, missing, false},
		{"different wait", []string{strings.Replace(timeout, "device query", "session", 1), setup}, missing, false},
		{"other query error", []string{strings.Replace(timeout, "102)", "103)", 1), setup}, missing, false},
		{"other PnP problem", []string{timeout, strings.Replace(setup, "0x1F", "0x0A", 1)}, missing, false},
		{"other NTSTATUS", []string{timeout, strings.Replace(setup, "02F0", "02F1", 1)}, missing, false},
		{"other setup error", []string{timeout, strings.Replace(setup, "002)", "005)", 1)}, missing, false},
		{"access denied", []string{timeout, setup}, denied, false},
		{"success", []string{timeout, setup}, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			logger.BeginWintunCreate()
			for _, line := range test.messages {
				p := []byte(log.Prefix() + line)
				if n, err := callback.WriteWithTimestamp(p, 1); err != nil || n != len(p) {
					t.Fatalf("callback wrote %d of %d bytes: %v", n, len(p), err)
				}
			}
			got := logger.EndWintunCreate(test.cause)
			if !test.retry {
				if got != test.cause {
					t.Fatalf("changed error: %v", got)
				}
				return
			}
			specific, code := DetermineErrorCode(got, ErrorCreateWintun)
			if !specific || code != 0x10DF || !errors.Is(got, test.cause) || !errors.Is(got, windows.WAIT_TIMEOUT) {
				t.Fatalf("specific=%v code=%d cause=%v", specific, code, got)
			}
			lines, _ := logger.FollowFromCursor(0)
			if len(lines) != 2 || !strings.HasSuffix(lines[0].Line, timeout) || !strings.HasSuffix(lines[1].Line, setup) {
				t.Fatal("Wintun diagnostic messages missing from tunnel log")
			}
		})
	}
	logger.BeginWintunCreate()
	for _, line := range []string{timeout, setup} {
		if _, err := logger.Write([]byte(log.Prefix() + line)); err != nil {
			t.Fatal(err)
		}
	}
	if got := logger.EndWintunCreate(missing); got != missing {
		t.Fatalf("ordinary log output changed error: %v", got)
	}
}
