package ringlogger

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	idle uint32 = iota
	creating
	queryTimedOut
	setupFailed
)

// Wintun 0.14.1 overwrites WAIT_TIMEOUT with the device's PnP status
// in WintunCreateAdapter. Observe only callbacks from this creation.
func (rl *Ringlogger) BeginWintunCreate() {
	rl.wintun.Store(creating)
}

// golang.zx2c4.com/wintun calls this method on the current log writer.
// Keep ordinary log traffic and previous attempts out of the decision.
func (rl *Ringlogger) WriteWithTimestamp(p []byte, _ int64) (int, error) {
	const query = "Timed out waiting for device query: "
	const setup = "Failed to setup adapter (problem code: 0x1F, ntstatus: 0xC00002F0): "
	if message, ok := strings.CutPrefix(string(p), log.Prefix()); ok {
		switch {
		case strings.HasPrefix(message, query) && strings.HasSuffix(message, "(Code 0x00000102)"):
			rl.wintun.CompareAndSwap(creating, queryTimedOut)
		case strings.HasPrefix(message, setup) && strings.HasSuffix(message, "(Code 0x00000002)"):
			rl.wintun.CompareAndSwap(queryTimedOut, setupFailed)
		}
	}
	return rl.Write(p)
}

func (rl *Ringlogger) EndWintunCreate(err error) error {
	if rl.wintun.Swap(idle) == setupFailed && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("%w (Wintun device query: %w)", err, windows.WAIT_TIMEOUT)
	}
	return err
}
