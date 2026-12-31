package services

import (
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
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
