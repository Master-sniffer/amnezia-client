package direct

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsUplinkLayout(t *testing.T) {
	var row forwardRow
	if unsafe.Sizeof(row) != 104 || unsafe.Offsetof(row.Index) != 8 || unsafe.Offsetof(row.NextHop) != 44 ||
		unsafe.Offsetof(row.ValidLifetime) != 76 || unsafe.Offsetof(row.Loopback) != 92 {
		t.Fatal("unexpected MIB_IPFORWARD_ROW2 layout")
	}
	if checkUplink(0) == nil || checkUplink(^uint64(0)) == nil {
		t.Fatal("invalid uplink accepted")
	}
}

func TestWindowsUplinkSource(t *testing.T) {
	for _, address := range []string{"192.0.2.1", "2001:db8::1", "127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			dst := netip.MustParseAddr(address)
			var remote windows.Sockaddr
			if dst.Is4() {
				remote = &windows.SockaddrInet4{Addr: dst.As4()}
			} else {
				remote = &windows.SockaddrInet6{Addr: dst.As16()}
			}
			var index uint32
			if err := windows.GetBestInterfaceEx(remote, &index); err != nil {
				if dst.Is6() && !dst.IsLoopback() {
					t.Skip("no routed IPv6 uplink")
				}
				t.Fatal("cannot identify system route", err)
			}
			row := windows.MibIfRow2{InterfaceIndex: index}
			if err := windows.GetIfEntry2Ex(0, &row); err != nil {
				t.Fatal(err)
			}
			u := uplink(row.InterfaceLuid)
			if dst.IsLoopback() {
				if checkUplink(row.InterfaceLuid) == nil {
					t.Fatal("accepted a loopback uplink")
				}
				return
			}
			if err := checkUplink(row.InterfaceLuid); err != nil {
				t.Fatal(err)
			}
			ip, actual, err := u.source(dst)
			if err != nil || actual != index || !ip.IsGlobalUnicast() || (ip.To4() != nil) != dst.Is4() {
				t.Fatal("route did not select a source on the expected interface", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := u.dial(ctx, Flow{Protocol: udpProtocol, Destination: netip.AddrPortFrom(dst, 443)})
			if err != nil {
				t.Fatal("could not bind UDP to the selected interface", err)
			}
			defer conn.Close()
			if !conn.LocalAddr().(*net.UDPAddr).IP.Equal(ip) {
				t.Fatal("unexpected source for interface-bound UDP")
			}
		})
	}
}
