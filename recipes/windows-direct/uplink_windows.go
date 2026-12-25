package direct

import (
	"context"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type uplink uint64

var errNoUplink = errors.New("direct uplink unavailable")

func checkUplink(luid uint64) error {
	row := windows.MibIfRow2{InterfaceLuid: luid}
	if luid == 0 || windows.GetIfEntry2Ex(0, &row) != nil || row.OperStatus != windows.IfOperStatusUp ||
		row.Type == windows.IF_TYPE_SOFTWARE_LOOPBACK || row.Type == windows.IF_TYPE_TUNNEL {
		return errNoUplink
	}
	return nil
}

var getBestRoute = ipHelper.NewProc("GetBestRoute2")

type forwardRow struct {
	LUID              uint64
	Index             uint32
	Prefix            windows.RawSockaddrInet6
	PrefixLength      byte
	NextHop           windows.RawSockaddrInet6
	SitePrefixLength  byte
	ValidLifetime     uint32
	PreferredLifetime uint32
	Metric            uint32
	Protocol          uint32
	Loopback          byte
	Autoconfigure     byte
	Publish           byte
	Immortal          byte
	Age               uint32
	Origin            uint32
}

func (u uplink) source(dst netip.Addr) (net.IP, uint32, error) {
	if u == 0 || getBestRoute.Find() != nil {
		return nil, 0, errNoUplink
	}
	var remote, local windows.RawSockaddrInet6
	if dst.Is4() {
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&remote)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: dst.As4()}
	} else {
		remote = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: dst.As16()}
	}
	var route forwardRow
	status, _, _ := getBestRoute.Call(uintptr(unsafe.Pointer(&u)), 0, 0, uintptr(unsafe.Pointer(&remote)), 0,
		uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&local)))
	if status != 0 || route.LUID != uint64(u) || route.Index == 0 || route.Loopback != 0 ||
		route.ValidLifetime == 0 || local.Family != remote.Family {
		return nil, 0, errNoUplink
	}
	ip := netip.AddrFrom16(local.Addr)
	if dst.Is4() {
		ip = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&local)).Addr)
	}
	if !ip.IsGlobalUnicast() || ip.Is4In6() {
		return nil, 0, errNoUplink
	}
	return ip.AsSlice(), route.Index, nil
}

func (u uplink) dial(ctx context.Context, flow Flow) (net.Conn, error) {
	dst := flow.Destination.Addr()
	if !dst.IsGlobalUnicast() || dst.Is4In6() || flow.Destination.Port() == 0 {
		return nil, errNoUplink
	}
	ip, index, err := u.source(dst)
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	var network string
	switch flow.Protocol {
	case windows.IPPROTO_UDP:
		network = "udp"
		dialer.LocalAddr = &net.UDPAddr{IP: ip}
	case windows.IPPROTO_TCP:
		network = "tcp"
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	default:
		return nil, errNoUplink
	}
	level := windows.IPPROTO_IPV6
	if dst.Is4() {
		level = windows.IPPROTO_IP
		index = bits.ReverseBytes32(index)
		network += "4"
	} else {
		network += "6"
	}
	dialer.Control = func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) {
			const unicastIf = 31
			bindErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, int(index))
		}); err != nil {
			return err
		}
		return bindErr
	}
	return dialer.DialContext(ctx, network, flow.Destination.String())
}
