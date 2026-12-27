package core

import (
	"net"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// gonet converts the tcpip error to a plain string inside net.OpError.
func portUnreachable(err error) bool {
	op, ok := err.(*net.OpError)
	return ok && op.Err.Error() == (&tcpip.ErrConnectionRefused{}).String()
}

func (c *udpConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.UDPConn.ReadFrom(buf)
		if n != 0 || !portUnreachable(err) {
			return n, from, err
		}
	}
}

func (c *udpConn) WriteTo(buf []byte, to net.Addr) (int, error) {
	for {
		n, err := c.UDPConn.WriteTo(buf, to)
		if n != 0 || !portUnreachable(err) {
			return n, err
		}
	}
}
