package direct

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"time"
)

type request struct {
	Uplink       uint64   `json:"uplink,string"`
	Applications []string `json:"applications"`
}

func serve(ctx context.Context, listener net.Listener, tunnel uint64, activate func(request) (func(), error)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		unregister := context.AfterFunc(ctx, func() { conn.Close() })
		control(conn, tunnel, activate)
		unregister()
	}
}

func acknowledgeStop(conn net.Conn) {
	if conn.SetDeadline(time.Now().Add(time.Second)) == nil {
		if _, err := conn.Write([]byte{0}); err == nil {
			conn.Read(make([]byte, 1))
		}
	}
}

func control(conn net.Conn, tunnel uint64, activate func(request) (func(), error)) {
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	var size uint32
	if binary.Read(conn, binary.BigEndian, &size) != nil || size > 1<<20 {
		return
	}
	if size == 0 {
		acknowledgeStop(conn)
		return
	}
	data := make([]byte, size)
	var req request
	if _, err := io.ReadFull(conn, data); err != nil || json.Unmarshal(data, &req) != nil ||
		req.Uplink == 0 || req.Uplink == tunnel || len(req.Applications) == 0 {
		return
	}
	for _, path := range req.Applications {
		if !isNativePath(path) {
			return
		}
	}
	stop, err := activate(req)
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte{1}); err != nil || conn.SetDeadline(time.Time{}) != nil {
		stop()
		return
	}
	var end [1]byte
	_, err = io.ReadFull(conn, end[:])
	stop()
	if err == nil && end[0] == 0 {
		acknowledgeStop(conn)
	}
}
