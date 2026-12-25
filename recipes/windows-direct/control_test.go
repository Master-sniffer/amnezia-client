package direct

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func controlPair(t *testing.T, activate func(request) (func(), error)) net.Conn {
	t.Helper()
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		control(server, 17, activate)
	}()
	t.Cleanup(func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("controller did not shut down")
		}
	})
	client.SetDeadline(time.Now().Add(2 * time.Second))
	return client
}

func sendRequest(t *testing.T, client net.Conn, data string) {
	t.Helper()
	if err := binary.Write(client, binary.BigEndian, uint32(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, data); err != nil {
		t.Fatal(err)
	}
}

const validControlRequest = "{\"uplink\":\"42\",\"applications\":[\"\\\\Device\\\\Volume1\\\\Программа 1.exe\"]}"

func TestDirectControlLifetime(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		stopped := make(chan struct{})
		client := controlPair(t, func(req request) (func(), error) {
			if req.Uplink != 42 || len(req.Applications) != 1 || req.Applications[0] != "\\Device\\Volume1\\Программа 1.exe" {
				t.Error("unexpected control request")
			}
			return func() { close(stopped) }, nil
		})
		sendRequest(t, client, validControlRequest)
		var reply [1]byte
		if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 1 {
			t.Fatal("missing activation acknowledgement", err)
		}
		select {
		case <-stopped:
			t.Fatal("session ended while the service was connected")
		default:
		}
		if explicit {
			if _, err := client.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 0 {
				t.Fatal("missing teardown acknowledgement", err)
			}
		}
		client.Close()
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("Directly remained active after service disconnect")
		}
	}
}

func TestDirectControlRejectsInvalidRequests(t *testing.T) {
	for _, data := range []string{
		"{", "{}", "{\"uplink\":\"17\",\"applications\":[\"\\\\Device\\\\Volume1\\\\app.exe\"]}",
		"{\"uplink\":\"42\",\"applications\":[\"app.exe\"]}",
		"{\"uplink\":\"0\",\"applications\":[\"\\\\Device\\\\Volume1\\\\app.exe\"]}",
		"{\"uplink\":\"42\",\"applications\":[]}",
	} {
		client := controlPair(t, func(request) (func(), error) {
			t.Error("invalid request reached the tunnel")
			return nil, errors.New("invalid")
		})
		sendRequest(t, client, data)
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("invalid request did not close the pipe", err)
		}
	}
}

func TestDirectControlProbeWaitsForDisconnectedOwner(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	revoking, released, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		serve(ctx, listener, 17, func(req request) (func(), error) {
			if req.Uplink != 42 {
				t.Error("idle probe tried to activate a policy")
				return nil, errors.New("invalid")
			}
			return func() {
				close(revoking)
				select {
				case <-released:
				case <-ctx.Done():
				}
			}, nil
		})
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	dial := func() net.Conn {
		t.Helper()
		client, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(2 * time.Second))
		t.Cleanup(func() { client.Close() })
		return client
	}
	client := dial()
	sendRequest(t, client, validControlRequest)
	var reply [1]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 1 {
		t.Fatal("missing activation acknowledgement", err)
	}
	client.Close()
	select {
	case <-revoking:
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect did not revoke Directly")
	}
	probe := dial()
	if err := binary.Write(probe, binary.BigEndian, uint32(0)); err != nil {
		t.Fatal(err)
	}
	probe.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var timeout net.Error
	if _, err := probe.Read(reply[:]); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("idle acknowledgement arrived before teardown finished", err)
	}
	close(released)
	probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(probe, reply[:]); err != nil || reply[0] != 0 {
		t.Fatal("missing idle acknowledgement after revocation", err)
	}
}
