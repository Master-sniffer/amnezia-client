package direct

import (
	"context"
	"io"
	"net"
	"strconv"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

type commandPipe struct {
	net.Listener
	cancel context.CancelFunc
	done   chan struct{}
}

func listen(m *Mux, luid uint64) io.Closer {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) || luid == 0 {
		return nil
	}
	listener, err := winio.ListenPipe(`\\.\pipe\AmneziaVPN-Direct-`+strconv.FormatUint(luid, 10),
		&winio.PipeConfig{SecurityDescriptor: "O:SYD:P(A;;GA;;;SY)"})
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	pipe := &commandPipe{listener, cancel, make(chan struct{})}
	go func() {
		defer close(pipe.done)
		serve(ctx, listener, luid, func(req request) (func(), error) {
			if err := checkUplink(req.Uplink); err != nil {
				return nil, err
			}
			return m.activate(&policy{resolve: resolver(req.Applications), dial: uplink(req.Uplink).dial})
		})
	}()
	return pipe
}

func (p *commandPipe) Close() error {
	p.cancel()
	err := p.Listener.Close()
	<-p.done
	return err
}
