package proxy

import (
	"io"
	"net"

	"gostunnel/internal/tunnel"
)

type closeWriter interface {
	CloseWrite() error
}

// Readers without a pollable TCP descriptor keep only a small buffer.
func copyBuffered(dst io.Writer, src io.Reader) (int64, error) {
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, make([]byte, 4096))
}

// relayStream copies data bidirectionally between a local/backend net.Conn and
// a multiplexed tunnel.Stream, propagating half-closes cleanly.
func relayStream(conn net.Conn, stream *tunnel.Stream) {
	defer conn.Close()
	defer stream.Close()

	finished := make(chan error, 2)
	go func() {
		_, err := copyFromConn(stream, conn)
		if err == nil {
			err = stream.CloseWrite()
		}
		finished <- err
	}()
	go func() {
		_, err := stream.WriteTo(conn)
		if cw, ok := conn.(closeWriter); err == nil && ok {
			err = cw.CloseWrite()
		}
		finished <- err
	}()

	// After one FIN the remaining copy may be blocked on the local socket.
	done := stream.Done()
	for remaining := 2; remaining > 0; {
		select {
		case err := <-finished:
			remaining--
			if err == nil {
				continue
			}
		case <-done:
		}
		done = nil
		_ = conn.Close()
		_ = stream.Close()
	}
}
