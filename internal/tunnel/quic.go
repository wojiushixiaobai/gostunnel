package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// DefaultQUICConfig returns a tuned QUIC config for high-throughput encrypted UDP tunnels.
func DefaultQUICConfig(idleTimeout time.Duration) *quic.Config {
	maxIdle := idleTimeout * 2
	if maxIdle < 30*time.Second {
		maxIdle = 30 * time.Second
	}
	return &quic.Config{
		MaxIdleTimeout:                 maxIdle,
		InitialStreamReceiveWindow:     4 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 4 * 1024 * 1024,
		MaxConnectionReceiveWindow:     16 * 1024 * 1024,
		HandshakeIdleTimeout:           10 * time.Second,
	}
}

type quicStreamConn struct {
	stream  quic.Stream
	qConn   quic.Connection
	tr      *quic.Transport // non-nil on client side
	udpConn *net.UDPConn    // non-nil on client side

	closeOnce sync.Once
}

func (c *quicStreamConn) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

func (c *quicStreamConn) Write(p []byte) (int, error) {
	return c.stream.Write(p)
}

func (c *quicStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		c.stream.CancelWrite(0)
		_ = c.stream.Close()
		_ = c.qConn.CloseWithError(0, "session closed")
		if c.tr != nil {
			_ = c.tr.Close()
		}
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
	})
	return nil
}

func (c *quicStreamConn) LocalAddr() net.Addr {
	return c.qConn.LocalAddr()
}

func (c *quicStreamConn) RemoteAddr() net.Addr {
	return c.qConn.RemoteAddr()
}

func (c *quicStreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *quicStreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *quicStreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

// DialQUIC establishes a QUIC (TLS 1.3 over UDP) tunnel connection on udp4 or udp6
// and opens its primary multiplexed bidirectional stream as a net.Conn.
func DialQUIC(ctx context.Context, network, addr string, tlsCfg *tls.Config, idleTimeout time.Duration) (net.Conn, error) {
	raddr, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s %s: %w", network, addr, err)
	}

	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("listen local %s: %w", network, err)
	}

	tr := &quic.Transport{Conn: udpConn}
	qConn, err := tr.Dial(ctx, raddr, tlsCfg, DefaultQUICConfig(idleTimeout))
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		_ = qConn.CloseWithError(1, "open stream failed")
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("quic open stream: %w", err)
	}

	return &quicStreamConn{
		stream:  stream,
		qConn:   qConn,
		tr:      tr,
		udpConn: udpConn,
	}, nil
}

// AcceptQUICStream accepts the primary multiplexed stream from a server-side QUIC connection.
func AcceptQUICStream(ctx context.Context, qConn quic.Connection) (net.Conn, error) {
	stream, err := qConn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{
		stream: stream,
		qConn:  qConn,
	}, nil
}
