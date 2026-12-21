package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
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

// sharedQUICTransport multiplexes all outbound QUIC connections of the same
// address family ("udp4" or "udp6") over a single local ephemeral UDP socket.
// When the last connection using it closes, the underlying transport and socket
// are automatically closed so no descriptors leak.
type sharedQUICTransport struct {
	network string
	tr      *quic.Transport
	udpConn *net.UDPConn
	refs    int
}

var (
	sharedQUICMu sync.Mutex
	sharedQUIC   = make(map[string]*sharedQUICTransport)
)

func acquireQUICTransport(network string) (*sharedQUICTransport, error) {
	sharedQUICMu.Lock()
	defer sharedQUICMu.Unlock()

	if st, ok := sharedQUIC[network]; ok {
		st.refs++
		return st, nil
	}

	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("listen local %s: %w", network, err)
	}
	st := &sharedQUICTransport{
		network: network,
		tr:      &quic.Transport{Conn: udpConn},
		udpConn: udpConn,
		refs:    1,
	}
	sharedQUIC[network] = st
	return st, nil
}

func releaseQUICTransport(st *sharedQUICTransport, err error) {
	if st == nil {
		return
	}
	closed := errors.Is(err, quic.ErrTransportClosed)
	sharedQUICMu.Lock()
	st.refs--
	last := st.refs == 0
	// Stop new dials immediately, but let existing users release their own references.
	if (closed || last) && sharedQUIC[st.network] == st {
		delete(sharedQUIC, st.network)
	}
	sharedQUICMu.Unlock()

	if last {
		_ = st.tr.Close()
		_ = st.udpConn.Close()
	}
}

type quicStreamConn struct {
	stream quic.Stream
	qConn  quic.Connection
	shared *sharedQUICTransport // non-nil on client side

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
		releaseQUICTransport(c.shared, nil)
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
// using the shared address-family transport and opens its primary multiplexed
// bidirectional stream as a net.Conn.
func DialQUIC(ctx context.Context, network, addr string, tlsCfg *tls.Config, idleTimeout time.Duration) (net.Conn, error) {
	raddr, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s %s: %w", network, addr, err)
	}

	st, err := acquireQUICTransport(network)
	if err != nil {
		return nil, err
	}

	qConn, err := st.tr.Dial(ctx, raddr, tlsCfg, DefaultQUICConfig(idleTimeout))
	if err != nil {
		releaseQUICTransport(st, err)
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		_ = qConn.CloseWithError(1, "open stream failed")
		releaseQUICTransport(st, err)
		return nil, fmt.Errorf("quic open stream: %w", err)
	}

	return &quicStreamConn{
		stream: stream,
		qConn:  qConn,
		shared: st,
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
