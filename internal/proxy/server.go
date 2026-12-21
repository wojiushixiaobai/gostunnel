package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"gostunnel/internal/config"
	"gostunnel/internal/crypto"
	"gostunnel/internal/tunnel"
)

// Server accepts encrypted TCP (TLS 1.3) and UDP (QUIC / TLS 1.3) tunnel
// sessions and routes multiplexed TCP streams and UDP datagrams by service name
// to configured backend targets. When multiple servers are configured, Server
// coordinates an isolated child Server per listener.
type Server struct {
	name        string
	cfg         *config.ServerEndpointConfig
	tlsCfg      *tls.Config
	log         *slog.Logger
	tcpServices map[string]string
	udpServices map[string]string
	udpTable    *serverUDPTable
	peers       []*Server // non-empty only when managing multiple server listeners

	tcpLn   net.Listener
	udpConn *net.UDPConn
	quicTr  *quic.Transport
	quicLn  *quic.Listener

	sessMu   sync.Mutex
	sessions map[*tunnel.Session]struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewServer creates a new dual-transport (TCP-TLS + UDP-QUIC) multi-listener Server.
func NewServer(cfg *config.ServerConfig, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one server must be configured in servers")
	}
	if len(cfg.Servers) > 1 {
		peers := make([]*Server, len(cfg.Servers))
		for i, srv := range cfg.Servers {
			peer, err := newSingleServer(cfg.EffectiveServerConfig(i), log.With("server", srv.Name))
			if err != nil {
				return nil, fmt.Errorf("init server %q: %w", srv.Name, err)
			}
			peers[i] = peer
		}
		return &Server{
			log:   log,
			peers: peers,
		}, nil
	}
	return newSingleServer(cfg.EffectiveServerConfig(0), log)
}

func newSingleServer(cfg *config.ServerEndpointConfig, log *slog.Logger) (*Server, error) {
	tlsCfg, err := crypto.BuildServerTLSConfig(cfg.TLS)
	if err != nil {
		return nil, err
	}

	tcpServices := make(map[string]string)
	udpServices := make(map[string]string)
	for _, svc := range cfg.Services {
		switch svc.Proto {
		case "tcp":
			tcpServices[svc.Name] = svc.Target
		case "udp":
			udpServices[svc.Name] = svc.Target
		}
	}

	return &Server{
		name:        cfg.Name,
		cfg:         cfg,
		tlsCfg:      tlsCfg,
		log:         log,
		tcpServices: tcpServices,
		udpServices: udpServices,
		udpTable:    newServerUDPTable(udpServices, cfg.DialTimeout.Duration(), cfg.UDPTimeout.Duration(), log),
		sessions:    make(map[*tunnel.Session]struct{}),
	}, nil
}

// Addr returns the bound TCP/UDP tunnel listener address (first listener in multi-server mode).
func (s *Server) Addr() net.Addr {
	if len(s.peers) > 0 {
		return s.peers[0].Addr()
	}
	if s.tcpLn == nil {
		return nil
	}
	return s.tcpLn.Addr()
}

// ServerAddr returns the bound listener address for the named server.
func (s *Server) ServerAddr(name string) net.Addr {
	if len(s.peers) > 0 {
		for _, p := range s.peers {
			if p.name == name {
				return p.Addr()
			}
		}
		return nil
	}
	if s.name == name || name == "" {
		return s.Addr()
	}
	return nil
}

// Start begins listening on both TCP (TLS 1.3) and UDP (QUIC / TLS 1.3) for all configured listeners.
func (s *Server) Start(parentCtx context.Context) error {
	if len(s.peers) > 0 {
		for i, p := range s.peers {
			if err := p.Start(parentCtx); err != nil {
				for j := i - 1; j >= 0; j-- {
					s.peers[j].Close()
				}
				return fmt.Errorf("start server %q: %w", p.name, err)
			}
		}
		return nil
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s.cancel = cancel

	addr := config.NormalizeListenAddr(s.cfg.Listen)
	tcpNet := config.ListenNetwork("tcp", addr)
	tcpLn, err := net.Listen(tcpNet, addr)
	if err != nil {
		cancel()
		return fmt.Errorf("server TCP listen %s: %w", s.cfg.Listen, err)
	}
	s.tcpLn = tcpLn

	// Bind UDP on the exact same host and port (handles port 0 in tests cleanly).
	udpBindAddr := addr
	if host, port, err := net.SplitHostPort(addr); err == nil && (port == "0" || port == "") {
		if tcpAddr, ok := tcpLn.Addr().(*net.TCPAddr); ok {
			udpBindAddr = net.JoinHostPort(host, strconv.Itoa(tcpAddr.Port))
		}
	}
	udpNet := config.ListenNetwork("udp", udpBindAddr)
	udpResolved, err := net.ResolveUDPAddr(udpNet, udpBindAddr)
	if err != nil {
		_ = tcpLn.Close()
		cancel()
		return fmt.Errorf("server resolve UDP %s: %w", udpBindAddr, err)
	}
	udpConn, err := net.ListenUDP(udpNet, udpResolved)
	if err != nil {
		_ = tcpLn.Close()
		cancel()
		return fmt.Errorf("server UDP listen %s: %w", udpBindAddr, err)
	}
	s.udpConn = udpConn

	quicTr := &quic.Transport{Conn: udpConn}
	quicLn, err := quicTr.Listen(s.tlsCfg, tunnel.DefaultQUICConfig(s.cfg.HeartbeatTimeout.Duration()))
	if err != nil {
		_ = quicTr.Close()
		_ = udpConn.Close()
		_ = tcpLn.Close()
		cancel()
		return fmt.Errorf("server QUIC listen %s: %w", udpBindAddr, err)
	}
	s.quicTr = quicTr
	s.quicLn = quicLn

	displayAddr := formatListenDisplay(addr, tcpLn.Addr())
	logArgs := []any{"listen", displayAddr}
	if len(s.tcpServices) > 0 {
		logArgs = append(logArgs, "tcp", sortedKeys(s.tcpServices))
	}
	if len(s.udpServices) > 0 {
		logArgs = append(logArgs, "udp", sortedKeys(s.udpServices))
	}
	s.log.Info("server started", logArgs...)

	s.wg.Add(2)
	go s.acceptTCPLoop(ctx)
	go s.acceptQUICLoop(ctx)
	return nil
}

// Close stops accepting new connections and closes all active tunnel sessions.
func (s *Server) Close() {
	if len(s.peers) > 0 {
		for _, p := range s.peers {
			p.Close()
		}
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.quicLn != nil {
		_ = s.quicLn.Close()
	}
	if s.quicTr != nil {
		_ = s.quicTr.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}

	s.sessMu.Lock()
	active := make([]*tunnel.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		active = append(active, sess)
	}
	s.sessMu.Unlock()

	for _, sess := range active {
		_ = sess.Close()
	}
	if s.udpTable != nil {
		s.udpTable.closeAll()
	}
	s.wg.Wait()
}

func (s *Server) acceptTCPLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		rawConn, err := s.tcpLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("server TCP accept error", "err", err)
			continue
		}
		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(true)
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(15 * time.Second)
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleTCPTunnelConn(ctx, rawConn)
		}()
	}
}

func (s *Server) acceptQUICLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		qConn, err := s.quicLn.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, quic.ErrServerClosed) {
				return
			}
			s.log.Warn("server QUIC accept error", "err", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleQUICTunnelConn(ctx, qConn)
		}()
	}
}

func (s *Server) handleTCPTunnelConn(ctx context.Context, rawConn net.Conn) {
	tlsConn := tls.Server(rawConn, s.tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout.Duration())
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		s.log.Warn("TLS handshake failed", "transport", "tcp", "remote", rawConn.RemoteAddr(), "err", err)
		_ = rawConn.Close()
		return
	}
	s.serveTunnelSession(ctx, "tcp", tlsConn, tlsConn.ConnectionState())
}

func (s *Server) handleQUICTunnelConn(ctx context.Context, qConn quic.Connection) {
	accCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout.Duration())
	defer cancel()
	streamConn, err := tunnel.AcceptQUICStream(accCtx, qConn)
	if err != nil {
		s.log.Warn("QUIC accept stream failed", "transport", "udp", "remote", qConn.RemoteAddr(), "err", err)
		_ = qConn.CloseWithError(1, "accept stream failed")
		return
	}
	s.serveTunnelSession(ctx, "udp", streamConn, qConn.ConnectionState().TLS)
}

func (s *Server) serveTunnelSession(ctx context.Context, transport string, conn net.Conn, state tls.ConnectionState) {
	var peer [32]byte
	if len(state.VerifiedChains) > 0 {
		peer = sha256.Sum256(state.VerifiedChains[0][0].Raw)
	}
	sess := tunnel.NewSession(conn, tunnel.SessionOptions{
		HeartbeatTimeout: s.cfg.HeartbeatTimeout.Duration(),
		Logger:           s.log.With("proto", transport, "peer", conn.RemoteAddr()),
		OnTCPOpen: func(service string, stream *tunnel.Stream) {
			s.handleTCPStream(ctx, service, stream)
		},
		OnUDPData: func(curSess *tunnel.Session, sessionID uint32, payload []byte) {
			s.udpTable.handlePacket(curSess, peer, sessionID, payload)
		},
	})

	s.sessMu.Lock()
	s.sessions[sess] = struct{}{}
	s.sessMu.Unlock()

	s.log.Info("client connected", "proto", transport, "remote", conn.RemoteAddr())

	select {
	case <-sess.Done():
	case <-ctx.Done():
		_ = sess.Close()
	}

	s.sessMu.Lock()
	delete(s.sessions, sess)
	s.sessMu.Unlock()

	s.log.Info("client disconnected", "proto", transport, "remote", conn.RemoteAddr())
}

func (s *Server) handleTCPStream(ctx context.Context, service string, stream *tunnel.Stream) {
	target, ok := s.tcpServices[service]
	if !ok {
		s.log.Warn("rejected unknown TCP service", "service", service)
		_ = stream.Close()
		return
	}

	dialer := &net.Dialer{
		Timeout:   s.cfg.DialTimeout.Duration(),
		KeepAlive: 15 * time.Second,
	}
	backend, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		s.log.Warn("dial TCP target failed", "service", service, "target", target, "err", err)
		_ = stream.Close()
		return
	}
	if tcpConn, ok := backend.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	relayStream(backend, stream)
}

func formatListenDisplay(configuredAddr string, bound net.Addr) string {
	host, port, err := net.SplitHostPort(configuredAddr)
	if err == nil {
		if boundTCP, ok := bound.(*net.TCPAddr); ok {
			port = strconv.Itoa(boundTCP.Port)
		}
		if host == "" {
			return "*:" + port
		}
		return net.JoinHostPort(host, port)
	}
	return bound.String()
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
