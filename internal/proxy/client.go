package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"gostunnel/internal/config"
	"gostunnel/internal/crypto"
	"gostunnel/internal/multipath"
)

// Client listens on one or more local TCP/UDP ports and forwards traffic over
// the fastest healthy encrypted TLS/QUIC tunnel managed by multipath.Manager.
// When multiple servers are configured, Client coordinates an isolated child
// Client per server so each server has independent multipath selection and UDP IDs.
type Client struct {
	name    string
	cfg     *config.ClientEndpointConfig
	log     *slog.Logger
	manager *multipath.Manager
	peers   []*Client // non-empty only when managing multiple servers

	tcpLns   map[string]net.Listener
	udpConns map[string]*net.UDPConn

	udpMu       sync.RWMutex
	udpByKey    map[clientUDPKey]*clientUDPEntry
	udpByID     map[uint32]*clientUDPEntry
	udpClientID [16]byte
	nextUDPID   uint32 // protected by udpMu

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewClient creates a new multi-port, multi-server Client instance.
func NewClient(cfg *config.ClientConfig, log *slog.Logger) *Client {
	if log == nil {
		log = slog.Default()
	}
	if len(cfg.Servers) > 1 {
		peers := make([]*Client, len(cfg.Servers))
		for i, srv := range cfg.Servers {
			effCfg := cfg.EffectiveServerConfig(i)
			peers[i] = newSingleClient(effCfg, log.With("server", srv.Name))
		}
		return &Client{
			log:   log,
			peers: peers,
		}
	}
	if len(cfg.Servers) == 1 {
		return newSingleClient(cfg.EffectiveServerConfig(0), log)
	}
	return &Client{log: log} // Start reports an empty server list.
}

func newSingleClient(cfg *config.ClientEndpointConfig, log *slog.Logger) *Client {
	c := &Client{
		name:     cfg.Name,
		cfg:      cfg,
		log:      log,
		tcpLns:   make(map[string]net.Listener),
		udpConns: make(map[string]*net.UDPConn),
		udpByKey: make(map[clientUDPKey]*clientUDPEntry),
		udpByID:  make(map[uint32]*clientUDPEntry),
	}
	rand.Read(c.udpClientID[:])
	c.manager = multipath.NewManager(cfg, log, c.handleTunnelUDP)
	return c
}

// Manager exposes the underlying multipath manager (first server in multi-server mode).
func (c *Client) Manager() *multipath.Manager {
	if len(c.peers) > 0 {
		return c.peers[0].manager
	}
	return c.manager
}

func (c *Client) peer(server string) *Client {
	if len(c.peers) == 0 && (c.name == server || server == "") {
		return c
	}
	for _, p := range c.peers {
		if p.name == server {
			return p
		}
	}
	return nil
}

// ServerManager returns the multipath manager for the named server.
func (c *Client) ServerManager(server string) *multipath.Manager {
	if p := c.peer(server); p != nil {
		return p.manager
	}
	return nil
}

// TCPAddr returns the bound local TCP listen address for the named service.
func (c *Client) TCPAddr(service string) net.Addr {
	if len(c.peers) > 0 {
		for _, p := range c.peers {
			if addr := p.TCPAddr(service); addr != nil {
				return addr
			}
		}
		return nil
	}
	ln := c.tcpLns[service]
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// ServerTCPAddr returns the bound local TCP listen address for server/service.
func (c *Client) ServerTCPAddr(server, service string) net.Addr {
	if p := c.peer(server); p != nil {
		return p.TCPAddr(service)
	}
	return nil
}

// UDPAddr returns the bound local UDP listen address for the named service.
func (c *Client) UDPAddr(service string) net.Addr {
	if len(c.peers) > 0 {
		for _, p := range c.peers {
			if addr := p.UDPAddr(service); addr != nil {
				return addr
			}
		}
		return nil
	}
	pc := c.udpConns[service]
	if pc == nil {
		return nil
	}
	return pc.LocalAddr()
}

// ServerUDPAddr returns the bound local UDP listen address for server/service.
func (c *Client) ServerUDPAddr(server, service string) net.Addr {
	if p := c.peer(server); p != nil {
		return p.UDPAddr(service)
	}
	return nil
}

// Start binds all configured local TCP/UDP listeners and starts the multipath tunnel manager(s).
func (c *Client) Start(parentCtx context.Context) error {
	peers := c.peers
	if len(peers) == 0 {
		if c.cfg == nil {
			return errors.New("at least one server must be configured in servers")
		}
		peers = []*Client{c}
	}
	// Validate TLS certificates/CA upfront so missing or broken cert files
	// fail immediately at startup instead of only warning in background dials.
	for _, p := range peers {
		if _, err := crypto.BuildClientTLSConfig(p.cfg.TLS, ""); err != nil {
			return fmt.Errorf("init server %q tls: %w", p.name, err)
		}
		if p.cfg.TLS.InsecureSkipVerify {
			p.log.Warn("server certificate verification disabled", "server", p.name)
		}
	}
	// Bind every forward before starting any DNS lookup or accepting traffic.
	for i, p := range peers {
		if err := p.bindListeners(); err != nil {
			for _, bound := range peers[:i+1] {
				bound.closeListeners()
			}
			return fmt.Errorf("bind server %q: %w", p.name, err)
		}
	}
	for _, p := range peers {
		if err := p.startForwarding(parentCtx); err != nil {
			c.Close()
			return fmt.Errorf("start server %q: %w", p.name, err)
		}
	}
	return nil
}

func (c *Client) bindListeners() error {
	for _, rule := range c.cfg.Forwards {
		addr := config.NormalizeListenAddr(rule.Listen)
		switch rule.Proto {
		case "tcp":
			ln, err := net.Listen(config.ListenNetwork("tcp", addr), addr)
			if err != nil {
				return fmt.Errorf("listen tcp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			c.tcpLns[rule.Name] = ln
			c.log.Info("forward started", "service", rule.Name, "proto", "tcp", "listen", ln.Addr())

		case "udp":
			network := config.ListenNetwork("udp", addr)
			local, err := net.ResolveUDPAddr(network, addr)
			if err != nil {
				return fmt.Errorf("resolve udp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			pc, err := net.ListenUDP(network, local)
			if err != nil {
				return fmt.Errorf("listen udp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			c.udpConns[rule.Name] = pc
			c.log.Info("forward started", "service", rule.Name, "proto", "udp", "listen", pc.LocalAddr())
		}
	}

	return nil
}

func (c *Client) startForwarding(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	c.cancel = cancel
	if err := c.manager.Start(ctx); err != nil {
		return err
	}

	for name, ln := range c.tcpLns {
		c.wg.Add(1)
		go c.serveTCP(ctx, name, ln)
	}
	for name, pc := range c.udpConns {
		c.wg.Add(1)
		go c.serveUDP(ctx, name, pc)
	}
	if len(c.udpConns) > 0 {
		c.wg.Add(1)
		go c.gcUDPSessions(ctx)
	}

	return nil
}

func (c *Client) closeListeners() {
	for _, ln := range c.tcpLns {
		_ = ln.Close()
	}
	for _, pc := range c.udpConns {
		_ = pc.Close()
	}
}

// Close shuts down all local listeners and all tunnel connections.
func (c *Client) Close() {
	if len(c.peers) > 0 {
		for _, p := range c.peers {
			p.Close()
		}
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.closeListeners()
	if c.manager != nil {
		c.manager.Close()
	}
	c.wg.Wait()
}

func (c *Client) serveTCP(ctx context.Context, service string, ln net.Listener) {
	defer c.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.log.Warn("client TCP accept error", "service", service, "err", err)
			continue
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(true)
		}
		go c.handleTCPConn(ctx, service, conn)
	}
}

func (c *Client) handleTCPConn(ctx context.Context, service string, conn net.Conn) {
	sess, err := c.manager.ActiveSession(ctx)
	if err != nil {
		c.log.Warn("drop TCP connection: no healthy tunnel path", "service", service, "client", conn.RemoteAddr(), "err", err)
		_ = conn.Close()
		return
	}

	stream, err := sess.OpenStream(service)
	if err != nil {
		// Retry once on failover if the primary died right as we opened.
		sess, err = c.manager.ActiveSession(ctx)
		if err != nil {
			c.log.Warn("drop TCP connection: open stream failed", "service", service, "client", conn.RemoteAddr(), "err", err)
			_ = conn.Close()
			return
		}
		stream, err = sess.OpenStream(service)
		if err != nil {
			c.log.Warn("drop TCP connection: retry open stream failed", "service", service, "client", conn.RemoteAddr(), "err", err)
			_ = conn.Close()
			return
		}
	}

	relayStream(conn, stream)
}
