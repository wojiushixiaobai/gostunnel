package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"gostunnel/internal/config"
	"gostunnel/internal/multipath"
)

// Client listens on one or more local TCP/UDP ports and forwards traffic over
// the fastest healthy encrypted TLS tunnel managed by multipath.Manager.
type Client struct {
	cfg     *config.ClientConfig
	log     *slog.Logger
	manager *multipath.Manager

	tcpLns   map[string]net.Listener
	udpConns map[string]*net.UDPConn

	udpMu     sync.RWMutex
	udpByKey  map[clientUDPKey]*clientUDPEntry
	udpByID   map[uint32]*clientUDPEntry
	nextUDPID uint32 // protected by udpMu

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewClient creates a new multi-port Client instance.
func NewClient(cfg *config.ClientConfig, log *slog.Logger) *Client {
	if log == nil {
		log = slog.Default()
	}
	c := &Client{
		cfg:      cfg,
		log:      log,
		tcpLns:   make(map[string]net.Listener),
		udpConns: make(map[string]*net.UDPConn),
		udpByKey: make(map[clientUDPKey]*clientUDPEntry),
		udpByID:  make(map[uint32]*clientUDPEntry),
	}
	c.manager = multipath.NewManager(cfg, log, c.handleTunnelUDP)
	return c
}

// Manager exposes the underlying multipath manager.
func (c *Client) Manager() *multipath.Manager {
	return c.manager
}

// TCPAddr returns the bound local TCP listen address for the named service.
func (c *Client) TCPAddr(service string) net.Addr {
	ln := c.tcpLns[service]
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// UDPAddr returns the bound local UDP listen address for the named service.
func (c *Client) UDPAddr(service string) net.Addr {
	pc := c.udpConns[service]
	if pc == nil {
		return nil
	}
	return pc.LocalAddr()
}

// Start binds all configured local TCP/UDP listeners and starts the multipath tunnel manager.
func (c *Client) Start(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	c.cancel = cancel

	for _, rule := range c.cfg.Forwards {
		addr := config.NormalizeListenAddr(rule.Listen)
		switch rule.Proto {
		case "tcp":
			ln, err := net.Listen(config.ListenNetwork("tcp", addr), addr)
			if err != nil {
				c.closeListeners()
				cancel()
				return fmt.Errorf("listen tcp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			c.tcpLns[rule.Name] = ln
			c.log.Info("forward started", "service", rule.Name, "proto", "tcp", "listen", ln.Addr())

		case "udp":
			network := config.ListenNetwork("udp", addr)
			local, err := net.ResolveUDPAddr(network, addr)
			if err != nil {
				c.closeListeners()
				cancel()
				return fmt.Errorf("resolve udp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			pc, err := net.ListenUDP(network, local)
			if err != nil {
				c.closeListeners()
				cancel()
				return fmt.Errorf("listen udp [%s] %s: %w", rule.Name, rule.Listen, err)
			}
			c.udpConns[rule.Name] = pc
			c.log.Info("forward started", "service", rule.Name, "proto", "udp", "listen", pc.LocalAddr())
		}
	}

	if err := c.manager.Start(ctx); err != nil {
		c.Close()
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
	if c.cancel != nil {
		c.cancel()
	}
	c.closeListeners()
	c.manager.Close()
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
