package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

type clientUDPKey struct {
	service string
	addr    netip.AddrPort
}

type clientUDPEntry struct {
	id         uint32
	service    string
	conn       *net.UDPConn
	addr       netip.AddrPort
	lastActive atomic.Int64
}

func (c *Client) serveUDP(ctx context.Context, service string, pc *net.UDPConn) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.log.Warn("client UDP read error", "service", service, "err", err)
			continue
		}
		if n == 0 {
			continue
		}

		sess, err := c.manager.TryActiveSession()
		if err != nil {
			c.log.Debug("drop UDP packet: no healthy tunnel path", "service", service, "client", addr)
			continue
		}
		entry := c.getOrCreateUDPEntry(service, pc, addr)
		if err := sess.SendUDPRequest(entry.id, service, buf[:n]); err != nil {
			c.log.Debug("send UDP frame failed", "service", service, "client", addr, "err", err)
		}
	}
}

func (c *Client) getOrCreateUDPEntry(service string, pc *net.UDPConn, addr netip.AddrPort) *clientUDPEntry {
	key := clientUDPKey{service: service, addr: addr}
	now := time.Now().UnixNano()

	c.udpMu.RLock()
	if e, ok := c.udpByKey[key]; ok {
		e.lastActive.Store(now)
		c.udpMu.RUnlock()
		return e
	}
	c.udpMu.RUnlock()

	c.udpMu.Lock()
	defer c.udpMu.Unlock()
	if e, ok := c.udpByKey[key]; ok {
		e.lastActive.Store(now)
		return e
	}
	for {
		c.nextUDPID++
		if c.nextUDPID != 0 && c.udpByID[c.nextUDPID] == nil {
			break
		}
	}
	id := c.nextUDPID
	e := &clientUDPEntry{
		id:      id,
		service: service,
		conn:    pc,
		addr:    addr,
	}
	e.lastActive.Store(now)
	c.udpByKey[key] = e
	c.udpByID[id] = e
	return e
}

func (c *Client) handleTunnelUDP(sessionID uint32, payload []byte) {
	c.udpMu.RLock()
	e := c.udpByID[sessionID]
	c.udpMu.RUnlock()
	if e == nil || e.conn == nil {
		return
	}
	e.lastActive.Store(time.Now().UnixNano())
	if _, err := e.conn.WriteToUDPAddrPort(payload, e.addr); err != nil {
		c.log.Debug("write local UDP response failed", "service", e.service, "client", e.addr, "err", err)
	}
}

func (c *Client) gcUDPSessions(ctx context.Context) {
	defer c.wg.Done()
	timeout := c.cfg.UDPTimeout.Duration()
	interval := timeout / 2
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			cutoff := time.Now().Add(-timeout).UnixNano()
			c.udpMu.Lock()
			for key, e := range c.udpByKey {
				if e.lastActive.Load() < cutoff {
					delete(c.udpByKey, key)
					delete(c.udpByID, e.id)
				}
			}
			c.udpMu.Unlock()
		case <-ctx.Done():
			return
		}
	}
}
