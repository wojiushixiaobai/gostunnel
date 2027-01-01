package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"gostunnel/internal/protocol"
	"gostunnel/internal/tunnel"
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
	// Keep an active UDP flow on its current session unless the primary moves
	// to another path for the same configured remote (e.g. IPv4 -> IPv6),
	// where the server keeps the backend UDP socket keyed by client/flow
	// identity. Switching across different remote endpoints would change the
	// server-side backend UDP source port and break stateful UDP protocols
	// (e.g. OpenVPN). Only the service's serveUDP goroutine selects the path
	// and sends requests.
	sess      *tunnel.Session
	rawRemote string
	route     protocol.UDPRoute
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

		entry, sess := c.resolveUDPSession(service, pc, addr)
		if sess == nil {
			c.log.Debug("drop UDP packet: no healthy tunnel path", "service", service, "client", addr)
			continue
		}
		if err := sess.SendUDPRequest(entry.id, entry.route, service, buf[:n]); err != nil {
			// If the pinned session died mid-send, fail over immediately.
			if next, nerr := c.manager.TryActiveSession(); nerr == nil && next != sess {
				entry.sess = next
				entry.rawRemote = c.manager.RawRemoteForSession(next)
				entry.route.Generation++
				if err2 := next.SendUDPRequest(entry.id, entry.route, service, buf[:n]); err2 != nil {
					c.log.Debug("send UDP frame failed", "service", service, "client", addr, "err", err2)
				}
				continue
			}
			c.log.Debug("send UDP frame failed", "service", service, "client", addr, "err", err)
		}
	}
}

func (c *Client) resolveUDPSession(service string, pc *net.UDPConn, addr netip.AddrPort) (*clientUDPEntry, *tunnel.Session) {
	key := clientUDPKey{service: service, addr: addr}
	c.udpMu.RLock()
	entry := c.udpByKey[key]
	if entry != nil {
		// Refresh before releasing the lock so GC cannot remove a just-used entry.
		entry.lastActive.Store(time.Now().UnixNano())
	}
	c.udpMu.RUnlock()

	primary, err := c.manager.TryActiveSession()
	if entry != nil {
		if cur := entry.sess; cur != nil && cur.IsAlive() {
			if err != nil || primary == cur {
				return entry, cur
			}
			newRemote := c.manager.RawRemoteForSession(primary)
			if entry.rawRemote == "" || newRemote != entry.rawRemote {
				return entry, cur
			}
		}
	}
	if err != nil {
		return nil, nil
	}
	if entry == nil {
		entry = c.getOrCreateUDPEntry(service, pc, addr)
	}
	entry.sess = primary
	entry.rawRemote = c.manager.RawRemoteForSession(primary)
	entry.route.Generation++
	return entry, primary
}

func (c *Client) getOrCreateUDPEntry(service string, pc *net.UDPConn, addr netip.AddrPort) *clientUDPEntry {
	key := clientUDPKey{service: service, addr: addr}
	c.udpMu.Lock()
	defer c.udpMu.Unlock()
	now := time.Now().UnixNano()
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
		route:   protocol.UDPRoute{ClientID: c.udpClientID},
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
	if e != nil {
		e.lastActive.Store(time.Now().UnixNano())
	}
	c.udpMu.RUnlock()
	if e == nil || e.conn == nil {
		return
	}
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
