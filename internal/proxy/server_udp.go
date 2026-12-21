package proxy

import (
	"log/slog"
	"net"
	"sync"
	"time"

	"gostunnel/internal/protocol"
	"gostunnel/internal/tunnel"
)

type serverUDPEntry struct {
	service string
	conn    net.Conn
}

type serverUDPTable struct {
	targets     map[string]string
	dialTimeout time.Duration
	udpTimeout  time.Duration
	log         *slog.Logger

	mu     sync.Mutex
	conns  map[uint32]serverUDPEntry
	closed bool
}

func newServerUDPTable(targets map[string]string, dialTimeout, udpTimeout time.Duration, log *slog.Logger) *serverUDPTable {
	return &serverUDPTable{
		targets:     targets,
		dialTimeout: dialTimeout,
		udpTimeout:  udpTimeout,
		log:         log,
		conns:       make(map[uint32]serverUDPEntry),
	}
}

func (t *serverUDPTable) handlePacket(sess *tunnel.Session, sessionID uint32, payload []byte) {
	service, data, err := protocol.DecodeUDPPayload(payload)
	if err != nil {
		t.log.Debug("invalid UDP payload", "err", err)
		return
	}

	target, ok := t.targets[service]
	if !ok {
		t.log.Warn("rejected unknown UDP service", "service", service)
		return
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	entry, exists := t.conns[sessionID]
	t.mu.Unlock()
	if exists && entry.service != service {
		t.log.Debug("drop UDP frame: service mismatch", "session_id", sessionID, "service", service)
		return
	}
	conn := entry.conn
	if !exists {
		var err error
		conn, err = net.DialTimeout("udp", target, t.dialTimeout)
		if err != nil {
			t.log.Warn("dial UDP target failed", "service", service, "target", target, "err", err)
			return
		}
		// A session dispatches packets serially, but closeAll can run during dial.
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			_ = conn.Close()
			return
		}
		t.conns[sessionID] = serverUDPEntry{service: service, conn: conn}
		t.mu.Unlock()
		go t.readBackLoop(sess, sessionID, conn)
	}
	// Outbound traffic also keeps the pending backend read alive.
	_ = conn.SetDeadline(time.Now().Add(t.udpTimeout))
	if _, err := conn.Write(data); err != nil {
		t.log.Debug("write UDP target failed", "service", service, "target", target, "err", err)
		t.removeConn(sessionID, conn)
	}
}

func (t *serverUDPTable) readBackLoop(sess *tunnel.Session, sessionID uint32, conn net.Conn) {
	defer t.removeConn(sessionID, conn)

	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(t.udpTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n > 0 {
			if err := sess.SendUDP(sessionID, buf[:n]); err != nil {
				return
			}
		}
	}
}

func (t *serverUDPTable) removeConn(sessionID uint32, conn net.Conn) {
	t.mu.Lock()
	if cur, ok := t.conns[sessionID]; ok && cur.conn == conn {
		delete(t.conns, sessionID)
	}
	t.mu.Unlock()
	_ = conn.Close()
}

func (t *serverUDPTable) closeAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	conns := make([]net.Conn, 0, len(t.conns))
	for _, c := range t.conns {
		conns = append(conns, c.conn)
	}
	t.conns = make(map[uint32]serverUDPEntry)
	t.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}
