package proxy

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gostunnel/internal/protocol"
	"gostunnel/internal/tunnel"
)

type serverUDPKey struct {
	peer      [32]byte
	clientID  [16]byte
	sessionID uint32
}

type serverUDPEntry struct {
	generation uint32 // protected by serverUDPTable.mu
	service    string
	conn       net.Conn
	replySess  atomic.Pointer[tunnel.Session]
}

type serverUDPTable struct {
	targets     map[string]string
	dialTimeout time.Duration
	udpTimeout  time.Duration
	log         *slog.Logger

	mu     sync.Mutex
	conns  map[serverUDPKey]*serverUDPEntry
	closed bool
}

func newServerUDPTable(targets map[string]string, dialTimeout, udpTimeout time.Duration, log *slog.Logger) *serverUDPTable {
	return &serverUDPTable{
		targets:     targets,
		dialTimeout: dialTimeout,
		udpTimeout:  udpTimeout,
		log:         log,
		conns:       make(map[serverUDPKey]*serverUDPEntry),
	}
}

func (t *serverUDPTable) handlePacket(sess *tunnel.Session, peer [32]byte, sessionID uint32, payload []byte) {
	route, service, data, err := protocol.DecodeUDPPayload(payload)
	if err != nil {
		t.log.Debug("invalid UDP payload", "err", err)
		return
	}

	target, ok := t.targets[service]
	if !ok {
		t.log.Warn("rejected unknown UDP service", "service", service)
		return
	}

	key := serverUDPKey{peer: peer, clientID: route.ClientID, sessionID: sessionID}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	entry := t.conns[key]
	if entry == nil {
		t.mu.Unlock()
		dialed, err := net.DialTimeout("udp", target, t.dialTimeout)
		if err != nil {
			t.log.Warn("dial UDP target failed", "service", service, "target", target, "err", err)
			return
		}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			_ = dialed.Close()
			return
		}
		// A competing path may have installed this flow while dialing.
		entry = t.conns[key]
		if entry == nil {
			entry = &serverUDPEntry{service: service, conn: dialed, generation: route.Generation}
			entry.replySess.Store(sess)
			t.conns[key] = entry
			go t.readBackLoop(key, entry)
		} else {
			defer dialed.Close()
		}
	}
	if entry.service != service || route.Generation < entry.generation ||
		(route.Generation == entry.generation && entry.replySess.Load() != sess) {
		t.mu.Unlock()
		return
	}
	if route.Generation > entry.generation {
		entry.generation = route.Generation
		entry.replySess.Store(sess)
	}
	t.mu.Unlock()

	// Outbound traffic also keeps the pending backend read alive.
	_ = entry.conn.SetDeadline(time.Now().Add(t.udpTimeout))
	if _, err := entry.conn.Write(data); err != nil {
		t.log.Debug("write UDP target failed", "service", service, "target", target, "err", err)
		t.removeConn(key, entry.conn)
	}
}

func (t *serverUDPTable) readBackLoop(key serverUDPKey, entry *serverUDPEntry) {
	defer t.removeConn(key, entry.conn)

	buf := make([]byte, 65535)
	for {
		_ = entry.conn.SetReadDeadline(time.Now().Add(t.udpTimeout))
		n, err := entry.conn.Read(buf)
		if err != nil {
			return
		}
		if n > 0 {
			// Keep the backend UDP socket alive across tunnel failover: if the
			// previous tunnel session just closed, drop this single reply and
			// wait for the client's next packet on the new tunnel to rebind replySess.
			if sess := entry.replySess.Load(); sess != nil {
				_ = sess.SendUDP(key.sessionID, buf[:n])
			}
		}
	}
}

func (t *serverUDPTable) removeConn(key serverUDPKey, conn net.Conn) {
	t.mu.Lock()
	if cur, ok := t.conns[key]; ok && cur.conn == conn {
		delete(t.conns, key)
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
	t.conns = make(map[serverUDPKey]*serverUDPEntry)
	t.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}
