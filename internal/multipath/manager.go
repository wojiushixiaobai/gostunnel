package multipath

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"gostunnel/internal/config"
	"gostunnel/internal/tunnel"
)

var (
	ErrNoHealthyPath = errors.New("multipath: no healthy tunnel path available")
)

const dnsRefreshCooldown = 10 * time.Second

// Candidate represents a resolved concrete IPv4/IPv6 + TCP/UDP remote endpoint.
type Candidate struct {
	Key        string // unique key: network|address
	Transport  string // "tcp" or "udp"
	Network    string // "tcp4", "tcp6", "udp4", or "udp6"
	Address    string // ip:port or [ipv6]:port
	ServerName string // original hostname for TLS SNI
	RawRemote  string // original configured remote string
}

// PathStatus describes the live status of a single remote path.
type PathStatus struct {
	Address     string
	Transport   string // "tcp" or "udp"
	Stack       string // "IPv4" or "IPv6"
	State       string // "primary", "standby", "connecting", "reconnecting"
	RTT         time.Duration
	StreamCount int
	UDPDrops    uint64 // receive queue drops in the current session
	LastError   string
}

type pathEntry struct {
	cand       Candidate
	cancel     context.CancelFunc
	session    *tunnel.Session
	initialRTT time.Duration
	state      string
	lastErr    string
}

func (p *pathEntry) effectiveRTT() time.Duration {
	if p.session != nil && p.session.IsAlive() {
		if rtt := p.session.RTT(); rtt > 0 {
			return rtt
		}
	}
	return p.initialRTT
}

func (p *pathEntry) stackLabel() string {
	if p.cand.Network == "tcp6" || p.cand.Network == "udp6" {
		return "IPv6"
	}
	return "IPv4"
}

// Manager manages concurrent IPv4/IPv6 tunnel connections, selects the fastest
// path as primary, keeps slower paths as warm standbys, and handles automatic
// failover and exponential-backoff reconnection.
type Manager struct {
	cfg       *config.ClientEndpointConfig
	log       *slog.Logger
	onUDPData func(sessionID uint32, payload []byte)

	mu         sync.RWMutex
	paths      map[string]*pathEntry
	primary    *pathEntry
	challenger *pathEntry
	readyCh    chan struct{}
	refreshCh  chan struct{}
	closed     bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewManager creates a new dual-stack multi-path tunnel Manager.
func NewManager(cfg *config.ClientEndpointConfig, log *slog.Logger, onUDPData func(sessionID uint32, payload []byte)) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		cfg:       cfg,
		log:       log,
		onUDPData: onUDPData,
		paths:     make(map[string]*pathEntry),
		readyCh:   make(chan struct{}),
		refreshCh: make(chan struct{}, 1),
	}
}

// Start schedules the initial DNS lookup and subsequent refreshes in the background.
func (m *Manager) Start(parentCtx context.Context) error {
	m.ctx, m.cancel = context.WithCancel(parentCtx)

	m.wg.Add(1)
	go m.refreshLoop()

	return nil
}

// Close shuts down all managed tunnel paths and waits for cleanup.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	if m.cancel != nil {
		m.cancel()
	}
	sessions := make([]*tunnel.Session, 0, len(m.paths))
	for _, p := range m.paths {
		if p.cancel != nil {
			p.cancel()
		}
		if p.session != nil {
			sessions = append(sessions, p.session)
		}
	}
	m.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close()
	}
	m.wg.Wait()
}

// ActiveSession returns the currently selected fastest healthy tunnel session.
// If no session is ready yet, it waits briefly up to ctx/dialTimeout.
func (m *Manager) ActiveSession(ctx context.Context) (*tunnel.Session, error) {
	if sess := m.getPrimarySession(); sess != nil {
		return sess, nil
	}

	// Wait briefly for the first connection to come up.
	waitCtx, cancel := context.WithTimeout(ctx, m.cfg.DialTimeout.Duration())
	defer cancel()

	for {
		m.mu.RLock()
		ch := m.readyCh
		m.mu.RUnlock()

		select {
		case <-ch:
			if sess := m.getPrimarySession(); sess != nil {
				return sess, nil
			}
			// Brief pause to avoid tight spinning if readyCh was just replaced.
			select {
			case <-time.After(50 * time.Millisecond):
			case <-waitCtx.Done():
				return nil, ErrNoHealthyPath
			}
		case <-waitCtx.Done():
			return nil, ErrNoHealthyPath
		case <-m.ctx.Done():
			return nil, ErrNoHealthyPath
		}
	}
}

// TryActiveSession returns the current fastest healthy tunnel session without
// blocking. Used by UDP forwarding so packets are dropped immediately rather
// than stalling the UDP reader when all tunnels are temporarily down.
func (m *Manager) TryActiveSession() (*tunnel.Session, error) {
	if sess := m.getPrimarySession(); sess != nil {
		return sess, nil
	}
	return nil, ErrNoHealthyPath
}

func (m *Manager) getPrimarySession() *tunnel.Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.primary != nil && m.primary.session != nil && m.primary.session.IsAlive() {
		return m.primary.session
	}
	return nil
}

// RawRemoteForSession returns the configured remote string that produced sess.
// It is used to distinguish path switches within the same server endpoint
// (e.g. IPv4 to IPv6) from switches across different remote endpoints.
func (m *Manager) RawRemoteForSession(sess *tunnel.Session) string {
	if sess == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.paths {
		if p.session == sess {
			return p.cand.RawRemote
		}
	}
	return ""
}

// Snapshot returns the current status of all managed paths sorted by role and RTT.
func (m *Manager) Snapshot() []PathStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]PathStatus, 0, len(m.paths))
	for _, p := range m.paths {
		st := PathStatus{
			Address:   p.cand.Address,
			Transport: p.cand.Transport,
			Stack:     p.stackLabel(),
			State:     p.state,
			RTT:       p.effectiveRTT(),
			LastError: p.lastErr,
		}
		if p.session != nil && p.session.IsAlive() {
			st.StreamCount = p.session.StreamCount()
			st.UDPDrops = p.session.UDPDrops()
			if m.primary == p {
				st.State = "primary"
			} else {
				st.State = "standby"
			}
		}
		out = append(out, st)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].State == "primary" && out[j].State != "primary" {
			return true
		}
		if out[j].State == "primary" && out[i].State != "primary" {
			return false
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// triggerRefresh requests an on-demand DNS re-resolution (e.g. after a dial
// failure or disconnect) to pick up server IP changes.
func (m *Manager) triggerRefresh() {
	select {
	case m.refreshCh <- struct{}{}:
	default:
	}
}

func (m *Manager) refreshLoop() {
	defer m.wg.Done()
	if err := m.refreshCandidates(); err != nil {
		m.log.Warn("initial candidate resolution warning", "err", err)
	}

	lastRefresh := time.Now()

	for {
		select {
		case <-m.refreshCh:
			if since := time.Since(lastRefresh); since < dnsRefreshCooldown {
				timer := time.NewTimer(dnsRefreshCooldown - since)
				select {
				case <-timer.C:
				case <-m.ctx.Done():
					timer.Stop()
					return
				}
			}
			lastRefresh = time.Now()
			if err := m.refreshCandidates(); err != nil {
				m.log.Debug("on-demand candidate resolution warning", "err", err)
			}
		case <-m.ctx.Done():
			return
		}
	}
}

func (m *Manager) refreshCandidates() error {
	m.mu.RLock()
	healthyIPs := make(map[string]bool, len(m.paths))
	for _, p := range m.paths {
		if p.session != nil && p.session.IsAlive() {
			if h, _, err := net.SplitHostPort(p.cand.Address); err == nil {
				healthyIPs[h] = true
			}
		}
	}
	m.mu.RUnlock()

	cands, failed, err := resolveRemotes(m.ctx, m.cfg.Remotes, m.cfg.Transports, m.cfg.MaxIPsPerFamily, healthyIPs)

	var staleSessions []*tunnel.Session

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}

	// Retry even when no path exists to trigger a refresh.
	if err != nil || len(cands) == 0 {
		m.triggerRefresh()
	}
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		seen[c.Key] = true
		if _, exists := m.paths[c.Key]; !exists {
			pCtx, pCancel := context.WithCancel(m.ctx)
			entry := &pathEntry{
				cand:   c,
				cancel: pCancel,
				state:  "connecting",
			}
			m.paths[c.Key] = entry
			m.log.Debug("discovered candidate", "proto", c.Transport, "addr", c.Address)
			m.wg.Add(1)
			go m.runPath(pCtx, entry)
		}
	}

	// Only prune removed DNS entries if resolution succeeded with at least one candidate.
	if len(cands) > 0 {
		for key, entry := range m.paths {
			if !seen[key] && !failed[entry.cand.RawRemote] {
				m.log.Info("removing stale tunnel candidate", "addr", entry.cand.Address)
				entry.cancel()
				if entry.session != nil {
					staleSessions = append(staleSessions, entry.session)
				}
				delete(m.paths, key)
				if m.primary == entry {
					m.primary = nil
				}
			}
		}
		m.reevaluateLocked(nil)
	}
	m.mu.Unlock()

	for _, sess := range staleSessions {
		_ = sess.Close()
	}

	return err
}
