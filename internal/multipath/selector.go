package multipath

import (
	"fmt"
	"time"

	"gostunnel/internal/tunnel"
)

// reevaluateLocked chooses the fastest healthy path as primary and keeps slower
// healthy paths as warm standbys. Caller must hold m.mu.
func (m *Manager) reevaluateLocked(source *tunnel.Session) {
	var best *pathEntry
	var bestRTT time.Duration

	for _, p := range m.paths {
		if p.session == nil || !p.session.IsAlive() {
			continue
		}
		rtt := p.effectiveRTT()
		if best == nil || (rtt > 0 && (bestRTT == 0 || rtt < bestRTT)) {
			best = p
			bestRTT = rtt
		}
	}

	if best == nil {
		// No healthy path left: reset readyCh if it was already closed so waiters block.
		select {
		case <-m.readyCh:
			m.readyCh = make(chan struct{})
		default:
		}
		m.challenger = nil
		m.primary = nil
		return
	}

	// If there is no healthy primary right now, immediately promote the fastest healthy path.
	if m.primary == nil || m.primary.session == nil || !m.primary.session.IsAlive() {
		m.promoteLocked(best, "failover/startup")
		return
	}

	// Only two consecutive qualifying samples from the same standby count.
	curRTT := m.primary.effectiveRTT()
	delta := curRTT - bestRTT
	if best == m.primary || bestRTT <= 0 || delta <= 0 ||
		delta < m.cfg.SwitchMinDelta.Duration() || float64(delta)/float64(curRTT) < m.cfg.SwitchThreshold {
		m.challenger = nil
		return
	}
	if best != m.challenger {
		m.challenger = nil
	}
	if source != best.session {
		return
	}
	if m.challenger == nil {
		m.challenger = best
		return
	}
	m.promoteLocked(best, fmt.Sprintf("faster path (%s vs %s)",
		bestRTT.Round(time.Microsecond), curRTT.Round(time.Microsecond)))
}

func (m *Manager) promoteLocked(next *pathEntry, reason string) {
	prev := m.primary
	if prev != nil && prev != next && prev.session != nil && prev.session.IsAlive() {
		prev.state = "standby"
	}
	m.challenger = nil
	m.primary = next
	next.state = "primary"

	// Signal any waiters that a healthy primary session is ready.
	select {
	case <-m.readyCh:
	default:
		close(m.readyCh)
	}

	m.log.Info("primary path",
		"proto", next.cand.Transport,
		"addr", next.cand.Address,
		"rtt", next.effectiveRTT().Round(time.Microsecond),
		"reason", reason)
}
