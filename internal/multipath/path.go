package multipath

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"gostunnel/internal/crypto"
	"gostunnel/internal/tunnel"
)

func (m *Manager) runPath(ctx context.Context, entry *pathEntry) {
	defer m.wg.Done()

	backoff := m.cfg.ReconnectMin.Duration()
	maxBackoff := m.cfg.ReconnectMax.Duration()

	for {
		if ctx.Err() != nil {
			return
		}

		sess, dialRTT, err := m.dialCandidate(ctx, entry.cand)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			entry.state = "reconnecting"
			entry.lastErr = err.Error()
			m.mu.Unlock()

			m.log.Warn("dial failed",
				"proto", entry.cand.Transport,
				"addr", entry.cand.Address,
				"retry_in", backoff.Round(time.Millisecond),
				"err", err)
			m.triggerRefresh()

			sleepDur := jitterDuration(backoff)
			select {
			case <-time.After(sleepDur):
			case <-ctx.Done():
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		// Connected successfully: reset backoff.
		backoff = m.cfg.ReconnectMin.Duration()

		m.mu.Lock()
		if m.closed || ctx.Err() != nil {
			m.mu.Unlock()
			_ = sess.Close()
			return
		}
		entry.session = sess
		entry.initialRTT = dialRTT
		entry.lastErr = ""
		entry.state = "standby"

		m.reevaluateLocked(nil)
		m.mu.Unlock()

		m.log.Info("path connected",
			"proto", entry.cand.Transport,
			"addr", entry.cand.Address,
			"rtt", dialRTT.Round(time.Microsecond))

		// Wait until the session dies or context is cancelled.
		select {
		case <-sess.Done():
		case <-ctx.Done():
			_ = sess.Close()
			return
		}

		m.mu.Lock()
		if entry.session == sess {
			entry.session = nil
			entry.state = "reconnecting"
		}
		if m.primary == entry {
			m.primary = nil
		}
		m.reevaluateLocked(nil)
		m.mu.Unlock()

		m.log.Warn("path disconnected",
			"proto", entry.cand.Transport,
			"addr", entry.cand.Address)
		m.triggerRefresh()

		sleepDur := jitterDuration(backoff)
		select {
		case <-time.After(sleepDur):
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) dialCandidate(ctx context.Context, cand Candidate) (*tunnel.Session, time.Duration, error) {
	tlsCfg, err := crypto.BuildClientTLSConfig(m.cfg.TLS, cand.ServerName)
	if err != nil {
		return nil, 0, err
	}

	var (
		tunnelConn net.Conn
		start      = time.Now()
	)

	if cand.Transport == "udp" {
		dialCtx, cancel := context.WithTimeout(ctx, m.cfg.DialTimeout.Duration())
		defer cancel()
		tunnelConn, err = tunnel.DialQUIC(dialCtx, cand.Network, cand.Address, tlsCfg, m.cfg.HeartbeatTimeout.Duration())
		if err != nil {
			return nil, 0, err
		}
	} else {
		dialer := &net.Dialer{
			Timeout:   m.cfg.DialTimeout.Duration(),
			KeepAlive: 15 * time.Second,
		}
		rawConn, err := dialer.DialContext(ctx, cand.Network, cand.Address)
		if err != nil {
			return nil, 0, err
		}
		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(true)
		}

		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, hsCancel := context.WithTimeout(ctx, m.cfg.DialTimeout.Duration())
		defer hsCancel()
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = rawConn.Close()
			return nil, 0, fmt.Errorf("tls handshake: %w", err)
		}
		tunnelConn = tlsConn
	}
	dialRTT := time.Since(start)

	sess := tunnel.NewSession(tunnelConn, tunnel.SessionOptions{
		HeartbeatInterval: m.cfg.HeartbeatInterval.Duration(),
		HeartbeatTimeout:  m.cfg.HeartbeatTimeout.Duration(),
		Logger:            m.log.With("proto", cand.Transport, "addr", cand.Address),
		OnUDPData: func(_ *tunnel.Session, sessionID uint32, payload []byte) {
			if m.onUDPData != nil {
				m.onUDPData(sessionID, payload)
			}
		},
		OnRTT: func(source *tunnel.Session, _ time.Duration) {
			m.mu.Lock()
			m.reevaluateLocked(source)
			m.mu.Unlock()
		},
	})

	return sess, dialRTT, nil
}

func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// ±20% jitter
	factor := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(d) * factor)
}
