package tunnel

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gostunnel/internal/protocol"
)

var (
	ErrSessionClosed = errors.New("tunnel: session closed")
)

// SessionOptions configures a multiplexed tunnel Session.
type SessionOptions struct {
	HeartbeatInterval time.Duration // If > 0, actively sends PING heartbeats
	HeartbeatTimeout  time.Duration // Read/heartbeat timeout before declaring session dead
	Logger            *slog.Logger
	OnTCPOpen         func(service string, stream *Stream)
	OnUDPData         func(sess *Session, sessionID uint32, payload []byte)
	OnRTT             func(sess *Session, rtt time.Duration)
	OnClose           func(err error)
}

// Session multiplexes TCP streams, UDP datagrams, and heartbeats over a single TLS net.Conn.
type Session struct {
	conn net.Conn
	opts SessionOptions
	log  *slog.Logger

	writer protocol.FrameWriter // owned by writeLoop
	ctrlCh chan protocol.Frame
	dataCh chan protocol.Frame
	udpCh  chan protocol.Frame
	doneCh chan struct{}

	streamsMu sync.RWMutex
	streams   map[uint32]*Stream
	nextID    uint32 // protected by streamsMu
	udpDrops  atomic.Uint64

	rttNano      atomic.Int64
	lastRecvNano atomic.Int64

	closeOnce sync.Once
}

// NewSession starts a new multiplexed tunnel session over conn.
func NewSession(conn net.Conn, opts SessionOptions) *Session {
	if opts.HeartbeatTimeout <= 0 {
		opts.HeartbeatTimeout = 30 * time.Second
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}

	s := &Session{
		conn:    conn,
		opts:    opts,
		log:     log,
		ctrlCh:  make(chan protocol.Frame, 128),
		dataCh:  make(chan protocol.Frame, 512),
		doneCh:  make(chan struct{}),
		streams: make(map[uint32]*Stream),
	}
	s.lastRecvNano.Store(time.Now().UnixNano())

	if opts.OnUDPData != nil {
		s.udpCh = make(chan protocol.Frame, 64)
		go s.udpLoop()
	}
	go s.writeLoop()
	go s.readLoop()
	if opts.HeartbeatInterval > 0 {
		go s.heartbeatLoop()
	}

	return s
}

// RemoteAddr returns the remote address of the underlying connection.
func (s *Session) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// LocalAddr returns the local address of the underlying connection.
func (s *Session) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

// RTT returns the current smoothed round-trip time (0 if not yet measured).
func (s *Session) RTT() time.Duration {
	return time.Duration(s.rttNano.Load())
}

// IsAlive reports whether the session is still open.
func (s *Session) IsAlive() bool {
	select {
	case <-s.doneCh:
		return false
	default:
		return true
	}
}

// Done returns a channel that is closed when the session terminates.
func (s *Session) Done() <-chan struct{} {
	return s.doneCh
}

// UDPDrops counts datagrams dropped by this session's full receive queue.
func (s *Session) UDPDrops() uint64 { return s.udpDrops.Load() }

// StreamCount returns the number of currently active multiplexed TCP streams.
func (s *Session) StreamCount() int {
	s.streamsMu.RLock()
	defer s.streamsMu.RUnlock()
	return len(s.streams)
}

// OpenStream opens a new multiplexed TCP stream for the named service (0-RTT).
func (s *Session) OpenStream(service string) (*Stream, error) {
	s.streamsMu.Lock()
	if !s.IsAlive() {
		s.streamsMu.Unlock()
		return nil, ErrSessionClosed
	}
	for {
		s.nextID++
		if s.nextID != 0 && s.streams[s.nextID] == nil {
			break
		}
	}
	id := s.nextID
	st := newStream(id, s)
	s.streams[id] = st
	s.streamsMu.Unlock()

	if err := s.sendData(protocol.Frame{
		Type:     protocol.FrameTCPOpen,
		StreamID: id,
		Payload:  []byte(service),
	}); err != nil {
		s.removeStream(st)
		return nil, err
	}
	return st, nil
}

// SendUDPRequest encodes the service and data into a single owned queue entry.
func (s *Session) SendUDPRequest(sessionID uint32, route protocol.UDPRoute, service string, data []byte) error {
	if !s.IsAlive() {
		return ErrSessionClosed
	}
	payload, err := protocol.EncodeUDPPayload(route, service, data)
	if err != nil {
		return err
	}
	return s.sendData(protocol.Frame{Type: protocol.FrameUDPData, StreamID: sessionID, Payload: payload})
}

// SendUDP sends an encapsulated UDP datagram over this session.
func (s *Session) SendUDP(sessionID uint32, payload []byte) error {
	if !s.IsAlive() {
		return ErrSessionClosed
	}
	buf := make([]byte, len(payload))
	copy(buf, payload)
	return s.sendData(protocol.Frame{
		Type:     protocol.FrameUDPData,
		StreamID: sessionID,
		Payload:  buf,
	})
}

// Close gracefully terminates the session and all active streams.
func (s *Session) Close() error {
	return s.closeWithErr(nil)
}

func (s *Session) closeWithErr(err error) error {
	s.closeOnce.Do(func() {
		close(s.doneCh)
		s.drainData()
		_ = s.conn.Close()

		s.streamsMu.Lock()
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*Stream)
		s.streamsMu.Unlock()

		abortErr := err
		if abortErr == nil {
			abortErr = ErrSessionClosed
		}
		for _, st := range streams {
			st.abort(abortErr)
		}

		if s.opts.OnClose != nil {
			s.opts.OnClose(err)
		}
	})
	return nil
}

func (s *Session) sendCtrl(f protocol.Frame) error {
	select {
	case s.ctrlCh <- f:
		return nil
	case <-s.doneCh:
		return ErrSessionClosed
	}
}

func (s *Session) sendData(f protocol.Frame) error {
	select {
	case s.dataCh <- f:
		return s.afterEnqueue()
	case <-s.doneCh:
		return ErrSessionClosed
	}
}

// The queue and doneCh can both be ready. If shutdown won the race, its
// first drain may already have finished before this frame entered the queue.
func (s *Session) afterEnqueue() error {
	if s.IsAlive() {
		return nil
	}
	s.drainData()
	return ErrSessionClosed
}

// Drain only after doneCh closes. Each frame is taken by exactly one consumer,
// either the writer or a drain racing with it.
func (s *Session) drainData() {
	for {
		select {
		case f := <-s.dataCh:
			releaseTCPChunk(f)
		default:
			return
		}
	}
}

func (s *Session) removeStream(st *Stream) {
	s.streamsMu.Lock()
	if s.streams[st.id] == st {
		delete(s.streams, st.id)
	}
	s.streamsMu.Unlock()
}

func (s *Session) getStream(id uint32) *Stream {
	s.streamsMu.RLock()
	st := s.streams[id]
	s.streamsMu.RUnlock()
	return st
}

func (s *Session) writeLoop() {
	for {
		// Prioritize control frames (PING/PONG/RESET) over bulk data
		// so heartbeats are never delayed by congestion.
		select {
		case f := <-s.ctrlCh:
			if err := s.writeFrame(f); err != nil {
				_ = s.closeWithErr(err)
				return
			}
			continue
		default:
		}

		select {
		case f := <-s.ctrlCh:
			if err := s.writeFrame(f); err != nil {
				_ = s.closeWithErr(err)
				return
			}
		case f := <-s.dataCh:
			if err := s.writeFrame(f); err != nil {
				_ = s.closeWithErr(err)
				return
			}
		case <-s.doneCh:
			return
		}
	}
}

func (s *Session) writeFrame(f protocol.Frame) error {
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.opts.HeartbeatTimeout))
	err := s.writer.WriteFrame(s.conn, f)
	releaseTCPChunk(f)
	return err
}

// Run UDP callbacks serially so a backend dial or write does not stall TCP
// and heartbeat dispatch. Excess UDP datagrams are dropped when the queue is full.
func (s *Session) udpLoop() {
	for {
		select {
		case <-s.doneCh:
			return
		case f := <-s.udpCh:
			if !s.IsAlive() {
				return
			}
			s.opts.OnUDPData(s, f.StreamID, f.Payload)
		}
	}
}

func (s *Session) readLoop() {
	var fr protocol.FrameReader
	br := bufio.NewReaderSize(s.conn, 64*1024)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.opts.HeartbeatTimeout))
		f, err := fr.ReadFrame(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && s.IsAlive() {
				s.log.Debug("session read error", "remote", s.conn.RemoteAddr(), "err", err)
			}
			_ = s.closeWithErr(err)
			return
		}

		s.lastRecvNano.Store(time.Now().UnixNano())

		switch f.Type {
		case protocol.FramePing:
			_ = s.sendCtrl(protocol.Frame{
				Type:    protocol.FramePong,
				Payload: f.Payload,
			})

		case protocol.FramePong:
			if ts, err := protocol.DecodeTimestamp(f.Payload); err == nil {
				rtt := time.Since(time.Unix(0, ts))
				if rtt > 0 {
					s.updateRTT(rtt)
				}
			}

		case protocol.FrameTCPOpen:
			s.streamsMu.Lock()
			if !s.IsAlive() {
				s.streamsMu.Unlock()
				return
			}
			// A RESET for a duplicate OPEN would also kill the original stream.
			if f.StreamID == 0 || s.streams[f.StreamID] != nil {
				s.streamsMu.Unlock()
				continue
			}
			st := newStream(f.StreamID, s)
			s.streams[f.StreamID] = st
			s.streamsMu.Unlock()
			if s.opts.OnTCPOpen != nil {
				go s.opts.OnTCPOpen(string(f.Payload), st)
			} else {
				_ = st.Close()
			}

		case protocol.FrameTCPData:
			if st := s.getStream(f.StreamID); st != nil {
				st.pushData(f.Payload)
			}

		case protocol.FrameTCPClose:
			if st := s.getStream(f.StreamID); st != nil {
				st.markRemoteEOF()
			}

		case protocol.FrameTCPReset:
			if st := s.getStream(f.StreamID); st != nil {
				st.abort(ErrStreamReset)
			}

		case protocol.FrameUDPData:
			if s.udpCh != nil {
				select {
				case s.udpCh <- f:
				case <-s.doneCh:
					return
				default:
					drops := s.udpDrops.Add(1)
					if drops == 1 || drops%1024 == 0 {
						s.log.Warn("UDP receive queue full", "dropped_total", drops)
					}
				}
			}

		case protocol.FrameGoAway:
			_ = s.closeWithErr(nil)
			return
		}
	}
}

func (s *Session) heartbeatLoop() {
	// Send an immediate ping to measure initial RTT as soon as the tunnel is up.
	s.sendPing()

	ticker := time.NewTicker(s.opts.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			lastRecv := time.Unix(0, s.lastRecvNano.Load())
			if time.Since(lastRecv) > s.opts.HeartbeatTimeout {
				s.log.Warn("heartbeat timeout, closing tunnel session",
					"remote", s.conn.RemoteAddr(),
					"since_last_recv", time.Since(lastRecv).Round(time.Millisecond))
				_ = s.closeWithErr(errors.New("heartbeat timeout"))
				return
			}
			s.sendPing()
		case <-s.doneCh:
			return
		}
	}
}

func (s *Session) sendPing() {
	_ = s.sendCtrl(protocol.Frame{
		Type:    protocol.FramePing,
		Payload: protocol.EncodeTimestamp(time.Now().UnixNano()),
	})
}

func (s *Session) updateRTT(sample time.Duration) {
	for {
		old := s.rttNano.Load()
		var next int64
		if old == 0 {
			next = int64(sample)
		} else {
			// EWMA: 70% previous + 30% new sample
			next = (old*7 + int64(sample)*3) / 10
		}
		if s.rttNano.CompareAndSwap(old, next) {
			if s.opts.OnRTT != nil {
				s.opts.OnRTT(s, time.Duration(next))
			}
			return
		}
	}
}
