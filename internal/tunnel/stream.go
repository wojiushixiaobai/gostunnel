package tunnel

import (
	"errors"
	"io"
	"sync"
	"time"

	"gostunnel/internal/protocol"
)

const (
	maxChunkSize        = 32 * 1024
	streamRecvBufCount  = 256
	streamOverflowCount = 64
	streamPushTimeout   = 4 * time.Second
)

var (
	errBackpressure = errors.New("tunnel: stream receive queue saturated")
	ErrStreamClosed = errors.New("tunnel: stream closed")
	ErrStreamReset  = errors.New("tunnel: stream reset by peer")
)

// Stream is a bidirectional multiplexed byte stream carried over a Session.
type Stream struct {
	id      uint32
	session *Session

	recv     receiveQueue
	pressure chan struct{}
	watching bool // owned by the session reader
	closeCh  chan struct{}

	readMu  sync.Mutex
	readBuf []byte

	closeOnce sync.Once
	writeMu   sync.Mutex
	finSent   bool
	remoteErr error
}

func newStream(id uint32, s *Session) *Stream {
	st := &Stream{
		id:       id,
		session:  s,
		pressure: make(chan struct{}, 1),
		closeCh:  make(chan struct{}),
	}
	st.recv.ready.L = &st.recv.mu
	return st
}

// ID returns the stream identifier.
func (st *Stream) ID() uint32 {
	return st.id
}

// Done signals full closure or reset. A peer FIN leaves writes open.
func (st *Stream) Done() <-chan struct{} { return st.closeCh }

// nextData returns a frame or the unread tail from a previous partial read.
// The caller holds readMu, including while consuming the returned slice.
func (st *Stream) nextData() ([]byte, error) {
	if len(st.readBuf) > 0 {
		data := st.readBuf
		st.readBuf = nil
		return data, nil
	}
	data, depth, err := st.recv.pop()
	if depth >= streamRecvBufCount {
		st.notifyProgress()
	}
	return data, err
}

// Read implements io.Reader.
func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.readMu.Lock()
	defer st.readMu.Unlock()
	data, err := st.nextData()
	if err != nil {
		return 0, err
	}
	n := copy(p, data)
	if n < len(data) {
		st.readBuf = data[n:]
	}
	return n, nil
}

// WriteTo forwards the frame's owned payload directly, without a relay buffer.
func (st *Stream) WriteTo(w io.Writer) (int64, error) {
	st.readMu.Lock()
	defer st.readMu.Unlock()
	var total int64
	for {
		data, err := st.nextData()
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return total, io.ErrShortWrite
		}
		total += int64(n)
		if n < len(data) {
			st.readBuf = data[n:]
			if err == nil {
				err = io.ErrShortWrite
			}
		}
		if err != nil {
			return total, err
		}
	}
}

// Only full-size outbound TCP chunks use the pool. Small writes keep their
// exact size so a queue of short messages cannot pin 32 KiB per message.
var tcpChunkPool = sync.Pool{New: func() any { return new([maxChunkSize]byte) }}

func releaseTCPChunk(f protocol.Frame) {
	if f.Type == protocol.FrameTCPData && len(f.Payload) == maxChunkSize {
		tcpChunkPool.Put((*[maxChunkSize]byte)(f.Payload))
	}
}

// send takes ownership of f. Once enqueued, only the writer or the
// shutdown drain may return its payload to the pool.
func (st *Stream) send(f protocol.Frame) error {
	select {
	case <-st.closeCh:
		releaseTCPChunk(f)
		return ErrStreamClosed
	case <-st.session.Done():
		releaseTCPChunk(f)
		return ErrSessionClosed
	case st.session.dataCh <- f:
		return st.session.afterEnqueue()
	}
}

// Write implements io.Writer, chunking large buffers into protocol frames.
func (st *Stream) Write(p []byte) (int, error) {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.finSent {
		return 0, ErrStreamClosed
	}
	total := 0
	for len(p) > 0 {
		select {
		case <-st.closeCh:
			return total, ErrStreamClosed
		default:
		}

		chunkLen := min(len(p), maxChunkSize)
		// The caller may reuse p as soon as Write returns.
		f := protocol.Frame{Type: protocol.FrameTCPData, StreamID: st.id}
		if chunkLen == maxChunkSize {
			f.Payload = tcpChunkPool.Get().(*[maxChunkSize]byte)[:]
		} else {
			f.Payload = make([]byte, chunkLen)
		}
		copy(f.Payload, p[:chunkLen])
		if err := st.send(f); err != nil {
			return total, err
		}
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

// CloseWrite sends a graceful FIN to the remote side while still allowing reads.
// Serialize FIN with writes on the same data queue.
func (st *Stream) CloseWrite() error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()

	if st.finSent {
		return nil
	}
	select {
	case <-st.closeCh:
		return ErrStreamClosed
	default:
	}
	if err := st.send(protocol.Frame{
		Type:     protocol.FrameTCPClose,
		StreamID: st.id,
	}); err != nil {
		return err
	}
	st.finSent = true
	return nil
}

// Close closes the stream locally and notifies the peer if not already gracefully closed.
func (st *Stream) Close() error {
	var reset bool
	st.closeOnce.Do(func() {
		close(st.closeCh)
		peerFIN := st.recv.finish(ErrStreamClosed)
		st.writeMu.Lock()
		reset = !st.finSent || !peerFIN
		st.writeMu.Unlock()
		st.session.removeStream(st)
	})
	if reset {
		_ = st.session.sendData(protocol.Frame{Type: protocol.FrameTCPReset, StreamID: st.id})
	}
	return nil
}

// Use one FIFO so a recovered stream can use its full capacity again.
// A stalled consumer must never block the shared session reader.
func (st *Stream) pushData(data []byte) {
	if len(data) == 0 {
		return
	}
	switch st.recv.push(data) {
	case streamRecvBufCount + 1:
		if !st.watching {
			st.watching = true
			go st.watchPressure()
		}
		st.notifyProgress()
	case -1:
		st.abort(errBackpressure)
	}
}

// Coalesce notifications from the first frame over the threshold and from
// subsequent reads. Additional writes do not extend a stalled reader's timeout.
func (st *Stream) notifyProgress() {
	select {
	case st.pressure <- struct{}{}:
	default:
	}
}

func (st *Stream) watchPressure() {
	timer := time.NewTimer(streamPushTimeout)
	defer timer.Stop()
	var timeout <-chan time.Time
	for {
		select {
		case <-st.closeCh:
			if st.remoteErr == errBackpressure {
				_ = st.session.sendCtrl(protocol.Frame{Type: protocol.FrameTCPReset, StreamID: st.id})
			}
			return
		case <-st.pressure:
			timeout = nil
			if st.recv.depth() > streamRecvBufCount {
				timer.Reset(streamPushTimeout)
				timeout = timer.C
			}
		case <-timeout:
			if st.recv.depth() > streamRecvBufCount && len(st.pressure) == 0 {
				st.abort(errBackpressure)
			}
		}
	}
}

func (st *Stream) markRemoteEOF() {
	st.recv.finish(io.EOF)
}

func (st *Stream) abort(err error) {
	st.closeOnce.Do(func() {
		st.recv.finish(err)
		st.remoteErr = err // Published to readers by closing closeCh.
		st.session.removeStream(st)
		close(st.closeCh)
	})
}
