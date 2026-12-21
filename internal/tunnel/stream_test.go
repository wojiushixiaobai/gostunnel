package tunnel

import (
	"bytes"
	"io"
	"testing"
	"time"

	"gostunnel/internal/protocol"
)

func TestStreamCloseWrite(t *testing.T) {
	s := &Session{dataCh: make(chan protocol.Frame, 4), doneCh: make(chan struct{})}
	st := newStream(1, s)
	if _, err := st.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := st.Write([]byte("late")); n != 0 || err != ErrStreamClosed {
		t.Fatalf("write after FIN = %d, %v", n, err)
	}
	if len(s.dataCh) != 2 || (<-s.dataCh).Type != protocol.FrameTCPData || (<-s.dataCh).Type != protocol.FrameTCPClose {
		t.Fatal("expected DATA followed by a single FIN")
	}
	st.pushData([]byte("reply"))
	st.markRemoteEOF()
	if b, err := io.ReadAll(st); err != nil || string(b) != "reply" {
		t.Fatalf("read after FIN = %q, %v", b, err)
	}
}

func TestFailedFINIsNotMarkedSent(t *testing.T) {
	s := &Session{dataCh: make(chan protocol.Frame), doneCh: make(chan struct{})}
	close(s.doneCh)
	st := newStream(1, s)
	for range 2 {
		if err := st.CloseWrite(); err != ErrSessionClosed {
			t.Fatalf("CloseWrite = %v", err)
		}
	}
}

func TestStalledStreamReset(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the stream timeout")
	}
	s := &Session{ctrlCh: make(chan protocol.Frame, 1), doneCh: make(chan struct{}), streams: make(map[uint32]*Stream)}
	st := newStream(1, s)
	s.streams[1] = st
	start := time.Now()
	for range streamRecvBufCount + 1 {
		st.pushData([]byte("x"))
	}
	select {
	case f := <-s.ctrlCh:
		if f.Type != protocol.FrameTCPReset || f.StreamID != 1 || s.StreamCount() != 0 || !s.IsAlive() {
			t.Fatalf("unexpected reset: %+v", f)
		}
		if time.Since(start) < streamPushTimeout {
			t.Fatal("premature reset")
		}
	case <-time.After(streamPushTimeout + 2*time.Second):
		t.Fatal("stalled stream was not reset")
	}
}

func TestCloseAfterLocalFIN(t *testing.T) {
	for _, peerFIN := range []bool{false, true} {
		s := &Session{dataCh: make(chan protocol.Frame, 4), doneCh: make(chan struct{})}
		st := newStream(1, s)
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if f := <-s.dataCh; f.Type != protocol.FrameTCPClose {
			t.Fatal(f)
		}
		if peerFIN {
			st.markRemoteEOF()
		}
		st.Close()
		st.Close()
		if !peerFIN {
			select {
			case f := <-s.dataCh:
				if f.Type != protocol.FrameTCPReset || f.StreamID != 1 {
					t.Fatal(f)
				}
			default:
				t.Fatal("missing reset after unilateral FIN")
			}
		}
		if len(s.dataCh) != 0 {
			t.Fatal("unexpected extra frame")
		}
	}
}

func TestReceiveCapacityAfterRecovery(t *testing.T) {
	s := &Session{ctrlCh: make(chan protocol.Frame, 1), doneCh: make(chan struct{})}
	st := newStream(1, s)
	defer st.abort(ErrSessionClosed)
	var buf [1]byte
	for round := range 2 {
		for i := range maxRecvSlots {
			st.pushData([]byte{byte(i)})
		}
		if st.recv.depth() != maxRecvSlots {
			t.Fatalf("round %d: queued %d frames", round, st.recv.depth())
		}
		for i := range maxRecvSlots {
			if n, err := st.Read(buf[:]); n != 1 || err != nil || buf[0] != byte(i) {
				t.Fatalf("round %d frame %d: %v %v", round, i, buf, err)
			}
		}
	}
}

func TestReceiveQueueWrapAndShrink(t *testing.T) {
	st := newStream(1, nil)
	if st.recv.slots != nil {
		t.Fatal("idle stream allocated receive slots")
	}
	for i := range initialRecvSlots {
		st.pushData([]byte{byte(i)})
	}
	var buf [1]byte
	for i := range 10 {
		if _, err := st.Read(buf[:]); err != nil || buf[0] != byte(i) {
			t.Fatalf("frame %d: %v %v", i, buf, err)
		}
	}
	// Wrap the tail around the old head, then grow while the FIFO is split.
	for i := initialRecvSlots; i < 40; i++ {
		st.pushData([]byte{byte(i)})
	}
	st.markRemoteEOF()
	var out bytes.Buffer
	n, err := st.WriteTo(&out)
	if err != nil || n != 30 {
		t.Fatalf("WriteTo: %d %v", n, err)
	}
	for i, v := range out.Bytes() {
		if v != byte(i+10) {
			t.Fatalf("out of order at %d: %d", i, v)
		}
	}
	if cap(st.recv.slots) > initialRecvSlots {
		t.Fatal("expanded queue retained after draining")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestStreamWriteToPartialReadAndShortWrite(t *testing.T) {
	st := newStream(1, nil)
	st.pushData([]byte("abcd"))
	st.pushData([]byte("ef"))
	st.markRemoteEOF()
	var buf [1]byte
	if _, err := st.Read(buf[:]); err != nil || buf[0] != 'a' {
		t.Fatal("partial read failed")
	}
	if n, err := st.WriteTo(shortWriter{}); n != 2 || err != io.ErrShortWrite {
		t.Fatalf("short write: %d %v", n, err)
	}
	var out bytes.Buffer
	if n, err := st.WriteTo(&out); n != 3 || err != nil || out.String() != "def" {
		t.Fatalf("resume: %d %v %q", n, err, out.String())
	}
}

func TestStreamWriteToReset(t *testing.T) {
	st := newStream(1, &Session{})
	done := make(chan error, 1)
	go func() { _, err := st.WriteTo(io.Discard); done <- err }()
	st.abort(ErrStreamReset)
	select {
	case err := <-done:
		if err != ErrStreamReset {
			t.Fatalf("reset: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reset did not wake reader")
	}
}
