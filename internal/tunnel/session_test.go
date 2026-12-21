package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"gostunnel/internal/protocol"
)

func TestDispatchDuringBackpressure(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	release := make(chan struct{})
	started := make(chan struct{})
	got := make(chan byte, 2)
	s := NewSession(a, SessionOptions{OnUDPData: func(_ *Session, _ uint32, data []byte) {
		if data[0] == 1 {
			close(started)
			<-release
		}
		if data[0] <= 2 {
			got <- data[0]
		}
	}})
	defer s.Close()
	defer close(release)
	b.SetDeadline(time.Now().Add(3 * time.Second))
	write := func(typ protocol.FrameType, id uint32, data []byte) {
		t.Helper()
		if err := protocol.WriteFrame(b, protocol.Frame{Type: typ, StreamID: id, Payload: data}); err != nil {
			t.Fatal(err)
		}
	}
	open := func() *Stream {
		t.Helper()
		st, err := s.OpenStream("test")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadFrame(b); err != nil {
			t.Fatal(err)
		}
		return st
	}
	slow, fast := open(), open()
	write(protocol.FrameUDPData, 1, []byte{1})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("UDP handler did not start")
	}
	write(protocol.FrameUDPData, 1, []byte{2})
	// The first callback is still blocked. Fill the queue and drop exactly two.
	for range cap(s.udpCh) + 1 {
		write(protocol.FrameUDPData, 1, []byte{3})
	}
	want := make([]byte, streamRecvBufCount+32)
	for i := range want {
		want[i] = byte(i)
		write(protocol.FrameTCPData, slow.ID(), want[i:i+1])
	}
	write(protocol.FrameTCPClose, slow.ID(), nil)
	write(protocol.FrameTCPData, fast.ID(), []byte("ok"))
	write(protocol.FrameTCPClose, fast.ID(), nil)
	write(protocol.FramePing, 0, protocol.EncodeTimestamp(123))
	if f, err := protocol.ReadFrame(b); err != nil || f.Type != protocol.FramePong {
		t.Fatalf("heartbeat blocked: %v %v", f, err)
	}
	for _, tc := range []struct {
		st   *Stream
		want []byte
	}{{fast, []byte("ok")}, {slow, want}} {
		timeout := time.AfterFunc(2*time.Second, func() { s.Close() })
		data, err := io.ReadAll(tc.st)
		timeout.Stop()
		if err != nil || !bytes.Equal(data, tc.want) {
			t.Fatalf("stream %d: read %d bytes, want %d, err %v", tc.st.ID(), len(data), len(tc.want), err)
		}
	}
	if n := s.UDPDrops(); n != 2 {
		t.Fatalf("UDP drops = %d, want 2", n)
	}
	release <- struct{}{}
	for _, v := range []byte{1, 2} {
		select {
		case n := <-got:
			if n != v {
				t.Fatalf("UDP order: got %d want %d", n, v)
			}
		case <-time.After(time.Second):
			t.Fatal("missing UDP response")
		}
	}
}

func TestQueuedPayloadOwnership(t *testing.T) {
	s := &Session{dataCh: make(chan protocol.Frame, 2), doneCh: make(chan struct{})}
	buf := []byte("query")
	if err := s.SendUDPRequest(1, protocol.UDPRoute{}, "dns", buf); err != nil {
		t.Fatal(err)
	}
	if err := s.SendUDP(1, buf); err != nil {
		t.Fatal(err)
	}
	clear(buf)
	_, service, data, err := protocol.DecodeUDPPayload((<-s.dataCh).Payload)
	if err != nil || service != "dns" || string(data) != "query" {
		t.Fatalf("request: %s %q %v", service, data, err)
	}
	if reply := (<-s.dataCh).Payload; string(reply) != "query" {
		t.Fatalf("reply: %q", reply)
	}
}

func TestOverflowResetsOnlySlowStream(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := NewSession(a, SessionOptions{})
	defer s.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	open := func() *Stream {
		t.Helper()
		st, err := s.OpenStream("svc")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadFrame(b); err != nil {
			t.Fatal(err)
		}
		return st
	}
	slow, fast := open(), open()
	write := func(f protocol.Frame) {
		t.Helper()
		if err := protocol.WriteFrame(b, f); err != nil {
			t.Fatal(err)
		}
	}
	for range streamRecvBufCount + streamOverflowCount + 2 {
		write(protocol.Frame{Type: protocol.FrameTCPData, StreamID: slow.ID(), Payload: []byte("x")})
	}
	write(protocol.Frame{Type: protocol.FrameTCPData, StreamID: fast.ID(), Payload: []byte("ok")})
	write(protocol.Frame{Type: protocol.FramePing, Payload: protocol.EncodeTimestamp(1)})
	var reset, pong bool
	for range 2 {
		f, err := protocol.ReadFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type == protocol.FrameTCPReset && f.StreamID == slow.ID() {
			reset = true
		}
		if f.Type == protocol.FramePong {
			pong = true
		}
	}
	if !reset || !pong || !s.IsAlive() || s.StreamCount() != 1 {
		t.Fatalf("reset=%v pong=%v active=%d", reset, pong, s.StreamCount())
	}
	if fast.recv.depth() != 1 {
		t.Fatal("fast stream data missing before pong")
	}
	var buf [2]byte
	if n, err := fast.Read(buf[:]); n != 2 || err != nil || string(buf[:]) != "ok" {
		t.Fatalf("fast stream: %q %v", buf, err)
	}
}

func TestStreamIDWrapAndDuplicateOpen(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := NewSession(a, SessionOptions{})
	defer s.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	first, err := s.OpenStream("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.ReadFrame(b); err != nil {
		t.Fatal(err)
	}
	s.nextID = ^uint32(0)
	second, err := s.OpenStream("b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.ReadFrame(b); err != nil {
		t.Fatal(err)
	}
	if second.ID() == 0 || second.ID() == first.ID() {
		t.Fatal("reused active or reserved ID")
	}
	s.removeStream(newStream(second.ID(), s))
	for _, f := range []protocol.Frame{{Type: protocol.FrameTCPOpen, StreamID: first.ID()}, {Type: protocol.FramePing}} {
		if err := protocol.WriteFrame(b, f); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := protocol.ReadFrame(b); err != nil || f.Type != protocol.FramePong {
		t.Fatalf("unexpected response %v %v", f, err)
	}
	if s.getStream(first.ID()) != first || s.getStream(second.ID()) != second {
		t.Fatal("active stream replaced or deleted")
	}
}

func TestTCPChunkOwnership(t *testing.T) {
	s := &Session{dataCh: make(chan protocol.Frame, 3), doneCh: make(chan struct{})}
	st := newStream(1, s)
	data := make([]byte, 2*maxChunkSize+7)
	for i := range data {
		data[i] = byte(i/maxChunkSize + 1)
	}
	if n, err := st.Write(data); err != nil || n != len(data) {
		t.Fatalf("write: %d %v", n, err)
	}
	clear(data)
	for i, size := range []int{maxChunkSize, maxChunkSize, 7} {
		f := <-s.dataCh
		if !bytes.Equal(f.Payload, bytes.Repeat([]byte{byte(i + 1)}, size)) {
			t.Fatalf("chunk %d changed before transmission", i)
		}
		releaseTCPChunk(f)
	}
}

func TestTCPQueueShutdown(t *testing.T) {
	for _, reset := range []bool{false, true} {
		a, b := net.Pipe()
		s := &Session{conn: a, dataCh: make(chan protocol.Frame, 1), doneCh: make(chan struct{}), streams: make(map[uint32]*Stream)}
		st := newStream(1, s)
		s.streams[st.ID()] = st
		data := make([]byte, maxChunkSize)
		if _, err := st.Write(data); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := st.Write(data); done <- err }()
		if reset {
			st.abort(ErrStreamReset)
		} else {
			s.Close()
		}
		select {
		case err := <-done:
			if err != ErrSessionClosed && err != ErrStreamClosed {
				t.Fatalf("blocked writer: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("stuck writer")
		}
		s.Close()
		b.Close()
		if len(s.dataCh) != 0 {
			t.Fatal("session retained queued data")
		}
		if err := s.sendData(protocol.Frame{}); err != ErrSessionClosed {
			t.Fatalf("enqueue after shutdown: %v", err)
		}
	}
}

func TestTCPWriteFailureDrainsQueue(t *testing.T) {
	a, b := net.Pipe()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Session{conn: a, dataCh: make(chan protocol.Frame, 2), doneCh: make(chan struct{})}
	st := newStream(1, s)
	if _, err := st.Write(make([]byte, 2*maxChunkSize)); err != nil {
		t.Fatal(err)
	}
	s.writeLoop()
	if s.IsAlive() || len(s.dataCh) != 0 {
		t.Fatal("failed write left queued chunks")
	}
}
