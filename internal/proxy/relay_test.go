package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	deadline := time.Now().Add(30 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	return a, b
}

func TestCopyFromConn(t *testing.T) {
	a, b := tcpPair(t)
	payload := bytes.Repeat([]byte("test"), 32769)
	go func() {
		defer a.(*net.TCPConn).CloseWrite()
		_, _ = a.Write(payload)
	}()
	var out bytes.Buffer
	n, err := copyFromConn(&out, b)
	if err != nil || n != int64(len(payload)) || !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("copied %d bytes: %v", n, err)
	}
}

// Stop each transfer without closing the benchmark's TCP pair.
type relaySink struct{ remaining int }

var errTransferDone = errors.New("transfer complete")

func (w *relaySink) Write(p []byte) (int, error) {
	w.remaining -= len(p)
	if w.remaining == 0 {
		return len(p), errTransferDone
	}
	return len(p), nil
}

func BenchmarkTCPRelayBuffer(b *testing.B) {
	a, c := tcpPair(b)
	payload := make([]byte, 4096)
	dst := new(relaySink)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		dst.remaining = len(payload)
		if _, err := a.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := copyFromConn(dst, c); !errors.Is(err, errTransferDone) {
			b.Fatal(err)
		}
	}
}

func TestCopyFromConnReadDeadline(t *testing.T) {
	_, c := tcpPair(t)
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := copyFromConn(io.Discard, c); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
}
