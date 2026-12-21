package tunnel

import (
	"net"
	"testing"
	"time"

	"gostunnel/internal/protocol"
)

// Isolate enqueueing and serialization from network and encryption costs.
type discardConn struct{ net.Conn }

func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkOutbound(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
		udp  bool
	}{
		{"TCP32K", 32768, false}, {"UDP1400", 1400, true}, {"UDP64", 64, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := &Session{conn: discardConn{}, dataCh: make(chan protocol.Frame, 1), doneCh: make(chan struct{})}
			st := newStream(1, s)
			payload := make([]byte, tc.size)
			b.ReportAllocs()
			b.SetBytes(int64(tc.size))
			for b.Loop() {
				if tc.udp {
					if err := s.SendUDPRequest(1, protocol.UDPRoute{}, "dns", payload); err != nil {
						b.Fatal(err)
					}
				} else if _, err := st.Write(payload); err != nil {
					b.Fatal(err)
				}
				if err := s.writeFrame(<-s.dataCh); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
