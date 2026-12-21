package proxy

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"gostunnel/internal/config"
	"gostunnel/internal/protocol"
	"gostunnel/internal/tunnel"
)

func TestRelaySessionClosedAfterPeerFIN(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := tunnel.NewSession(a, tunnel.SessionOptions{})
	defer s.Close()
	st, err := s.OpenStream("tcp")
	if err != nil {
		t.Fatal(err)
	}
	b.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := protocol.ReadFrame(b); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() { relayStream(conn, st); close(done) }()
	if err := protocol.WriteFrame(b, protocol.Frame{Type: protocol.FrameTCPClose, StreamID: st.ID()}); err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected FIN, got %v", err)
	}
	if _, err := c.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if f, err := protocol.ReadFrame(b); err != nil || string(f.Payload) != "reply" {
		t.Fatalf("reply after FIN: %v %v", f, err)
	}
	s.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay blocked after session close")
	}
}

func TestOneWayUDPActivity(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	const timeout = 300 * time.Millisecond
	table := newServerUDPTable(map[string]string{"a": pc.LocalAddr().String()}, time.Second, timeout, slog.Default())
	defer table.closeAll()
	payload, err := protocol.EncodeUDPPayload("a", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	socket := func() net.Conn { table.mu.Lock(); defer table.mu.Unlock(); return table.conns[1].conn }
	table.handlePacket(nil, 1, payload)
	first := socket()
	if first == nil {
		t.Fatal("no backend socket")
	}
	for range 6 {
		time.Sleep(timeout / 4)
		table.handlePacket(nil, 1, payload)
		if socket() != first {
			t.Fatal("active socket replaced")
		}
	}
	until := time.Now().Add(4 * timeout)
	for socket() != nil && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if socket() != nil {
		t.Fatal("idle socket not removed")
	}
}

func TestUDPWrapAndServiceBinding(t *testing.T) {
	c := NewClient(&config.ClientConfig{Servers: []config.ClientServerConfig{{Name: "test"}}}, nil)
	a := c.getOrCreateUDPEntry("a", nil, netip.MustParseAddrPort("127.0.0.1:1"))
	c.nextUDPID = ^uint32(0)
	b := c.getOrCreateUDPEntry("b", nil, netip.MustParseAddrPort("127.0.0.1:2"))
	if b.id == 0 || b.id == a.id || c.udpByID[a.id] != a || c.udpByID[b.id] != b {
		t.Fatal("UDP ID collision")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	table := newServerUDPTable(map[string]string{"a": addr, "b": addr}, time.Second, time.Second, slog.Default())
	defer table.closeAll()
	pc.SetReadDeadline(time.Now().Add(time.Second))
	for _, service := range []string{"a", "b", "a"} {
		p, err := protocol.EncodeUDPPayload(service, []byte(service))
		if err != nil {
			t.Fatal(err)
		}
		table.handlePacket(nil, a.id, p)
	}
	for range 2 {
		var buf [1]byte
		if _, _, err := pc.ReadFrom(buf[:]); err != nil || buf[0] != 'a' {
			t.Fatalf("wrong backend packet: %q %v", buf, err)
		}
	}
}

func TestUDPKeyIsolation(t *testing.T) {
	c := NewClient(&config.ClientConfig{Servers: []config.ClientServerConfig{{Name: "test"}}}, nil)
	addr := netip.MustParseAddrPort("[fe80::1%eth0]:1234")
	a := c.getOrCreateUDPEntry("a", nil, addr)
	if c.getOrCreateUDPEntry("a", nil, addr) != a {
		t.Fatal("same endpoint created another entry")
	}
	if c.getOrCreateUDPEntry("b", nil, addr) == a || c.getOrCreateUDPEntry("a", nil, netip.MustParseAddrPort("[fe80::1%eth1]:1234")) == a {
		t.Fatal("different service or IPv6 zone shared an entry")
	}
}

func BenchmarkUDPSessionHit(b *testing.B) {
	c := NewClient(&config.ClientConfig{Servers: []config.ClientServerConfig{{Name: "test"}}}, nil)
	addr := netip.MustParseAddrPort("192.0.2.4:4444")
	a, peer := net.Pipe()
	defer peer.Close()
	sess := tunnel.NewSession(a, tunnel.SessionOptions{})
	defer sess.Close()
	c.getOrCreateUDPEntry("dns", nil, addr).sess.Store(sess)
	b.ReportAllocs()
	for b.Loop() {
		c.resolveUDPSession("dns", nil, addr)
	}
}

func TestClientBindRollback(t *testing.T) {
	if err := NewClient(&config.ClientConfig{}, nil).Start(t.Context()); err == nil {
		t.Fatal("empty server list accepted")
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := &config.ClientConfig{Servers: []config.ClientServerConfig{
		{Name: "first", Remotes: []string{"localhost:8443"}, Forwards: []config.ForwardRule{{Name: "app", Proto: "tcp", Listen: "127.0.0.1:0"}}},
		{Name: "second", Remotes: []string{"localhost:9443"}, Forwards: []config.ForwardRule{{Name: "app", Proto: "tcp", Listen: busy.Addr().String()}}},
	}}
	cfg.ApplyDefaults()
	c := NewClient(cfg, nil)
	defer c.Close()
	if err := c.Start(t.Context()); err == nil {
		t.Fatal("expected bind failure")
	}
	if c.peers[0].cancel != nil {
		t.Fatal("started forwarding before all listeners bound")
	}
	addr := c.ServerTCPAddr("first", "app")
	if addr == nil {
		t.Fatal("first server did not bind")
	}
	rebound, err := net.Listen("tcp4", addr.String())
	if err != nil {
		t.Fatalf("first listener not released: %v", err)
	}
	rebound.Close()
}
