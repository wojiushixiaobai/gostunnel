package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"gostunnel/internal/config"
	"gostunnel/internal/crypto"
)

func TestSharedQUICTransport(t *testing.T) {
	dir := t.TempDir()
	if err := crypto.GenerateCerts(dir, nil, 7); err != nil {
		t.Fatalf("GenerateCerts: %v", err)
	}
	srvTLS, err := crypto.BuildServerTLSConfig(config.TLSConfig{
		CertFile:          filepath.Join(dir, "server.crt"),
		KeyFile:           filepath.Join(dir, "server.key"),
		CAFile:            filepath.Join(dir, "ca.crt"),
		RequireClientCert: true,
		MinVersion:        "1.3",
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	cliTLS, err := crypto.BuildClientTLSConfig(config.TLSConfig{
		CertFile:   filepath.Join(dir, "client.crt"),
		KeyFile:    filepath.Join(dir, "client.key"),
		CAFile:     filepath.Join(dir, "ca.crt"),
		MinVersion: "1.3",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig: %v", err)
	}

	startEchoQUIC := func(t *testing.T, network string, ip net.IP) string {
		t.Helper()
		udpConn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		tr := &quic.Transport{Conn: udpConn}
		ln, err := tr.Listen(srvTLS, DefaultQUICConfig(5*time.Second))
		if err != nil {
			_ = udpConn.Close()
			t.Fatalf("quic Listen: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for {
				qc, err := ln.Accept(ctx)
				if err != nil {
					return
				}
				go func(conn quic.Connection) {
					sc, err := AcceptQUICStream(ctx, conn)
					if err != nil {
						return
					}
					defer sc.Close()
					_, _ = io.Copy(sc, sc)
				}(qc)
			}
		}()
		t.Cleanup(func() {
			cancel()
			_ = ln.Close()
			_ = tr.Close()
			_ = udpConn.Close()
		})
		return udpConn.LocalAddr().String()
	}

	loopback := net.IPv4(127, 0, 0, 1)
	addr := startEchoQUIC(t, "udp4", loopback)
	dial := func(t *testing.T, network, addr string) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := DialQUIC(ctx, network, addr, cliTLS.Clone(), 5*time.Second)
		if err != nil {
			t.Fatalf("DialQUIC: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	checkEcho := func(t *testing.T, c net.Conn) {
		t.Helper()
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		msg := []byte("still-alive")
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != string(msg) {
			t.Fatalf("echo mismatch: got=%q err=%v", buf, err)
		}
	}
	checkReleased := func(t *testing.T) {
		t.Helper()
		sharedQUICMu.Lock()
		defer sharedQUICMu.Unlock()
		if len(sharedQUIC) != 0 {
			t.Errorf("shared transports remaining: %d", len(sharedQUIC))
		}
	}
	t.Run("different peers", func(t *testing.T) {
		t.Cleanup(func() { checkReleased(t) })
		addr2 := startEchoQUIC(t, "udp4", loopback)
		c1, c2 := dial(t, "udp4", addr), dial(t, "udp4", addr2)
		if c1.LocalAddr().String() != c2.LocalAddr().String() {
			t.Fatal("expected shared UDP socket")
		}
		_ = c1.Close()
		checkEcho(t, c2)
	})
	t.Run("closed transport", func(t *testing.T) {
		t.Cleanup(func() { checkReleased(t) })
		old := dial(t, "udp4", addr)
		st := old.(*quicStreamConn).shared
		if err := st.tr.Close(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := DialQUIC(ctx, "udp4", addr, cliTLS.Clone(), 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		if !errors.Is(err, quic.ErrTransportClosed) {
			t.Fatalf("expected closed transport, got %v", err)
		}
		fresh := dial(t, "udp4", addr)
		_ = old.Close()
		next := dial(t, "udp4", addr)
		if fresh.LocalAddr().String() != next.LocalAddr().String() {
			t.Fatal("old release evicted replacement")
		}
		checkEcho(t, fresh)
	})
	t.Run("concurrent dials and cancellation", func(t *testing.T) {
		t.Cleanup(func() { checkReleased(t) })
		anchor := dial(t, "udp4", addr)
		var wg sync.WaitGroup
		for i := range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i%2 == 0 {
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					c, err := DialQUIC(ctx, "udp4", addr, cliTLS.Clone(), 5*time.Second)
					if err == nil {
						_ = c.Close()
					}
					if !errors.Is(err, context.Canceled) {
						t.Errorf("expected cancellation, got %v", err)
					}
					return
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				c, err := DialQUIC(ctx, "udp4", addr, cliTLS.Clone(), 5*time.Second)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				if c.LocalAddr().String() != anchor.LocalAddr().String() {
					t.Error("socket not shared")
				}
			}()
		}
		wg.Wait()
		checkEcho(t, anchor)
	})
	t.Run("address families", func(t *testing.T) {
		t.Cleanup(func() { checkReleased(t) })
		probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probe.Close()
		addr6 := startEchoQUIC(t, "udp6", net.IPv6loopback)
		v4 := dial(t, "udp4", addr)
		v6 := dial(t, "udp6", addr6)
		other := dial(t, "udp6", addr6)
		if v4.(*quicStreamConn).shared == v6.(*quicStreamConn).shared || v6.(*quicStreamConn).shared != other.(*quicStreamConn).shared {
			t.Fatal("unexpected address family sharing")
		}
		checkEcho(t, v4)
		_ = v4.Close()
		checkEcho(t, v6)
	})
}
