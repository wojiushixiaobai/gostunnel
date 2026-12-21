package proxy_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gostunnel/internal/config"
	"gostunnel/internal/crypto"
	"gostunnel/internal/proxy"
)

// startTaggedTCPEchoServer echoes incoming data prefixed with tag so tests can
// verify that multi-port forwarding routes each port to its exact backend.
func startTaggedTCPEchoServer(t *testing.T, tag string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp echo(%s): %v", tag, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tag != "" {
					_, _ = conn.Write([]byte(tag + ":"))
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startTaggedUDPEchoServer(t *testing.T, tag string) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start udp echo(%s): %v", tag, err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buf[:n]
			if tag != "" {
				resp = append([]byte(tag+":"), buf[:n]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

// startDelayedTCPProxy forwards TCP connections to targetAddr while injecting a
// fixed latency delay so we can test fastest-path selection.
func startDelayedTCPProxy(t *testing.T, targetAddr string, delay time.Duration) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start delayed proxy: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	track := func(c net.Conn) {
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			track(in)
			go func(src net.Conn) {
				defer src.Close()
				time.Sleep(delay)
				dst, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					return
				}
				track(dst)
				defer dst.Close()

				pipe := func(w io.Writer, r io.Reader) {
					buf := make([]byte, 32*1024)
					for {
						n, err := r.Read(buf)
						if n > 0 {
							time.Sleep(delay)
							if _, werr := w.Write(buf[:n]); werr != nil {
								return
							}
						}
						if err != nil {
							return
						}
					}
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); pipe(dst, src) }()
				go func() { defer wg.Done(); pipe(src, dst) }()
				wg.Wait()
			}(in)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
}

func generateTestCerts(t *testing.T) (caFile, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	dir := t.TempDir()
	if err := crypto.GenerateCerts(dir, []string{"localhost", "127.0.0.1", "::1"}, 7); err != nil {
		t.Fatalf("GenerateCerts: %v", err)
	}
	return filepath.Join(dir, "ca.crt"),
		filepath.Join(dir, "server.crt"),
		filepath.Join(dir, "server.key"),
		filepath.Join(dir, "client.crt"),
		filepath.Join(dir, "client.key")
}

func TestMultiPortTCPAndUDPForwarding_mTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestCerts(t)

	tcpTargetA, stopTCPA := startTaggedTCPEchoServer(t, "svcA")
	defer stopTCPA()
	tcpTargetB, stopTCPB := startTaggedTCPEchoServer(t, "svcB")
	defer stopTCPB()
	udpTargetA, stopUDPA := startTaggedUDPEchoServer(t, "udpA")
	defer stopUDPA()
	udpTargetB, stopUDPB := startTaggedUDPEchoServer(t, "udpB")
	defer stopUDPB()

	srvCfg := &config.ServerConfig{
		Servers: []config.ServerListenerConfig{{
			Name:   "main",
			Listen: "127.0.0.1:0",
			Services: []config.ServiceRule{
				{Name: "app-a", Proto: "tcp", Target: tcpTargetA},
				{Name: "app-b", Proto: "tcp", Target: tcpTargetB},
				{Name: "dns-a", Proto: "udp", Target: udpTargetA},
				{Name: "dns-b", Proto: "udp", Target: udpTargetB},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:          srvCert,
			KeyFile:           srvKey,
			CAFile:            caFile,
			RequireClientCert: true,
			MinVersion:        "1.3",
		},
		HeartbeatTimeout: config.Duration(5 * time.Second),
	}
	srvCfg.ApplyDefaults()
	if err := srvCfg.Validate(); err != nil {
		t.Fatalf("server config validate: %v", err)
	}

	srv, err := proxy.NewServer(srvCfg, log)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Close()

	cliCfg := &config.ClientConfig{
		Servers: []config.ClientServerConfig{{
			Name:       "srv",
			Remotes:    []string{srv.Addr().String()},
			Transports: []string{"tcp", "udp"},
			Forwards: []config.ForwardRule{
				{Name: "app-a", Proto: "tcp", Listen: "127.0.0.1:0"},
				{Name: "app-b", Proto: "tcp", Listen: "127.0.0.1:0"},
				{Name: "dns-a", Proto: "udp", Listen: "127.0.0.1:0"},
				{Name: "dns-b", Proto: "udp", Listen: "127.0.0.1:0"},
				{Name: "unlisted", Proto: "tcp", Listen: "127.0.0.1:0"},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:   cliCert,
			KeyFile:    cliKey,
			CAFile:     caFile,
			ServerName: "localhost",
			MinVersion: "1.3",
		},
		HeartbeatInterval: config.Duration(500 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(3 * time.Second),
		ReconnectMin:      config.Duration(200 * time.Millisecond),
		ReconnectMax:      config.Duration(1 * time.Second),
	}
	cliCfg.ApplyDefaults()
	if err := cliCfg.Validate(); err != nil {
		t.Fatalf("client config validate: %v", err)
	}

	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	// Verify both TCP (TLS) and UDP (QUIC) tunnel paths connect to the server.
	waitDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitDeadline) {
		snap := cli.Manager().Snapshot()
		if len(snap) == 2 && snap[0].State == "primary" && snap[1].State == "standby" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	snap := cli.Manager().Snapshot()
	if len(snap) != 2 || snap[0].State != "primary" || snap[1].State != "standby" {
		t.Fatalf("expected both tcp(tls) and udp(quic) paths connected, got %+v", snap)
	}

	// 1. Concurrent multi-port TCP forwarding with large payloads (> 128 KiB)
	tcpChecks := []struct {
		service string
		tag     string
	}{
		{"app-a", "svcA"},
		{"app-b", "svcB"},
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(tcpChecks)*3)
	for _, tc := range tcpChecks {
		for i := range 3 {
			wg.Add(1)
			go func(svc, tag string, idx int) {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", cli.TCPAddr(svc).String(), 3*time.Second)
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()

				payload := bytes.Repeat([]byte{byte('a' + idx)}, 140*1024)
				go func() {
					_, _ = conn.Write(payload)
					if tcpConn, ok := conn.(*net.TCPConn); ok {
						_ = tcpConn.CloseWrite()
					}
				}()
				got, err := io.ReadAll(conn)
				if err != nil {
					errCh <- err
					return
				}
				want := append([]byte(tag+":"), payload...)
				if !bytes.Equal(got, want) {
					errCh <- fmt.Errorf("service %s mismatch: got len=%d want len=%d", svc, len(got), len(want))
				}
			}(tc.service, tc.tag, i)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("multi-port TCP failed: %v", err)
	}

	// 2. Verify unlisted TCP service is rejected by server allowlist
	conn, err := net.DialTimeout("tcp", cli.TCPAddr("unlisted").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial unlisted: %v", err)
	}
	_, _ = conn.Write([]byte("probe"))
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, _ := io.ReadAll(conn)
	_ = conn.Close()
	if len(got) != 0 {
		t.Fatalf("expected unlisted service to be rejected with empty response, got %q", got)
	}

	// 3. Multi-port UDP forwarding routing isolation
	udpChecks := []struct {
		service string
		tag     string
	}{
		{"dns-a", "udpA"},
		{"dns-b", "udpB"},
	}
	for _, uc := range udpChecks {
		udpConn, err := net.DialTimeout("udp", cli.UDPAddr(uc.service).String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial local UDP (%s): %v", uc.service, err)
		}
		for i := range 5 {
			msg := []byte(fmt.Sprintf("pkt-%s-%d", uc.service, i))
			if _, err := udpConn.Write(msg); err != nil {
				t.Fatalf("udp write (%s): %v", uc.service, err)
			}
			_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 2048)
			n, err := udpConn.Read(buf)
			if err != nil {
				t.Fatalf("udp read (%s): %v", uc.service, err)
			}
			want := append([]byte(uc.tag+":"), msg...)
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("udp (%s) mismatch: got %q, want %q", uc.service, buf[:n], want)
			}
		}
		_ = udpConn.Close()
	}
}

func TestDualStackFastestSelectionAndFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestCerts(t)

	tcpTarget, stopTCP := startTaggedTCPEchoServer(t, "tcp1")
	defer stopTCP()
	udpTarget, stopUDP := startTaggedUDPEchoServer(t, "udp1")
	defer stopUDP()

	newSrv := func(listen string) *proxy.Server {
		cfg := &config.ServerConfig{
			Servers: []config.ServerListenerConfig{{
				Name:   "main",
				Listen: listen,
				Services: []config.ServiceRule{
					{Name: "tcp1", Proto: "tcp", Target: tcpTarget},
					{Name: "udp1", Proto: "udp", Target: udpTarget},
				},
			}},
			TLS: config.TLSConfig{
				CertFile:          srvCert,
				KeyFile:           srvKey,
				CAFile:            caFile,
				RequireClientCert: true,
				MinVersion:        "1.3",
			},
			HeartbeatTimeout: config.Duration(5 * time.Second),
		}
		cfg.ApplyDefaults()
		s, err := proxy.NewServer(cfg, log)
		if err != nil {
			t.Fatalf("NewServer(%s): %v", listen, err)
		}
		if err := s.Start(ctx); err != nil {
			t.Fatalf("Server.Start(%s): %v", listen, err)
		}
		return s
	}

	fastSrv := newSrv("127.0.0.1:0")
	defer fastSrv.Close()

	slowBackendSrv := newSrv("127.0.0.1:0")
	defer slowBackendSrv.Close()
	slowProxyAddr, stopSlowProxy := startDelayedTCPProxy(t, slowBackendSrv.Addr().String(), 60*time.Millisecond)
	defer stopSlowProxy()

	cliCfg := &config.ClientConfig{
		Servers: []config.ClientServerConfig{{
			Name:       "srv",
			Remotes:    []string{slowProxyAddr, fastSrv.Addr().String()},
			Transports: []string{"tcp"},
			Forwards: []config.ForwardRule{
				{Name: "tcp1", Proto: "tcp", Listen: "127.0.0.1:0"},
				{Name: "udp1", Proto: "udp", Listen: "127.0.0.1:0"},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:   cliCert,
			KeyFile:    cliKey,
			CAFile:     caFile,
			ServerName: "localhost",
			MinVersion: "1.3",
		},
		HeartbeatInterval: config.Duration(200 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(1 * time.Second),
		ReconnectMin:      config.Duration(200 * time.Millisecond),
		ReconnectMax:      config.Duration(1 * time.Second),
		SwitchThreshold:   0.20,
		SwitchMinDelta:    config.Duration(10 * time.Millisecond),
	}
	cliCfg.ApplyDefaults()

	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	// Wait for both paths to connect and fastest path to be selected as primary.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := cli.Manager().Snapshot()
		if len(snap) == 2 && snap[0].State == "primary" && snap[0].Address == fastSrv.Addr().String() && snap[1].State == "standby" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	snap := cli.Manager().Snapshot()
	if len(snap) != 2 || snap[0].State != "primary" || snap[0].Address != fastSrv.Addr().String() || snap[1].State != "standby" {
		t.Fatalf("expected fastSrv (%s) primary and slowProxy (%s) standby, got %+v",
			fastSrv.Addr().String(), slowProxyAddr, snap)
	}

	// Kill fastSrv and verify instant failover to warm standby slowProxyAddr.
	fastSrv.Close()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap = cli.Manager().Snapshot()
		if len(snap) == 2 && snap[0].State == "primary" && snap[0].Address == slowProxyAddr {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	snap = cli.Manager().Snapshot()
	if len(snap) != 2 || snap[0].State != "primary" || snap[0].Address != slowProxyAddr {
		t.Fatalf("expected failover to slowProxy (%s), got %+v", slowProxyAddr, snap)
	}

	// Verify TCP and UDP still route cleanly after failover.
	conn, err := net.DialTimeout("tcp", cli.TCPAddr("tcp1").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial TCP after failover: %v", err)
	}
	defer conn.Close()
	msg := []byte("after-failover-tcp")
	_, _ = conn.Write(msg)
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, append([]byte("tcp1:"), msg...)) {
		t.Fatalf("TCP after failover failed: got=%q err=%v", got, err)
	}

	udpConn, err := net.DialTimeout("udp", cli.UDPAddr("udp1").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial UDP after failover: %v", err)
	}
	defer udpConn.Close()
	udpMsg := []byte("after-failover-udp")
	_, _ = udpConn.Write(udpMsg)
	_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	n, err := udpConn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], append([]byte("udp1:"), udpMsg...)) {
		t.Fatalf("UDP after failover failed: got=%q err=%v", buf[:n], err)
	}
}

func TestUDPQUICTransportOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestCerts(t)

	tcpTarget, stopTCP := startTaggedTCPEchoServer(t, "q-tcp")
	defer stopTCP()
	udpTarget, stopUDP := startTaggedUDPEchoServer(t, "q-udp")
	defer stopUDP()

	srvCfg := &config.ServerConfig{
		Servers: []config.ServerListenerConfig{{
			Name:   "main",
			Listen: "127.0.0.1:0",
			Services: []config.ServiceRule{
				{Name: "svc-tcp", Proto: "tcp", Target: tcpTarget},
				{Name: "svc-udp", Proto: "udp", Target: udpTarget},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:          srvCert,
			KeyFile:           srvKey,
			CAFile:            caFile,
			RequireClientCert: true,
			MinVersion:        "1.3",
		},
		HeartbeatTimeout: config.Duration(5 * time.Second),
	}
	srvCfg.ApplyDefaults()
	srv, err := proxy.NewServer(srvCfg, log)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Close()

	cliCfg := &config.ClientConfig{
		Servers: []config.ClientServerConfig{{
			Name:       "srv",
			Remotes:    []string{srv.Addr().String()},
			Transports: []string{"udp"},
			Forwards: []config.ForwardRule{
				{Name: "svc-tcp", Proto: "tcp", Listen: "127.0.0.1:0"},
				{Name: "svc-udp", Proto: "udp", Listen: "127.0.0.1:0"},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:   cliCert,
			KeyFile:    cliKey,
			CAFile:     caFile,
			ServerName: "localhost",
			MinVersion: "1.3",
		},
		HeartbeatInterval: config.Duration(300 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(2 * time.Second),
	}
	cliCfg.ApplyDefaults()
	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	// TCP service carried over UDP/QUIC tunnel
	conn, err := net.DialTimeout("tcp", cli.TCPAddr("svc-tcp").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial TCP over QUIC: %v", err)
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte("Q"), 128*1024)
	go func() {
		_, _ = conn.Write(payload)
		_ = conn.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, append([]byte("q-tcp:"), payload...)) {
		t.Fatalf("TCP over QUIC mismatch: err=%v len=%d", err, len(got))
	}

	// UDP service carried over UDP/QUIC tunnel
	udpConn, err := net.DialTimeout("udp", cli.UDPAddr("svc-udp").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial UDP over QUIC: %v", err)
	}
	defer udpConn.Close()
	msg := []byte("quic-udp-payload")
	_, _ = udpConn.Write(msg)
	_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	n, err := udpConn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], append([]byte("q-udp:"), msg...)) {
		t.Fatalf("UDP over QUIC mismatch: err=%v got=%q", err, buf[:n])
	}
}

func TestMultiServerClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Two completely independent servers with two different CAs/cert chains!
	ca1, srvCert1, srvKey1, cliCert1, cliKey1 := generateTestCerts(t)
	ca2, srvCert2, srvKey2, cliCert2, cliKey2 := generateTestCerts(t)

	tcpA, stopTCPA := startTaggedTCPEchoServer(t, "srvA-tcp")
	defer stopTCPA()
	udpA, stopUDPA := startTaggedUDPEchoServer(t, "srvA-udp")
	defer stopUDPA()
	tcpB, stopTCPB := startTaggedTCPEchoServer(t, "srvB-tcp")
	defer stopTCPB()
	udpB, stopUDPB := startTaggedUDPEchoServer(t, "srvB-udp")
	defer stopUDPB()

	startSrv := func(ca, cert, key, tcpTarget, udpTarget string) *proxy.Server {
		cfg := &config.ServerConfig{
			Servers: []config.ServerListenerConfig{{
				Name:   "main",
				Listen: "127.0.0.1:0",
				Services: []config.ServiceRule{
					{Name: "app", Proto: "tcp", Target: tcpTarget},
					{Name: "dns", Proto: "udp", Target: udpTarget},
				},
			}},
			TLS: config.TLSConfig{
				CertFile:          cert,
				KeyFile:           key,
				CAFile:            ca,
				RequireClientCert: true,
				MinVersion:        "1.3",
			},
			HeartbeatTimeout: config.Duration(5 * time.Second),
		}
		cfg.ApplyDefaults()
		s, err := proxy.NewServer(cfg, log)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := s.Start(ctx); err != nil {
			t.Fatalf("Server.Start: %v", err)
		}
		return s
	}

	srvA := startSrv(ca1, srvCert1, srvKey1, tcpA, udpA)
	defer srvA.Close()
	srvB := startSrv(ca2, srvCert2, srvKey2, tcpB, udpB)
	defer srvB.Close()

	// One client connecting to BOTH servers simultaneously (same service names
	// "app"/"dns" on both servers, different local ports and different CAs).
	cliCfg := &config.ClientConfig{
		TLS: config.TLSConfig{
			CertFile:   cliCert1,
			KeyFile:    cliKey1,
			CAFile:     ca1,
			MinVersion: "1.3",
		},
		Servers: []config.ClientServerConfig{
			{
				Name:    "hk01",
				Remotes: []string{srvA.Addr().String()},
				Forwards: []config.ForwardRule{
					{Name: "app", Proto: "tcp", Listen: "127.0.0.1:0"},
					{Name: "dns", Proto: "udp", Listen: "127.0.0.1:0"},
				},
			},
			{
				Name:    "jp01",
				Remotes: []string{srvB.Addr().String()},
				TLS: &config.TLSOverride{
					CertFile: cliCert2,
					KeyFile:  cliKey2,
					CAFile:   ca2,
				},
				Forwards: []config.ForwardRule{
					{Name: "app", Proto: "tcp", Listen: "127.0.0.1:0"},
					{Name: "dns", Proto: "udp", Listen: "127.0.0.1:0"},
				},
			},
		},
		HeartbeatInterval: config.Duration(300 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(2 * time.Second),
	}
	cliCfg.ApplyDefaults()
	if err := cliCfg.Validate(); err != nil {
		t.Fatalf("cliCfg.Validate: %v", err)
	}

	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	checkTCP := func(server, wantTag string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", cli.ServerTCPAddr(server, "app").String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial TCP (%s): %v", server, err)
		}
		defer conn.Close()
		msg := []byte("hello-" + server)
		_, _ = conn.Write(msg)
		_ = conn.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, append([]byte(wantTag+":"), msg...)) {
			t.Fatalf("TCP (%s) mismatch: got=%q err=%v", server, got, err)
		}
	}

	checkUDP := func(server, wantTag string) {
		t.Helper()
		conn, err := net.DialTimeout("udp", cli.ServerUDPAddr(server, "dns").String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial UDP (%s): %v", server, err)
		}
		defer conn.Close()
		msg := []byte("udp-" + server)
		_, _ = conn.Write(msg)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], append([]byte(wantTag+":"), msg...)) {
			t.Fatalf("UDP (%s) mismatch: got=%q err=%v", server, buf[:n], err)
		}
	}

	// Both servers work concurrently from the same client.
	checkTCP("hk01", "srvA-tcp")
	checkUDP("hk01", "srvA-udp")
	checkTCP("jp01", "srvB-tcp")
	checkUDP("jp01", "srvB-udp")

	// Stopping srvA must not affect srvB at all.
	srvA.Close()
	checkTCP("jp01", "srvB-tcp")
	checkUDP("jp01", "srvB-udp")
}

func TestMultiListenerServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca1, srvCert1, srvKey1, cliCert1, cliKey1 := generateTestCerts(t)
	ca2, srvCert2, srvKey2, cliCert2, cliKey2 := generateTestCerts(t)

	tcpA, stopTCPA := startTaggedTCPEchoServer(t, "lnA")
	defer stopTCPA()
	tcpB, stopTCPB := startTaggedTCPEchoServer(t, "lnB")
	defer stopTCPB()

	// Single Server instance hosting two listeners with distinct CAs & services.
	srvCfg := &config.ServerConfig{
		TLS: config.TLSConfig{
			CertFile:          srvCert1,
			KeyFile:           srvKey1,
			CAFile:            ca1,
			RequireClientCert: true,
			MinVersion:        "1.3",
		},
		Servers: []config.ServerListenerConfig{
			{
				Name:   "main",
				Listen: "127.0.0.1:0",
				Services: []config.ServiceRule{
					{Name: "app", Proto: "tcp", Target: tcpA},
				},
			},
			{
				Name:   "alt",
				Listen: "127.0.0.1:0",
				TLS: &config.TLSOverride{
					CertFile: srvCert2,
					KeyFile:  srvKey2,
					CAFile:   ca2,
				},
				Services: []config.ServiceRule{
					{Name: "app", Proto: "tcp", Target: tcpB},
				},
			},
		},
		HeartbeatTimeout: config.Duration(5 * time.Second),
	}
	srvCfg.ApplyDefaults()
	if err := srvCfg.Validate(); err != nil {
		t.Fatalf("srvCfg.Validate: %v", err)
	}
	srv, err := proxy.NewServer(srvCfg, log)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Close()

	cliCfg := &config.ClientConfig{
		TLS: config.TLSConfig{
			CertFile:   cliCert1,
			KeyFile:    cliKey1,
			CAFile:     ca1,
			MinVersion: "1.3",
		},
		Servers: []config.ClientServerConfig{
			{
				Name:     "main",
				Remotes:  []string{srv.ServerAddr("main").String()},
				Forwards: []config.ForwardRule{{Name: "app", Proto: "tcp", Listen: "127.0.0.1:0"}},
			},
			{
				Name:    "alt",
				Remotes: []string{srv.ServerAddr("alt").String()},
				TLS: &config.TLSOverride{
					CertFile: cliCert2,
					KeyFile:  cliKey2,
					CAFile:   ca2,
				},
				Forwards: []config.ForwardRule{{Name: "app", Proto: "tcp", Listen: "127.0.0.1:0"}},
			},
		},
		HeartbeatInterval: config.Duration(300 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(2 * time.Second),
	}
	cliCfg.ApplyDefaults()
	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	for _, tc := range []struct {
		server  string
		wantTag string
	}{
		{"main", "lnA"},
		{"alt", "lnB"},
	} {
		conn, err := net.DialTimeout("tcp", cli.ServerTCPAddr(tc.server, "app").String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial (%s): %v", tc.server, err)
		}
		msg := []byte("ping-" + tc.server)
		_, _ = conn.Write(msg)
		_ = conn.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || !bytes.Equal(got, append([]byte(tc.wantTag+":"), msg...)) {
			t.Fatalf("(%s) mismatch: got=%q err=%v", tc.server, got, err)
		}
	}
}

func TestUDPSessionPinnedAcrossPrimarySwitch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestCerts(t)

	// UDP backend that echoes back the exact source addr:port it saw from gostunnel server.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp backend: %v", err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = udpPC.WriteTo([]byte(raddr.String()), raddr)
			}
		}
	}()

	startSrv := func(listen, target string) *proxy.Server {
		cfg := &config.ServerConfig{
			Servers: []config.ServerListenerConfig{{
				Name:   "main",
				Listen: listen,
				Services: []config.ServiceRule{
					{Name: "ovpn", Proto: "udp", Target: target},
				},
			}},
			TLS: config.TLSConfig{
				CertFile:          srvCert,
				KeyFile:           srvKey,
				CAFile:            caFile,
				RequireClientCert: true,
				MinVersion:        "1.3",
			},
			HeartbeatTimeout: config.Duration(5 * time.Second),
		}
		cfg.ApplyDefaults()
		s, err := proxy.NewServer(cfg, log)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := s.Start(ctx); err != nil {
			t.Fatalf("Server.Start: %v", err)
		}
		return s
	}

	slowSrv := startSrv("127.0.0.1:0", udpPC.LocalAddr().String())
	defer slowSrv.Close()
	slowProxyAddr, stopSlow := startDelayedTCPProxy(t, slowSrv.Addr().String(), 60*time.Millisecond)
	defer stopSlow()

	fastTarget, stopFast := startTaggedUDPEchoServer(t, "fast")
	defer stopFast()
	// Reserve an address, then leave it offline until the first flow is established.
	fastSrv := startSrv("127.0.0.1:0", fastTarget)
	fastAddr := fastSrv.Addr().String()
	fastSrv.Close()

	cliCfg := &config.ClientConfig{
		Servers: []config.ClientServerConfig{{
			Name:       "hk01",
			Remotes:    []string{slowProxyAddr, fastAddr},
			Transports: []string{"tcp"},
			Forwards: []config.ForwardRule{
				{Name: "ovpn", Proto: "udp", Listen: "127.0.0.1:0"},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:   cliCert,
			KeyFile:    cliKey,
			CAFile:     caFile,
			MinVersion: "1.3",
		},
		HeartbeatInterval: config.Duration(150 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(1 * time.Second),
		ReconnectMin:      config.Duration(100 * time.Millisecond),
		ReconnectMax:      config.Duration(200 * time.Millisecond),
		SwitchThreshold:   0.20,
		SwitchMinDelta:    config.Duration(10 * time.Millisecond),
	}
	cliCfg.ApplyDefaults()

	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	waitPrimary := func(addr string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			snap := cli.Manager().Snapshot()
			if len(snap) == 2 && snap[0].State == "primary" && snap[0].Address == addr {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("expected primary %s, got %+v", addr, cli.Manager().Snapshot())
	}
	waitPrimary(slowProxyAddr)

	dialUDP := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("udp", cli.UDPAddr("ovpn").String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial local UDP: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	query := func(conn net.Conn) string {
		t.Helper()
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("udp read: %v", err)
		}
		return string(buf[:n])
	}

	udpConn := dialUDP()
	firstPeer := query(udpConn)
	if _, _, err := net.SplitHostPort(firstPeer); err != nil {
		t.Fatalf("expected slow backend source address, got %q", firstPeer)
	}
	fastSrv2 := startSrv(fastAddr, fastTarget)
	defer fastSrv2.Close()
	waitPrimary(fastAddr)

	if got := query(dialUDP()); got != "fast:ping" {
		t.Fatalf("new UDP flow missed current primary: %q", got)
	}
	secondPeer := query(udpConn)
	if secondPeer != firstPeer {
		t.Fatalf("UDP source port changed across RTT primary switch: before=%s after=%s", firstPeer, secondPeer)
	}

	// The existing flow must move to the fast backend after its tunnel closes.
	slowSrv.Close()
	stopSlow()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, _ = udpConn.Write([]byte("ping-after-failover"))
		_ = udpConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 256)
		if n, err := udpConn.Read(buf); err == nil && string(buf[:n]) == "fast:ping-after-failover" {
			return
		}
	}
	t.Fatal("UDP flow did not fail over after pinned tunnel closed")
}

func TestServerUDPSocketPersistsAcrossTunnelFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestCerts(t)

	// UDP backend echoing the exact source addr:port it sees from gostunnel server.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp backend: %v", err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = udpPC.WriteTo([]byte(raddr.String()), raddr)
			}
		}
	}()

	// Single gostunnel Server (one listener) accessed by client over TWO paths:
	// a direct fast path and a delayed TCP proxy path pointing at the SAME server.
	srvCfg := &config.ServerConfig{
		Servers: []config.ServerListenerConfig{{
			Name:   "main",
			Listen: "127.0.0.1:0",
			Services: []config.ServiceRule{
				{Name: "ovpn", Proto: "udp", Target: udpPC.LocalAddr().String()},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:          srvCert,
			KeyFile:           srvKey,
			CAFile:            caFile,
			RequireClientCert: true,
			MinVersion:        "1.3",
		},
		HeartbeatTimeout: config.Duration(5 * time.Second),
	}
	srvCfg.ApplyDefaults()
	srv, err := proxy.NewServer(srvCfg, log)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Close()

	// Proxy 1 (fast, killable) and Proxy 2 (slower standby) both targeting the SAME server!
	fastProxyAddr, stopFastProxy := startDelayedTCPProxy(t, srv.Addr().String(), 1*time.Millisecond)
	defer stopFastProxy()
	slowProxyAddr, stopSlowProxy := startDelayedTCPProxy(t, srv.Addr().String(), 50*time.Millisecond)
	defer stopSlowProxy()

	cliCfg := &config.ClientConfig{
		Servers: []config.ClientServerConfig{{
			Name:       "hk01",
			Remotes:    []string{fastProxyAddr, slowProxyAddr},
			Transports: []string{"tcp"},
			Forwards: []config.ForwardRule{
				{Name: "ovpn", Proto: "udp", Listen: "127.0.0.1:0"},
			},
		}},
		TLS: config.TLSConfig{
			CertFile:   cliCert,
			KeyFile:    cliKey,
			CAFile:     caFile,
			MinVersion: "1.3",
		},
		HeartbeatInterval: config.Duration(150 * time.Millisecond),
		HeartbeatTimeout:  config.Duration(1 * time.Second),
		ReconnectMin:      config.Duration(200 * time.Millisecond),
		ReconnectMax:      config.Duration(500 * time.Millisecond),
	}
	cliCfg.ApplyDefaults()

	cli := proxy.NewClient(cliCfg, log)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer cli.Close()

	waitPrimary := func(addr string, requireStandby bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			snap := cli.Manager().Snapshot()
			if len(snap) == 2 && snap[0].State == "primary" && snap[0].Address == addr && (!requireStandby || snap[1].State == "standby") {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("expected primary %s, got %+v", addr, cli.Manager().Snapshot())
	}
	waitPrimary(fastProxyAddr, true)

	udpConn, err := net.DialTimeout("udp", cli.UDPAddr("ovpn").String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local UDP: %v", err)
	}
	defer udpConn.Close()

	queryPeer := func() string {
		t.Helper()
		_, _ = udpConn.Write([]byte("ping"))
		_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, err := udpConn.Read(buf)
		if err != nil {
			t.Fatalf("udp read: %v", err)
		}
		return string(buf[:n])
	}

	beforeFailoverPeer := queryPeer()

	stopFastProxy()
	waitPrimary(slowProxyAddr, false)

	afterFailoverPeer := queryPeer()
	if afterFailoverPeer != beforeFailoverPeer {
		t.Fatalf("server backend UDP source port changed on tunnel failover: before=%s after=%s",
			beforeFailoverPeer, afterFailoverPeer)
	}
}
