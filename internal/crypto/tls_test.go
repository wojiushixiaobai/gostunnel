package crypto

import (
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"

	"gostunnel/internal/config"
)

func TestRandomCertVerifyCAWithoutHostMatch(t *testing.T) {
	dir1 := t.TempDir()
	if err := GenerateCerts(dir1, nil, 7); err != nil {
		t.Fatalf("GenerateCerts(dir1): %v", err)
	}
	dir2 := t.TempDir()
	if err := GenerateCerts(dir2, nil, 7); err != nil {
		t.Fatalf("GenerateCerts(dir2): %v", err)
	}

	srvTLS, err := BuildServerTLSConfig(config.TLSConfig{
		CertFile:          filepath.Join(dir1, "server.crt"),
		KeyFile:           filepath.Join(dir1, "server.key"),
		CAFile:            filepath.Join(dir1, "ca.crt"),
		RequireClientCert: true,
		MinVersion:        "1.3",
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// 1. Default (verify_hostname=false): same CA succeeds even though random cert SAN does not match 127.0.0.1.
	cliOK, err := BuildClientTLSConfig(config.TLSConfig{
		CertFile:   filepath.Join(dir1, "client.crt"),
		KeyFile:    filepath.Join(dir1, "client.key"),
		CAFile:     filepath.Join(dir1, "ca.crt"),
		MinVersion: "1.3",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig(ok): %v", err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), cliOK)
	if err != nil {
		t.Fatalf("expected handshake to succeed with same CA and random SAN: %v", err)
	}
	_ = conn.Close()

	// 2. Different CA must STILL be rejected!
	cliWrongCA, err := BuildClientTLSConfig(config.TLSConfig{
		CertFile:   filepath.Join(dir2, "client.crt"),
		KeyFile:    filepath.Join(dir2, "client.key"),
		CAFile:     filepath.Join(dir2, "ca.crt"),
		MinVersion: "1.3",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig(wrongCA): %v", err)
	}
	if conn, err := tls.Dial("tcp", ln.Addr().String(), cliWrongCA); err == nil {
		_ = conn.Close()
		t.Fatalf("expected handshake to fail with untrusted CA")
	}

	// 3. Explicit verify_hostname=true rejects mismatched random SAN.
	cliStrict, err := BuildClientTLSConfig(config.TLSConfig{
		CertFile:       filepath.Join(dir1, "client.crt"),
		KeyFile:        filepath.Join(dir1, "client.key"),
		CAFile:         filepath.Join(dir1, "ca.crt"),
		VerifyHostname: true,
		MinVersion:     "1.3",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig(strict): %v", err)
	}
	if conn, err := tls.Dial("tcp", ln.Addr().String(), cliStrict); err == nil {
		_ = conn.Close()
		t.Fatalf("expected handshake to fail when verify_hostname=true and SAN mismatches")
	}
}
