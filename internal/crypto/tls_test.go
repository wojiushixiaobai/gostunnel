package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"testing"
	"time"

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
		CertFile:   filepath.Join(dir1, "client.crt"),
		KeyFile:    filepath.Join(dir1, "client.key"),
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

func TestTLSVerificationModes(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateCerts(dir, nil, 7); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.crt")
	server := config.TLSConfig{CertFile: filepath.Join(dir, "server.crt"), KeyFile: filepath.Join(dir, "server.key"), CAFile: ca}
	client := config.TLSConfig{CertFile: filepath.Join(dir, "client.crt"), KeyFile: filepath.Join(dir, "client.key"), CAFile: ca}
	for _, bad := range []config.TLSConfig{
		{CertFile: client.CertFile}, {KeyFile: client.KeyFile},
		{CertFile: client.CertFile, KeyFile: server.KeyFile}, server,
		{CAFile: server.CertFile},
		{InsecureSkipVerify: true, VerifyHostname: true, CAFile: ca},
	} {
		if _, err := BuildClientTLSConfig(bad, ""); err == nil {
			t.Errorf("accepted bad client settings: %+v", bad)
		}
	}
	if _, err := BuildServerTLSConfig(client); err == nil {
		t.Fatal("accepted client identity as server")
	}
	srv, err := BuildServerTLSConfig(server)
	if err != nil || srv.ClientAuth != tls.NoClientCert {
		t.Fatalf("optional client authentication: %v", err)
	}
	server.RequireClientCert = true
	srv, err = BuildServerTLSConfig(server)
	if err != nil || srv.ClientAuth != tls.RequireAndVerifyClientCert || srv.ClientCAs == nil {
		t.Fatalf("required client authentication: %v", err)
	}
	skip, err := BuildClientTLSConfig(config.TLSConfig{InsecureSkipVerify: true}, "")
	if err != nil || !skip.InsecureSkipVerify || skip.VerifyConnection != nil {
		t.Fatalf("explicit opt-out: %v", err)
	}
	system, err := BuildClientTLSConfig(config.TLSConfig{}, "example.org")
	if err != nil || system.InsecureSkipVerify {
		t.Fatalf("system trust: %v", err)
	}
	cli, err := BuildClientTLSConfig(client, "unmatched.example")
	if err != nil || cli.VerifyConnection == nil {
		t.Fatalf("missing private CA verification: %v", err)
	}
	if err := cli.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("accepted missing server certificate")
	}
	for _, tc := range []struct {
		name  string
		leaf  *x509.Certificate
		valid bool
	}{
		{"server", srv.Certificates[0].Leaf, true},
		{"wrong role", cli.Certificates[0].Leaf, false},
	} {
		for _, resumed := range []bool{false, true} {
			err := cli.VerifyConnection(tls.ConnectionState{DidResume: resumed, PeerCertificates: []*x509.Certificate{tc.leaf}})
			if (err == nil) != tc.valid {
				t.Errorf("%s resumed=%t: %v", tc.name, resumed, err)
			}
		}
	}
}

func TestLocalCertificateValidity(t *testing.T) {
	now := time.Now()
	cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	for _, when := range []time.Time{now.Add(-2 * time.Hour), now.Add(2 * time.Hour)} {
		if err := validateLeaf(cert, x509.ExtKeyUsageServerAuth, when); err == nil {
			t.Errorf("accepted certificate at %v", when)
		}
	}
	if err := validateLeaf(cert, x509.ExtKeyUsageServerAuth, now); err != nil {
		t.Fatal(err)
	}
	cert.IsCA = true
	if err := validateLeaf(cert, x509.ExtKeyUsageServerAuth, now); err == nil {
		t.Fatal("accepted CA as leaf")
	}
}
