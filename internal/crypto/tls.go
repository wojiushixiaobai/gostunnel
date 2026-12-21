package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"gostunnel/internal/config"
)

func loadCertPool(caFile string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	now := time.Now()
	loaded := false
	for {
		block, rest := pem.Decode(pemData)
		if block == nil {
			break
		}
		pemData = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA file %q: %w", caFile, err)
		}
		if !ca.IsCA || !ca.BasicConstraintsValid || (ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, fmt.Errorf("CA file %q contains a certificate without CA signing authority", caFile)
		}
		if now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
			continue
		}
		pool.AddCert(ca)
		loaded = true
	}
	if !loaded {
		return nil, fmt.Errorf("no currently valid CA certificate in %q", caFile)
	}
	return pool, nil
}

// Local key pairs are checked before binding listeners. The peer validates
// trust independently during the handshake, potentially with a different CA.
func loadIdentity(cfg config.TLSConfig, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	if err := validateLeaf(pair.Leaf, usage, time.Now()); err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: %w", cfg.CertFile, err)
	}
	return pair, nil
}

func validateLeaf(cert *x509.Certificate, usage x509.ExtKeyUsage, now time.Time) error {
	switch {
	case now.Before(cert.NotBefore):
		return fmt.Errorf("certificate not valid before %s", cert.NotBefore)
	case now.After(cert.NotAfter):
		return fmt.Errorf("certificate expired at %s", cert.NotAfter)
	case cert.IsCA:
		return errors.New("CA certificate cannot be used as a TLS identity")
	case cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0:
		return errors.New("certificate does not allow digital signatures")
	}
	if len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) > 0 &&
		!slices.Contains(cert.ExtKeyUsage, usage) && !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errors.New("certificate has incompatible extended key usage")
	}
	return nil
}

// VerifyConnection also runs on resumed connections. For private CAs only,
// callers can omit the DNS name while retaining full chain and usage checks.
func verifyPeer(usage x509.ExtKeyUsage, roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("tls: peer presented no certificate")
		}
		leaf := state.PeerCertificates[0]
		now := time.Now()
		if err := validateLeaf(leaf, usage, now); err != nil {
			return fmt.Errorf("tls: invalid peer certificate: %w", err)
		}
		if roots == nil {
			// The standard TLS verifier already checked the chain.
			if len(state.VerifiedChains) == 0 {
				return errors.New("tls: no verified peer certificate chain")
			}
			return nil
		}
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{usage},
		})
		if err != nil {
			return fmt.Errorf("tls: verify peer certificate against CA: %w", err)
		}
		return nil
	}
}

// BuildServerTLSConfig constructs a hardened tls.Config for the tunnel server.
func BuildServerTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	minVer, err := config.ParseTLSMinVersion(cfg.MinVersion)
	if err != nil {
		return nil, err
	}

	cert, err := loadIdentity(cfg, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, fmt.Errorf("load server cert/key: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		NextProtos:   []string{"gostunnel/1"},
	}

	if cfg.RequireClientCert {
		pool, err := loadCertPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.VerifyConnection = verifyPeer(x509.ExtKeyUsageClientAuth, nil)
	}

	return tlsCfg, nil
}

// BuildClientTLSConfig constructs a hardened tls.Config for the tunnel client.
func BuildClientTLSConfig(cfg config.TLSConfig, fallbackServerName string) (*tls.Config, error) {
	minVer, err := config.ParseTLSMinVersion(cfg.MinVersion)
	if err != nil {
		return nil, err
	}

	if err := cfg.ValidateClient(); err != nil {
		return nil, err
	}

	serverName := cfg.ServerName
	if serverName == "" {
		serverName = fallbackServerName
	}

	tlsCfg := &tls.Config{
		MinVersion:         minVer,
		ServerName:         serverName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		NextProtos:         []string{"gostunnel/1"},
	}

	if !cfg.InsecureSkipVerify && cfg.CAFile != "" {
		pool, err := loadCertPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	if !cfg.InsecureSkipVerify {
		if tlsCfg.RootCAs != nil && !cfg.VerifyHostname {
			// crypto/tls couples hostname and chain verification. Replace both
			// with explicit chain verification against the configured roots.
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyConnection = verifyPeer(x509.ExtKeyUsageServerAuth, tlsCfg.RootCAs)
		} else {
			tlsCfg.VerifyConnection = verifyPeer(x509.ExtKeyUsageServerAuth, nil)
		}
	}

	if cfg.CertFile != "" {
		cert, err := loadIdentity(cfg, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}
