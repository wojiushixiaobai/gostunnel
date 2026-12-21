package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"gostunnel/internal/config"
)

func parseMinVersion(v string) (uint16, error) {
	switch v {
	case "", "1.3":
		return tls.VersionTLS13, nil
	case "1.2":
		return tls.VersionTLS12, nil
	default:
		return 0, fmt.Errorf("unsupported tls min_version %q (expected \"1.2\" or \"1.3\")", v)
	}
}

func loadCertPool(caFile string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("failed to parse CA certificate from %q", caFile)
	}
	return pool, nil
}

// BuildServerTLSConfig constructs a hardened tls.Config for the tunnel server.
func BuildServerTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	minVer, err := parseMinVersion(cfg.MinVersion)
	if err != nil {
		return nil, err
	}

	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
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
	}

	return tlsCfg, nil
}

// BuildClientTLSConfig constructs a hardened tls.Config for the tunnel client.
func BuildClientTLSConfig(cfg config.TLSConfig, fallbackServerName string) (*tls.Config, error) {
	minVer, err := parseMinVersion(cfg.MinVersion)
	if err != nil {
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

	if cfg.CAFile != "" {
		pool, err := loadCertPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool

		// By default with a private CA, verify the CA chain, expiration, and
		// ServerAuth usage without forcing hostname/SAN matching.
		if !cfg.VerifyHostname && !cfg.InsecureSkipVerify {
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("tls: server presented no certificate")
				}
				certs := make([]*x509.Certificate, len(rawCerts))
				for i, raw := range rawCerts {
					c, err := x509.ParseCertificate(raw)
					if err != nil {
						return fmt.Errorf("tls: parse server certificate: %w", err)
					}
					certs[i] = c
				}
				intermediates := x509.NewCertPool()
				for _, ic := range certs[1:] {
					intermediates.AddCert(ic)
				}
				_, err := certs[0].Verify(x509.VerifyOptions{
					Roots:         pool,
					Intermediates: intermediates,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				})
				if err != nil {
					return fmt.Errorf("tls: verify server certificate against CA: %w", err)
				}
				return nil
			}
		}
	}

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}
