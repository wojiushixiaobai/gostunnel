package config

import (
	"cmp"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// NormalizeListenAddr normalizes listen addresses:
//   - "8443"        -> ":8443" (dual-stack *:8443)
//   - "*:8443"      -> ":8443"
//   - ":8443"       -> ":8443"
//   - "0.0.0.0:8443" / "127.0.0.1:8443" / "[::]:8443" -> unchanged
func NormalizeListenAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, "*:") {
		return ":" + strings.TrimPrefix(addr, "*:")
	}
	if !strings.Contains(addr, ":") {
		return ":" + addr
	}
	return addr
}

// ValidateListenAddr verifies that a normalized listen address has a valid host:port.
func ValidateListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid listen port in %q", addr)
	}
	if host != "" && net.ParseIP(host) == nil {
		// Allow hostnames like "localhost", reject obvious garbage with spaces
		if strings.ContainsAny(host, " \t") {
			return fmt.Errorf("invalid listen host in %q", addr)
		}
	}
	return nil
}

// ListenNetwork returns "tcp4"/"udp4" for explicit IPv4 listen addresses,
// or baseProto ("tcp"/"udp") for wildcard / IPv6 dual-stack addresses.
func ListenNetwork(baseProto, addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil && host != "" {
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			return baseProto + "4"
		}
	}
	return baseProto
}

// Duration wraps time.Duration for clean JSON string serialization (e.g. "5s").
type Duration time.Duration

func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		*d = Duration(parsed)
		return nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err == nil {
		*d = Duration(ns)
		return nil
	}
	return fmt.Errorf("duration must be a string (e.g. \"5s\") or integer nanoseconds")
}

// TLSConfig holds TLS certificate and verification settings.
type TLSConfig struct {
	CertFile           string `json:"cert_file"`
	KeyFile            string `json:"key_file"`
	CAFile             string `json:"ca_file"`
	ServerName         string `json:"server_name,omitempty"`
	VerifyHostname     bool   `json:"verify_hostname,omitempty"` // explicit requirement, incompatible with insecure_skip_verify
	RequireClientCert  bool   `json:"require_client_cert"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	MinVersion         string `json:"min_version"` // "1.2" or "1.3" (default "1.3")
}

// TLSOverride inherits empty strings and omitted booleans from the shared TLS config.
type TLSOverride struct {
	CertFile           string `json:"cert_file,omitempty"`
	KeyFile            string `json:"key_file,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	MinVersion         string `json:"min_version,omitempty"`
	VerifyHostname     *bool  `json:"verify_hostname,omitempty"`
	RequireClientCert  *bool  `json:"require_client_cert,omitempty"`
	InsecureSkipVerify *bool  `json:"insecure_skip_verify,omitempty"`
}

func (base TLSConfig) withOverride(local *TLSOverride) TLSConfig {
	if local == nil {
		return base
	}
	base.CertFile = cmp.Or(local.CertFile, base.CertFile)
	base.KeyFile = cmp.Or(local.KeyFile, base.KeyFile)
	base.CAFile = cmp.Or(local.CAFile, base.CAFile)
	base.ServerName = cmp.Or(local.ServerName, base.ServerName)
	base.MinVersion = cmp.Or(local.MinVersion, base.MinVersion)
	if local.VerifyHostname != nil {
		base.VerifyHostname = *local.VerifyHostname
	}
	if local.RequireClientCert != nil {
		base.RequireClientCert = *local.RequireClientCert
	}
	if local.InsecureSkipVerify != nil {
		base.InsecureSkipVerify = *local.InsecureSkipVerify
	}
	return base
}

// ForwardRule defines a local port listener on the client mapped to a named server service.
type ForwardRule struct {
	Name   string `json:"name"`   // service name matching server's services[].name
	Proto  string `json:"proto"`  // "tcp" or "udp"
	Listen string `json:"listen"` // local listen address, e.g. "[::]:2222"
}

// ServiceRule defines a named backend target on the server.
type ServiceRule struct {
	Name   string `json:"name"`   // service name matching client's forwards[].name
	Proto  string `json:"proto"`  // "tcp" or "udp"
	Target string `json:"target"` // backend address, e.g. "127.0.0.1:22"
}

// ClientServerConfig defines a single remote server group and its local forwards.
type ClientServerConfig struct {
	Name            string        `json:"name,omitempty"`
	Remotes         []string      `json:"remotes"`
	Forwards        []ForwardRule `json:"forwards"`
	Transports      []string      `json:"transports,omitempty"`
	MaxIPsPerFamily int           `json:"max_ips_per_family,omitempty"`
	TLS             *TLSOverride  `json:"tls,omitempty"`
}

// ClientEndpointConfig is the resolved configuration for a single server group.
type ClientEndpointConfig struct {
	Name              string
	Remotes           []string
	Forwards          []ForwardRule
	Transports        []string
	MaxIPsPerFamily   int
	TLS               TLSConfig
	HeartbeatInterval Duration
	HeartbeatTimeout  Duration
	ReconnectMin      Duration
	ReconnectMax      Duration
	DialTimeout       Duration
	UDPTimeout        Duration
	SwitchThreshold   float64
	SwitchMinDelta    Duration
}

// ClientConfig configures the gostunnel client.
type ClientConfig struct {
	Servers           []ClientServerConfig `json:"servers"`
	Transports        []string             `json:"transports,omitempty"`         // default ["tcp", "udp"]
	MaxIPsPerFamily   int                  `json:"max_ips_per_family,omitempty"` // max resolved IPs per family (IPv4/IPv6) per domain, default 2
	TLS               TLSConfig            `json:"tls"`
	HeartbeatInterval Duration             `json:"heartbeat_interval"`
	HeartbeatTimeout  Duration             `json:"heartbeat_timeout"`
	ReconnectMin      Duration             `json:"reconnect_min"`
	ReconnectMax      Duration             `json:"reconnect_max"`
	DialTimeout       Duration             `json:"dial_timeout"`
	UDPTimeout        Duration             `json:"udp_timeout"`
	SwitchThreshold   float64              `json:"switch_threshold"`
	SwitchMinDelta    Duration             `json:"switch_min_delta"`
	LogLevel          string               `json:"log_level"`
	LogFile           string               `json:"log_file,omitempty"`
}

// ServerListenerConfig defines a single server tunnel listener and its allowed backend services.
type ServerListenerConfig struct {
	Name     string        `json:"name,omitempty"`
	Listen   string        `json:"listen"`
	Services []ServiceRule `json:"services"`
	TLS      *TLSOverride  `json:"tls,omitempty"`
}

// ServerEndpointConfig is the resolved configuration for a single server listener.
type ServerEndpointConfig struct {
	Name             string
	Listen           string
	Services         []ServiceRule
	TLS              TLSConfig
	HeartbeatTimeout Duration
	DialTimeout      Duration
	UDPTimeout       Duration
}

// ServerConfig configures the gostunnel server.
type ServerConfig struct {
	Servers          []ServerListenerConfig `json:"servers"`
	TLS              TLSConfig              `json:"tls"`
	HeartbeatTimeout Duration               `json:"heartbeat_timeout"`
	DialTimeout      Duration               `json:"dial_timeout"`
	UDPTimeout       Duration               `json:"udp_timeout"`
	LogLevel         string                 `json:"log_level"`
	LogFile          string                 `json:"log_file,omitempty"`
}

func (c *ClientConfig) ApplyDefaults() {
	if len(c.Transports) == 0 {
		c.Transports = []string{"tcp", "udp"}
	} else {
		for i := range c.Transports {
			c.Transports[i] = strings.ToLower(strings.TrimSpace(c.Transports[i]))
		}
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = Duration(5 * time.Second)
	}
	if c.HeartbeatTimeout == 0 {
		c.HeartbeatTimeout = Duration(12 * time.Second)
	}
	if c.ReconnectMin == 0 {
		c.ReconnectMin = Duration(1 * time.Second)
	}
	if c.ReconnectMax == 0 {
		c.ReconnectMax = Duration(30 * time.Second)
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = Duration(5 * time.Second)
	}
	if c.UDPTimeout == 0 {
		c.UDPTimeout = Duration(60 * time.Second)
	}
	if c.SwitchThreshold == 0 {
		c.SwitchThreshold = 0.20
	}
	if c.SwitchMinDelta == 0 {
		c.SwitchMinDelta = Duration(15 * time.Millisecond)
	}
	if c.MaxIPsPerFamily <= 0 {
		c.MaxIPsPerFamily = 2
	}
	if c.TLS.MinVersion == "" {
		c.TLS.MinVersion = "1.3"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}

	for i := range c.Servers {
		srv := &c.Servers[i]
		srv.Name = strings.TrimSpace(srv.Name)
		if srv.Name == "" {
			srv.Name = fmt.Sprintf("server-%d", i+1)
		}
		for j := range srv.Forwards {
			srv.Forwards[j].Proto = strings.ToLower(strings.TrimSpace(srv.Forwards[j].Proto))
			srv.Forwards[j].Name = strings.TrimSpace(srv.Forwards[j].Name)
			srv.Forwards[j].Listen = NormalizeListenAddr(srv.Forwards[j].Listen)
		}
		if len(srv.Transports) == 0 {
			srv.Transports = append([]string(nil), c.Transports...)
		} else {
			for j := range srv.Transports {
				srv.Transports[j] = strings.ToLower(strings.TrimSpace(srv.Transports[j]))
			}
		}
		if srv.MaxIPsPerFamily <= 0 {
			srv.MaxIPsPerFamily = c.MaxIPsPerFamily
		}
	}
}

// EffectiveServerConfig materializes a standalone ClientEndpointConfig for server index i
// by merging shared defaults with server-specific overrides.
func (c *ClientConfig) EffectiveServerConfig(i int) *ClientEndpointConfig {
	srv := c.Servers[i]
	return &ClientEndpointConfig{
		Name:              srv.Name,
		Forwards:          srv.Forwards,
		Remotes:           srv.Remotes,
		Transports:        srv.Transports,
		MaxIPsPerFamily:   srv.MaxIPsPerFamily,
		TLS:               c.TLS.withOverride(srv.TLS),
		HeartbeatInterval: c.HeartbeatInterval,
		HeartbeatTimeout:  c.HeartbeatTimeout,
		ReconnectMin:      c.ReconnectMin,
		ReconnectMax:      c.ReconnectMax,
		DialTimeout:       c.DialTimeout,
		UDPTimeout:        c.UDPTimeout,
		SwitchThreshold:   c.SwitchThreshold,
		SwitchMinDelta:    c.SwitchMinDelta,
	}
}

func (c *ClientConfig) Validate() error {
	if len(c.Servers) == 0 {
		return errors.New("at least one server must be configured in servers")
	}
	if _, err := ParseTLSMinVersion(c.TLS.MinVersion); err != nil {
		return err
	}
	seenServers := make(map[string]bool, len(c.Servers))
	seenListens := make(listenSet)

	for si, srv := range c.Servers {
		if srv.Name == "" {
			return fmt.Errorf("servers[%d]: name must not be empty", si)
		}
		if seenServers[srv.Name] {
			return fmt.Errorf("servers[%d]: duplicate server name %q", si, srv.Name)
		}
		seenServers[srv.Name] = true

		if len(srv.Remotes) == 0 {
			return fmt.Errorf("servers[%d] (%s): remotes must contain at least one server address", si, srv.Name)
		}
		for ri, remote := range srv.Remotes {
			if err := validateRemote(remote); err != nil {
				return fmt.Errorf("servers[%d] (%s) remotes[%d]: %w", si, srv.Name, ri, err)
			}
		}
		if len(srv.Forwards) == 0 {
			return fmt.Errorf("servers[%d] (%s): at least one forward rule must be specified", si, srv.Name)
		}
		for _, tr := range srv.Transports {
			if tr != "tcp" && tr != "udp" {
				return fmt.Errorf("servers[%d] (%s): unsupported transport %q (expected \"tcp\" or \"udp\")", si, srv.Name, tr)
			}
		}

		seenForwards := make(map[string]bool, len(srv.Forwards))
		for fi, f := range srv.Forwards {
			if f.Name == "" || len(f.Name) > 255 {
				return fmt.Errorf("servers[%d] (%s) forwards[%d]: name must be 1..255 bytes", si, srv.Name, fi)
			}
			if f.Proto != "tcp" && f.Proto != "udp" {
				return fmt.Errorf("servers[%d] (%s) forwards[%d] (%s): proto must be \"tcp\" or \"udp\", got %q", si, srv.Name, fi, f.Name, f.Proto)
			}
			if f.Listen == "" {
				return fmt.Errorf("servers[%d] (%s) forwards[%d] (%s): listen address must be specified", si, srv.Name, fi, f.Name)
			}
			if err := seenListens.add(f.Proto, f.Listen, srv.Name+"/"+f.Name); err != nil {
				return fmt.Errorf("servers[%d] (%s) forwards[%d] (%s): %w", si, srv.Name, fi, f.Name, err)
			}
			fkey := f.Proto + "|" + f.Name
			if seenForwards[fkey] {
				return fmt.Errorf("servers[%d] (%s) forwards[%d]: duplicate forward rule for %s/%s", si, srv.Name, fi, f.Proto, f.Name)
			}
			seenForwards[fkey] = true
		}

		effTLS := c.TLS.withOverride(srv.TLS)
		if _, err := ParseTLSMinVersion(effTLS.MinVersion); err != nil {
			return fmt.Errorf("servers[%d] (%s): %w", si, srv.Name, err)
		}
		if err := effTLS.ValidateClient(); err != nil {
			return fmt.Errorf("servers[%d] (%s): %w", si, srv.Name, err)
		}
	}

	if c.ReconnectMin <= 0 || c.ReconnectMax < c.ReconnectMin {
		return errors.New("reconnect_min must be positive and no greater than reconnect_max")
	}
	if c.SwitchThreshold <= 0 || c.SwitchThreshold > 1 {
		return errors.New("switch_threshold must be in (0, 1]")
	}
	if c.SwitchMinDelta < 0 {
		return errors.New("switch_min_delta must be non-negative")
	}
	if c.HeartbeatInterval.Duration() <= 0 {
		return errors.New("heartbeat_interval must be positive")
	}
	if c.HeartbeatTimeout.Duration() <= c.HeartbeatInterval.Duration() {
		return errors.New("heartbeat_timeout must be greater than heartbeat_interval")
	}
	return validateTimeouts(c.DialTimeout, c.UDPTimeout)
}

func validateTimeouts(dial, udp Duration) error {
	if dial <= 0 {
		return errors.New("dial_timeout must be positive")
	}
	if udp <= 0 {
		return errors.New("udp_timeout must be positive")
	}
	return nil
}

// ValidateClient checks the effective TLS settings after per-server overrides.
func (cfg TLSConfig) ValidateClient() error {
	if cfg.InsecureSkipVerify && cfg.VerifyHostname {
		return errors.New("tls.insecure_skip_verify conflicts with tls.verify_hostname")
	}
	if (cfg.CertFile != "") != (cfg.KeyFile != "") {
		return errors.New("tls.cert_file and tls.key_file must both be set")
	}
	return nil
}

// ParseTLSMinVersion resolves the minimum version for validation and TLS setup.
func ParseTLSMinVersion(v string) (uint16, error) {
	switch v {
	case "", "1.3":
		return tls.VersionTLS13, nil
	case "1.2":
		return tls.VersionTLS12, nil
	default:
		return 0, fmt.Errorf("unsupported tls.min_version %q (expected \"1.2\" or \"1.3\")", v)
	}
}

func (c *ServerConfig) ApplyDefaults() {
	if c.HeartbeatTimeout == 0 {
		c.HeartbeatTimeout = Duration(30 * time.Second)
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = Duration(5 * time.Second)
	}
	if c.UDPTimeout == 0 {
		c.UDPTimeout = Duration(60 * time.Second)
	}
	if c.TLS.MinVersion == "" {
		c.TLS.MinVersion = "1.3"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}

	for i := range c.Servers {
		srv := &c.Servers[i]
		srv.Name = strings.TrimSpace(srv.Name)
		if srv.Name == "" {
			srv.Name = fmt.Sprintf("server-%d", i+1)
		}
		srv.Listen = NormalizeListenAddr(srv.Listen)
		for j := range srv.Services {
			srv.Services[j].Proto = strings.ToLower(strings.TrimSpace(srv.Services[j].Proto))
			srv.Services[j].Name = strings.TrimSpace(srv.Services[j].Name)
		}
	}
}

// EffectiveServerConfig materializes a standalone ServerEndpointConfig for server index i
// by merging shared defaults with listener-specific overrides.
func (c *ServerConfig) EffectiveServerConfig(i int) *ServerEndpointConfig {
	srv := c.Servers[i]
	return &ServerEndpointConfig{
		Name:             srv.Name,
		Listen:           srv.Listen,
		Services:         srv.Services,
		TLS:              c.TLS.withOverride(srv.TLS),
		HeartbeatTimeout: c.HeartbeatTimeout,
		DialTimeout:      c.DialTimeout,
		UDPTimeout:       c.UDPTimeout,
	}
}

func (c *ServerConfig) Validate() error {
	if len(c.Servers) == 0 {
		return errors.New("at least one server must be configured in servers")
	}
	if _, err := ParseTLSMinVersion(c.TLS.MinVersion); err != nil {
		return err
	}
	seenServers := make(map[string]bool, len(c.Servers))
	seenListens := make(listenSet)

	for si := range c.Servers {
		eff := c.EffectiveServerConfig(si)
		if eff.Name == "" {
			return fmt.Errorf("servers[%d]: name must not be empty", si)
		}
		if seenServers[eff.Name] {
			return fmt.Errorf("servers[%d]: duplicate server name %q", si, eff.Name)
		}
		seenServers[eff.Name] = true

		if eff.Listen == "" {
			return fmt.Errorf("servers[%d] (%s): listen address must be specified", si, eff.Name)
		}
		if err := seenListens.add("tunnel", eff.Listen, eff.Name); err != nil {
			return fmt.Errorf("servers[%d] (%s): %w", si, eff.Name, err)
		}

		if len(eff.Services) == 0 {
			return fmt.Errorf("servers[%d] (%s): at least one service must be specified", si, eff.Name)
		}
		seenSvcs := make(map[string]bool, len(eff.Services))
		for fi, s := range eff.Services {
			if s.Name == "" || len(s.Name) > 255 {
				return fmt.Errorf("servers[%d] (%s) services[%d]: name must be 1..255 bytes", si, eff.Name, fi)
			}
			if s.Proto != "tcp" && s.Proto != "udp" {
				return fmt.Errorf("servers[%d] (%s) services[%d] (%s): proto must be \"tcp\" or \"udp\", got %q", si, eff.Name, fi, s.Name, s.Proto)
			}
			if s.Target == "" {
				return fmt.Errorf("servers[%d] (%s) services[%d] (%s): target address must be specified", si, eff.Name, fi, s.Name)
			}
			if err := validateRemote(s.Target); err != nil {
				return fmt.Errorf("servers[%d] (%s) services[%d] (%s): %w", si, eff.Name, fi, s.Name, err)
			}
			skey := s.Proto + "|" + s.Name
			if seenSvcs[skey] {
				return fmt.Errorf("servers[%d] (%s) services[%d]: duplicate service for %s/%s", si, eff.Name, fi, s.Proto, s.Name)
			}
			seenSvcs[skey] = true
		}

		if _, err := ParseTLSMinVersion(eff.TLS.MinVersion); err != nil {
			return fmt.Errorf("servers[%d] (%s): %w", si, eff.Name, err)
		}
		if eff.TLS.CertFile == "" || eff.TLS.KeyFile == "" {
			return fmt.Errorf("servers[%d] (%s): tls.cert_file and tls.key_file are required", si, eff.Name)
		}
		if eff.TLS.RequireClientCert && eff.TLS.CAFile == "" {
			return fmt.Errorf("servers[%d] (%s): tls.ca_file is required when tls.require_client_cert is true", si, eff.Name)
		}
	}

	if c.HeartbeatTimeout <= 0 {
		return errors.New("heartbeat_timeout must be positive")
	}
	return validateTimeouts(c.DialTimeout, c.UDPTimeout)
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ClientConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate client config: %w", err)
	}
	return &cfg, nil
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate server config: %w", err)
	}
	return &cfg, nil
}
