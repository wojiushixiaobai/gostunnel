package config

import (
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
	VerifyHostname     bool   `json:"verify_hostname,omitempty"`
	RequireClientCert  bool   `json:"require_client_cert"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	MinVersion         string `json:"min_version"` // "1.2" or "1.3" (default "1.3")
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

// ClientConfig configures the gostunnel client.
type ClientConfig struct {
	Forwards []ForwardRule `json:"forwards"`
	// Optional single-port shorthand fields (auto-converted to Forwards if Forwards is empty).
	ListenTCP string `json:"listen_tcp,omitempty"`
	ListenUDP string `json:"listen_udp,omitempty"`

	Remotes           []string  `json:"remotes"`
	Transports        []string  `json:"transports,omitempty"`         // default ["tcp", "udp"]
	MaxIPsPerFamily   int       `json:"max_ips_per_family,omitempty"` // max resolved IPs per family (IPv4/IPv6) per domain, default 2
	TLS               TLSConfig `json:"tls"`
	HeartbeatInterval Duration  `json:"heartbeat_interval"`
	HeartbeatTimeout  Duration  `json:"heartbeat_timeout"`
	ReconnectMin      Duration  `json:"reconnect_min"`
	ReconnectMax      Duration  `json:"reconnect_max"`
	DialTimeout       Duration  `json:"dial_timeout"`
	UDPTimeout        Duration  `json:"udp_timeout"`
	SwitchThreshold   float64   `json:"switch_threshold"`
	SwitchMinDelta    Duration  `json:"switch_min_delta"`
	LogLevel          string    `json:"log_level"`
	LogFile           string    `json:"log_file,omitempty"`
}

// ServerConfig configures the gostunnel server.
type ServerConfig struct {
	Listen   string        `json:"listen"`
	Services []ServiceRule `json:"services"`
	// Optional single-port shorthand fields (auto-converted to Services if Services is empty).
	TargetTCP string `json:"target_tcp,omitempty"`
	TargetUDP string `json:"target_udp,omitempty"`

	TLS              TLSConfig `json:"tls"`
	HeartbeatTimeout Duration  `json:"heartbeat_timeout"`
	DialTimeout      Duration  `json:"dial_timeout"`
	UDPTimeout       Duration  `json:"udp_timeout"`
	LogLevel         string    `json:"log_level"`
	LogFile          string    `json:"log_file,omitempty"`
}

func (c *ClientConfig) ApplyDefaults() {
	if len(c.Forwards) == 0 {
		if c.ListenTCP != "" {
			c.Forwards = append(c.Forwards, ForwardRule{Name: "default", Proto: "tcp", Listen: c.ListenTCP})
		}
		if c.ListenUDP != "" {
			c.Forwards = append(c.Forwards, ForwardRule{Name: "default", Proto: "udp", Listen: c.ListenUDP})
		}
	}
	for i := range c.Forwards {
		c.Forwards[i].Proto = strings.ToLower(strings.TrimSpace(c.Forwards[i].Proto))
		c.Forwards[i].Name = strings.TrimSpace(c.Forwards[i].Name)
		c.Forwards[i].Listen = NormalizeListenAddr(c.Forwards[i].Listen)
	}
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
}

func (c *ClientConfig) Validate() error {
	if len(c.Forwards) == 0 {
		return errors.New("at least one forward rule must be specified in forwards")
	}
	seen := make(map[string]bool, len(c.Forwards))
	for i, f := range c.Forwards {
		if f.Name == "" || len(f.Name) > 255 {
			return fmt.Errorf("forwards[%d]: name must be 1..255 bytes", i)
		}
		if f.Proto != "tcp" && f.Proto != "udp" {
			return fmt.Errorf("forwards[%d] (%s): proto must be \"tcp\" or \"udp\", got %q", i, f.Name, f.Proto)
		}
		if f.Listen == "" {
			return fmt.Errorf("forwards[%d] (%s): listen address must be specified", i, f.Name)
		}
		if err := ValidateListenAddr(f.Listen); err != nil {
			return fmt.Errorf("forwards[%d] (%s): %w", i, f.Name, err)
		}
		key := f.Proto + "|" + f.Name
		if seen[key] {
			return fmt.Errorf("forwards[%d]: duplicate forward rule for %s/%s", i, f.Proto, f.Name)
		}
		seen[key] = true
	}
	if len(c.Remotes) == 0 {
		return errors.New("remotes must contain at least one server address")
	}
	for _, tr := range c.Transports {
		if tr != "tcp" && tr != "udp" {
			return fmt.Errorf("unsupported transport %q (expected \"tcp\" or \"udp\")", tr)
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

func (c *ServerConfig) ApplyDefaults() {
	c.Listen = NormalizeListenAddr(c.Listen)
	if len(c.Services) == 0 {
		if c.TargetTCP != "" {
			c.Services = append(c.Services, ServiceRule{Name: "default", Proto: "tcp", Target: c.TargetTCP})
		}
		if c.TargetUDP != "" {
			c.Services = append(c.Services, ServiceRule{Name: "default", Proto: "udp", Target: c.TargetUDP})
		}
	}
	for i := range c.Services {
		c.Services[i].Proto = strings.ToLower(strings.TrimSpace(c.Services[i].Proto))
		c.Services[i].Name = strings.TrimSpace(c.Services[i].Name)
	}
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
}

func (c *ServerConfig) Validate() error {
	if c.Listen == "" {
		return errors.New("listen address must be specified")
	}
	if err := ValidateListenAddr(c.Listen); err != nil {
		return err
	}
	if len(c.Services) == 0 {
		return errors.New("at least one service must be specified in services")
	}
	seen := make(map[string]bool, len(c.Services))
	for i, s := range c.Services {
		if s.Name == "" || len(s.Name) > 255 {
			return fmt.Errorf("services[%d]: name must be 1..255 bytes", i)
		}
		if s.Proto != "tcp" && s.Proto != "udp" {
			return fmt.Errorf("services[%d] (%s): proto must be \"tcp\" or \"udp\", got %q", i, s.Name, s.Proto)
		}
		if s.Target == "" {
			return fmt.Errorf("services[%d] (%s): target address must be specified", i, s.Name)
		}
		key := s.Proto + "|" + s.Name
		if seen[key] {
			return fmt.Errorf("services[%d]: duplicate service for %s/%s", i, s.Proto, s.Name)
		}
		seen[key] = true
	}
	if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return errors.New("tls.cert_file and tls.key_file are required for server")
	}
	if c.TLS.RequireClientCert && c.TLS.CAFile == "" {
		return errors.New("tls.ca_file is required when tls.require_client_cert is true")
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
