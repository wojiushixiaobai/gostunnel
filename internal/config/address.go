package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Validate syntax only. DNS availability must not prevent startup.
func validateRemote(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid remote %q: %w", addr, err)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("invalid remote port in %q: expected 1..65535", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err == nil && (!strings.HasPrefix(addr, "[") || ip.Is6()) {
		return nil
	}
	if strings.HasPrefix(addr, "[") || !validHostname(host) {
		return fmt.Errorf("invalid remote host in %q", addr)
	}
	return nil
}

func validHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

type listenBinding struct {
	host  string
	owner string
}

// Group by protocol and numeric port. Port zero requests an independent
// ephemeral port. The OS remains authoritative for hostname aliases.
type listenSet map[string][]listenBinding

func (set listenSet) add(proto, addr, owner string) error {
	if err := ValidateListenAddr(addr); err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(port)
	if n == 0 {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	key := proto + "|" + strconv.Itoa(n)
	for _, prev := range set[key] {
		if listenOverlap(host, prev.host) {
			return fmt.Errorf("listen %s/%s conflicts with %s", proto, addr, prev.owner)
		}
	}
	set[key] = append(set[key], listenBinding{host, owner})
	return nil
}

func listenOverlap(a, b string) bool {
	// Empty hosts and [::] use the dual-stack listener. 0.0.0.0 uses tcp4/udp4.
	if a == b || a == "" || b == "" || a == "::" || b == "::" {
		return true
	}
	if b == "0.0.0.0" {
		a, b = b, a
	}
	return a == "0.0.0.0" && !strings.Contains(b, ":")
}
