package multipath

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// ResolveRemotes resolves a list of host:port strings into concrete IPv4 and IPv6
// candidates across all enabled transports ("tcp" and/or "udp"), deduplicated by
// network and address. For domain names, at most maxIPsPerFamily unique IPs are
// retained per address family (IPv4 and IPv6), preferring already-active IPs in
// preferIPs to avoid thrashing on round-robin DNS.
func ResolveRemotes(ctx context.Context, remotes []string, transports []string, maxIPsPerFamily int, preferIPs map[string]bool) ([]Candidate, error) {
	cands, _, err := resolveRemotes(ctx, remotes, transports, maxIPsPerFamily, preferIPs)
	return cands, err
}

func resolveRemotes(ctx context.Context, remotes, transports []string, maxIPsPerFamily int, preferIPs map[string]bool) ([]Candidate, map[string]bool, error) {
	failed := make(map[string]bool)
	if len(transports) == 0 {
		transports = []string{"tcp", "udp"}
	}
	if maxIPsPerFamily <= 0 {
		maxIPsPerFamily = 2
	}
	var (
		result []Candidate
		seen   = make(map[string]bool)
		errs   []error
	)

	addIP := func(isV4 bool, ipStr, port, serverName, raw string) {
		addr := net.JoinHostPort(ipStr, port)
		for _, tr := range transports {
			var network string
			if isV4 {
				network = tr + "4"
			} else {
				network = tr + "6"
			}
			key := network + "|" + addr
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, Candidate{
				Key:        key,
				Transport:  tr,
				Network:    network,
				Address:    addr,
				ServerName: serverName,
				RawRemote:  raw,
			})
		}
	}

	for _, raw := range remotes {
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			failed[raw] = true
			errs = append(errs, fmt.Errorf("invalid remote %q: %w", raw, err))
			continue
		}

		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				addIP(true, ip4.String(), port, ip4.String(), raw)
			} else {
				addIP(false, ip.String(), port, ip.String(), raw)
			}
			continue
		}

		resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		cancel()
		if err != nil {
			failed[raw] = true
			errs = append(errs, fmt.Errorf("resolve %q: %w", host, err))
			continue
		}

		v4s, v6s := selectIPsPerFamily(addrs, maxIPsPerFamily, preferIPs)
		for _, ipStr := range v4s {
			addIP(true, ipStr, port, host, raw)
		}
		for _, ipStr := range v6s {
			addIP(false, ipStr, port, host, raw)
		}
	}

	return result, failed, errors.Join(errs...)
}

// selectIPsPerFamily deduplicates resolved IPs and caps each address family
// (IPv4 and IPv6) to limit entries, keeping any IPs present in preferIPs first.
func selectIPsPerFamily(addrs []net.IPAddr, limit int, preferIPs map[string]bool) (v4 []string, v6 []string) {
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	var allV4, allV6 []string

	for _, a := range addrs {
		if ip4 := a.IP.To4(); ip4 != nil {
			s := ip4.String()
			if !seenV4[s] {
				seenV4[s] = true
				allV4 = append(allV4, s)
			}
		} else {
			s := a.IP.String()
			if a.Zone != "" {
				s += "%" + a.Zone
			}
			if !seenV6[s] {
				seenV6[s] = true
				allV6 = append(allV6, s)
			}
		}
	}

	pick := func(all []string) []string {
		if limit <= 0 || len(all) <= limit {
			return all
		}
		out := make([]string, 0, limit)
		picked := make(map[string]bool, limit)
		for _, ip := range all {
			if preferIPs[ip] {
				out = append(out, ip)
				picked[ip] = true
				if len(out) == limit {
					return out
				}
			}
		}
		for _, ip := range all {
			if !picked[ip] {
				out = append(out, ip)
				if len(out) == limit {
					return out
				}
			}
		}
		return out
	}

	return pick(allV4), pick(allV6)
}
