package multipath

import (
	"net"
	"testing"
	"time"

	"gostunnel/internal/config"
	"gostunnel/internal/tunnel"
)

func TestSelectIPsPerFamily(t *testing.T) {
	addrs := []net.IPAddr{
		{IP: net.ParseIP("1.1.1.1")},
		{IP: net.ParseIP("1.1.1.2")},
		{IP: net.ParseIP("1.1.1.3")},
		{IP: net.ParseIP("1.1.1.4")},
		{IP: net.ParseIP("2001:db8::1")},
		{IP: net.ParseIP("2001:db8::2")},
		{IP: net.ParseIP("2001:db8::3")},
		{IP: net.ParseIP("2001:db8::4")},
		{IP: net.ParseIP("2001:db8::5")},
	}

	// Default cap of 2 per family without preferences
	v4, v6 := selectIPsPerFamily(addrs, 2, nil)
	if len(v4) != 2 || len(v6) != 2 {
		t.Fatalf("expected 2 v4 and 2 v6, got v4=%v v6=%v", v4, v6)
	}
	if v4[0] != "1.1.1.1" || v4[1] != "1.1.1.2" {
		t.Fatalf("unexpected v4 order: %v", v4)
	}
	if v6[0] != "2001:db8::1" || v6[1] != "2001:db8::2" {
		t.Fatalf("unexpected v6 order: %v", v6)
	}

	// Preserve existing active IPs even when DNS rotates order
	prefer := map[string]bool{
		"1.1.1.4":     true,
		"2001:db8::5": true,
		"2001:db8::3": true,
	}
	v4, v6 = selectIPsPerFamily(addrs, 2, prefer)
	if len(v4) != 2 || v4[0] != "1.1.1.4" || v4[1] != "1.1.1.1" {
		t.Fatalf("expected preferred v4 kept, got %v", v4)
	}
	if len(v6) != 2 || v6[0] != "2001:db8::3" || v6[1] != "2001:db8::5" {
		t.Fatalf("expected preferred v6 kept, got %v", v6)
	}
}

func TestResolutionFailureSchedulesRetry(t *testing.T) {
	m := NewManager(&config.ClientEndpointConfig{Remotes: []string{"invalid host:443"}}, nil, nil)
	m.ctx = t.Context()
	for i := 0; i < 2; i++ {
		if err := m.refreshCandidates(); err == nil {
			t.Fatal("expected DNS failure")
		}
		select {
		case <-m.refreshCh:
		default:
			t.Fatal("missing retry after failed resolution")
		}
	}
}

func testPath(t *testing.T, raw string, rtt time.Duration) *pathEntry {
	t.Helper()
	a, b := net.Pipe()
	s := tunnel.NewSession(a, tunnel.SessionOptions{})
	t.Cleanup(func() { s.Close(); b.Close() })
	return &pathEntry{cand: Candidate{RawRemote: raw}, cancel: func() {}, session: s, initialRTT: rtt}
}

func TestPartialResolutionKeepsOnlyFailedRemoteAndCurrentAddresses(t *testing.T) {
	const bad = "invalid host:443"
	const good = "127.0.0.1:443"
	m := NewManager(&config.ClientEndpointConfig{Remotes: []string{bad, good}, Transports: []string{"tcp"}}, nil, nil)
	m.ctx = t.Context()
	keep := testPath(t, bad, time.Millisecond)
	stale := testPath(t, good, time.Millisecond)
	m.paths["old"] = keep
	m.paths["stale"] = stale
	m.paths["tcp4|"+good] = testPath(t, good, time.Second)
	m.primary = keep
	if err := m.refreshCandidates(); err == nil {
		t.Fatal("expected partial failure")
	}
	if !keep.session.IsAlive() || m.primary != keep || m.paths["old"] != keep {
		t.Fatal("lost healthy primary on DNS error")
	}
	if stale.session.IsAlive() || m.paths["stale"] != nil {
		t.Fatal("stale address retained after successful resolution")
	}
}

func TestSwitchOnlyOnConsecutiveStandbySamples(t *testing.T) {
	m := NewManager(&config.ClientEndpointConfig{SwitchThreshold: 0.2, SwitchMinDelta: config.Duration(time.Millisecond)}, nil, nil)
	primary := testPath(t, "primary", 100*time.Millisecond)
	a := testPath(t, "a", 40*time.Millisecond)
	b := testPath(t, "b", 50*time.Millisecond)
	m.paths = map[string]*pathEntry{"p": primary, "a": a, "b": b}
	m.primary = primary
	m.reevaluateLocked(a.session)
	m.reevaluateLocked(primary.session)
	if m.primary != primary {
		t.Fatal("unrelated sample counted")
	}
	a.initialRTT = 60 * time.Millisecond
	m.reevaluateLocked(b.session)
	a.initialRTT = 40 * time.Millisecond
	m.reevaluateLocked(a.session)
	if m.primary != primary {
		t.Fatal("switched on nonconsecutive samples")
	}
	m.reevaluateLocked(a.session)
	if m.primary != a {
		t.Fatal("did not promote after two consecutive samples")
	}
}

func TestStartDoesNotWaitForInitialResolution(t *testing.T) {
	m := NewManager(&config.ClientEndpointConfig{}, nil, nil)
	// Block refreshCandidates before it can perform a real lookup.
	m.mu.Lock()
	started := make(chan error, 1)
	go func() { started <- m.Start(t.Context()) }()
	select {
	case err := <-started:
		m.mu.Unlock()
		m.Close()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		m.mu.Unlock()
		<-started
		m.Close()
		t.Fatal("Start blocked on initial resolution")
	}
}

func TestRawRemoteForSession(t *testing.T) {
	m := NewManager(&config.ClientEndpointConfig{}, nil, nil)
	p := testPath(t, "relay.example:55550", time.Millisecond)
	m.paths["tcp4|1.1.1.1:55550"] = p
	if got := m.RawRemoteForSession(p.session); got != "relay.example:55550" {
		t.Fatalf("unexpected raw remote: %q", got)
	}
	if got := m.RawRemoteForSession(nil); got != "" {
		t.Fatalf("expected empty raw remote for nil session, got %q", got)
	}
	other := testPath(t, "other:55550", time.Millisecond)
	if got := m.RawRemoteForSession(other.session); got != "" {
		t.Fatalf("expected empty raw remote for unknown session, got %q", got)
	}
}
