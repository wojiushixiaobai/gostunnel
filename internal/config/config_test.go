package config

import (
	"crypto/tls"
	"encoding/json"
	"testing"
)

func TestNormalizeAndValidateListenAddr(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantNet string
		wantErr bool
	}{
		{in: "8443", want: ":8443", wantNet: "tcp"},
		{in: "*:8443", want: ":8443", wantNet: "tcp"},
		{in: ":8443", want: ":8443", wantNet: "tcp"},
		{in: "0.0.0.0:8443", want: "0.0.0.0:8443", wantNet: "tcp4"},
		{in: "127.0.0.1:8443", want: "127.0.0.1:8443", wantNet: "tcp4"},
		{in: "[::]:8443", want: "[::]:8443", wantNet: "tcp"},
		{in: "[::1]:8443", want: "[::1]:8443", wantNet: "tcp"},
		{in: "99999", want: ":99999", wantErr: true},
		{in: "badport", want: ":badport", wantErr: true},
	}

	for _, tc := range cases {
		got := NormalizeListenAddr(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeListenAddr(%q) = %q, want %q", tc.in, got, tc.want)
			continue
		}
		err := ValidateListenAddr(got)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateListenAddr(%q) err=%v, wantErr=%v", got, err, tc.wantErr)
			continue
		}
		if !tc.wantErr {
			if netGot := ListenNetwork("tcp", got); netGot != tc.wantNet {
				t.Errorf("ListenNetwork(tcp, %q) = %q, want %q", got, netGot, tc.wantNet)
			}
		}
	}
}

func TestInvalidTimingSettings(t *testing.T) {
	for _, cfg := range []ClientConfig{
		{ReconnectMin: -1}, {ReconnectMin: 2, ReconnectMax: 1}, {DialTimeout: -1}, {UDPTimeout: -1},
		{SwitchThreshold: -0.1}, {SwitchThreshold: 1.1}, {SwitchMinDelta: -1},
	} {
		cfg.Servers = []ClientServerConfig{{
			Name:     "s1",
			Remotes:  []string{"127.0.0.1:443"},
			Forwards: []ForwardRule{{Name: "app", Proto: "tcp", Listen: "8080"}},
		}}
		cfg.ApplyDefaults()
		if cfg.Validate() == nil {
			t.Errorf("accepted invalid client settings: %+v", cfg)
		}
	}
	for _, cfg := range []ServerConfig{{HeartbeatTimeout: -1}, {DialTimeout: -1}, {UDPTimeout: -1}} {
		cfg.Servers = []ServerListenerConfig{{
			Name:     "s1",
			Listen:   "8080",
			Services: []ServiceRule{{Name: "web", Proto: "tcp", Target: "127.0.0.1:80"}},
		}}
		cfg.TLS = TLSConfig{CertFile: "cert", KeyFile: "key"}
		cfg.ApplyDefaults()
		if cfg.Validate() == nil {
			t.Errorf("accepted invalid server settings: %+v", cfg)
		}
	}
}

func TestMultiServerConfigValidation(t *testing.T) {
	cli := ClientConfig{
		Servers: []ClientServerConfig{
			{
				Name:     "hk01",
				Remotes:  []string{"127.0.0.1:8443"},
				Forwards: []ForwardRule{{Name: "ssh", Proto: "tcp", Listen: "2222"}},
			},
			{
				Name:     "jp01",
				Remotes:  []string{"127.0.0.2:8443"},
				Forwards: []ForwardRule{{Name: "ssh", Proto: "tcp", Listen: "*:2222"}},
			},
		},
	}
	cli.ApplyDefaults()
	if err := cli.Validate(); err == nil {
		t.Fatal("expected duplicate listen port across servers to fail validation")
	}

	cli.Servers[1].Forwards[0].Listen = "2223"
	cli.ApplyDefaults()
	if err := cli.Validate(); err != nil {
		t.Fatalf("expected valid multi-server config, got: %v", err)
	}

	// ServerConfig: duplicate listen port across listeners should fail.
	srv := ServerConfig{
		TLS: TLSConfig{CertFile: "cert", KeyFile: "key"},
		Servers: []ServerListenerConfig{
			{Name: "a", Listen: "8443", Services: []ServiceRule{{Name: "ssh", Proto: "tcp", Target: "127.0.0.1:22"}}},
			{Name: "b", Listen: "*:8443", Services: []ServiceRule{{Name: "ssh", Proto: "tcp", Target: "127.0.0.1:22"}}},
		},
	}
	srv.ApplyDefaults()
	if err := srv.Validate(); err == nil {
		t.Fatal("expected duplicate listen port across server listeners to fail validation")
	}
	srv.Servers[1].Listen = "9443"
	srv.ApplyDefaults()
	if err := srv.Validate(); err != nil {
		t.Fatalf("expected valid multi-listener server config, got: %v", err)
	}

	// Invalid service target (missing port) should fail validation.
	srvBadTarget := srv
	srvBadTarget.Servers = []ServerListenerConfig{
		{Name: "a", Listen: "8443", Services: []ServiceRule{{Name: "ssh", Proto: "tcp", Target: "127.0.0.1"}}},
	}
	srvBadTarget.ApplyDefaults()
	if err := srvBadTarget.Validate(); err == nil {
		t.Fatal("expected invalid service target without port to fail validation")
	}

	// Valid overrides must not hide an invalid global version.
	for i := range cli.Servers {
		cli.Servers[i].TLS = &TLSOverride{MinVersion: "1.2"}
		srv.Servers[i].TLS = &TLSOverride{MinVersion: "1.3"}
	}
	cli.TLS.MinVersion = "1.4"
	srv.TLS.MinVersion = "1.1"
	if err := cli.Validate(); err == nil {
		t.Fatal("accepted invalid global client TLS version")
	}
	if err := srv.Validate(); err == nil {
		t.Fatal("accepted invalid global server TLS version")
	}
	cli.TLS.MinVersion = "1.3"
	srv.TLS.MinVersion = "1.2"
	cli.Servers[1].TLS.MinVersion = "1.4"
	srv.Servers[1].TLS.MinVersion = "1.1"
	if err := cli.Validate(); err == nil {
		t.Fatal("accepted invalid client TLS override")
	}
	if err := srv.Validate(); err == nil {
		t.Fatal("accepted invalid listener TLS override")
	}
}

func TestParseTLSMinVersion(t *testing.T) {
	for input, want := range map[string]uint16{"": tls.VersionTLS13, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13} {
		if got, err := ParseTLSMinVersion(input); err != nil || got != want {
			t.Errorf("ParseTLSMinVersion(%q) = %d, %v, want %d", input, got, err, want)
		}
	}
}

func TestTLSInheritance(t *testing.T) {
	var server ServerConfig
	if err := json.Unmarshal([]byte(`{
 "tls":{"cert_file":"server.crt","key_file":"server.key","ca_file":"shared.ca","require_client_cert":true},
 "servers":[
 {"tls":{"cert_file":"alt.crt","key_file":"alt.key"}},
 {"tls":{"require_client_cert":false}},
 {}
 ]}`), &server); err != nil {
		t.Fatal(err)
	}
	server.ApplyDefaults()
	alt := server.EffectiveServerConfig(0).TLS
	if !alt.RequireClientCert || alt.CAFile != "shared.ca" || alt.CertFile != "alt.crt" || alt.KeyFile != "alt.key" || alt.MinVersion != "1.3" {
		t.Fatalf("listener override: %+v", alt)
	}
	if server.EffectiveServerConfig(1).TLS.RequireClientCert || server.EffectiveServerConfig(2).TLS != server.TLS {
		t.Fatal("explicit false or sibling inheritance failed")
	}

	var client ClientConfig
	if err := json.Unmarshal([]byte(`{
 "tls":{"cert_file":"client.crt","key_file":"client.key","ca_file":"shared.ca","verify_hostname":true,"min_version":"1.2"},
 "servers":[
 {"tls":{"server_name":"alt.example"}},
 {"tls":{"verify_hostname":false,"ca_file":"alt.ca","min_version":"1.3"}}
 ]}`), &client); err != nil {
		t.Fatal(err)
	}
	client.ApplyDefaults()
	want := client.TLS
	want.ServerName = "alt.example"
	if got := client.EffectiveServerConfig(0).TLS; got != want {
		t.Fatalf("client partial override: %+v", got)
	}
	want = client.TLS
	want.CAFile = "alt.ca"
	want.MinVersion = "1.3"
	want.VerifyHostname = false
	if got := client.EffectiveServerConfig(1).TLS; got != want {
		t.Fatalf("client explicit override: %+v", got)
	}
}

func TestRemoteAddresses(t *testing.T) {
	cfg := ClientConfig{Servers: []ClientServerConfig{{Remotes: []string{"localhost:1", "127.0.0.1:65535", "[::1]:443", "server.example.:8443"}, Forwards: []ForwardRule{{Name: "app", Proto: "tcp", Listen: "0"}}}}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"missingport", ":443", "server:", "server:0", "server:65536", "server:https", "server:+80", "bad host:443", "a..b:443", "127.0.0.999:443", "::1:443", "[x:y]:443", "[localhost]:443"} {
		cfg.Servers[0].Remotes = []string{addr}
		if cfg.Validate() == nil {
			t.Errorf("accepted remote %q", addr)
		}
	}
}

func TestListenOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b     string
		conflict bool
	}{
		{":8443", "[::]:8443", true}, {"[::]:8443", "127.0.0.1:8443", true},
		{"0.0.0.0:8443", "127.0.0.1:8443", true}, {"[::]:8443", "[::1]:8443", true},
		{"[::1]:8443", "[0:0:0:0:0:0:0:1]:08443", true},
		{"[::ffff:127.0.0.1]:8443", "127.0.0.1:8443", true},
		{"127.0.0.1:8443", "127.0.0.2:8443", false}, {"0.0.0.0:8443", "[::1]:8443", false},
		{":0", ":0", false}, {":8443", ":9443", false},
	} {
		for _, pair := range [][2]string{{tc.a, tc.b}, {tc.b, tc.a}} {
			seen := make(listenSet)
			if err := seen.add("tcp", pair[0], "a"); err != nil {
				t.Fatal(err)
			}
			if err := seen.add("tcp", pair[1], "b"); (err != nil) != tc.conflict {
				t.Errorf("%v conflict=%v, err=%v", pair, tc.conflict, err)
			}
			if err := seen.add("udp", pair[1], "c"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestEffectiveClientVerification(t *testing.T) {
	skip := true
	cfg := ClientConfig{TLS: TLSConfig{VerifyHostname: true}, Servers: []ClientServerConfig{{
		Remotes: []string{"localhost:443"}, Forwards: []ForwardRule{{Name: "app", Proto: "tcp", Listen: "8080"}},
		TLS: &TLSOverride{InsecureSkipVerify: &skip},
	}}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted conflicting inherited TLS verification options")
	}
	cfg.TLS.VerifyHostname = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.CertFile = "client.crt"
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted incomplete identity")
	}
	cfg.Servers[0].TLS.KeyFile = "client.key"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
