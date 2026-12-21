package config

import "testing"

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
		cfg.ListenTCP = "8080"
		cfg.Remotes = []string{"127.0.0.1:443"}
		cfg.ApplyDefaults()
		if cfg.Validate() == nil {
			t.Errorf("accepted invalid client settings: %+v", cfg)
		}
	}
	for _, cfg := range []ServerConfig{{HeartbeatTimeout: -1}, {DialTimeout: -1}, {UDPTimeout: -1}} {
		cfg.Listen = "8080"
		cfg.TargetTCP = "127.0.0.1:80"
		cfg.TLS = TLSConfig{CertFile: "cert", KeyFile: "key"}
		cfg.ApplyDefaults()
		if cfg.Validate() == nil {
			t.Errorf("accepted invalid server settings: %+v", cfg)
		}
	}
}
