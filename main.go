package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"

	"gostunnel/internal/config"
	"gostunnel/internal/crypto"
	"gostunnel/internal/proxy"
)

// Overridden at build time via -ldflags "-X main.version=<tag-or-dev> -X main.commit=<short-commit>".
var (
	version = "dev"
	commit  = ""
)

func resolveVersion() string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" {
		v = "dev"
	}
	c := strings.TrimSpace(commit)
	if c == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && len(s.Value) > 0 {
					c = s.Value
					break
				}
			}
		}
	}
	if len(c) > 8 {
		c = c[:8]
	}
	if c == "" {
		c = "unknown"
	}
	return v + "-" + c
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "gencert":
		runGenCert(os.Args[2:])
		return
	case "-v", "--version":
		fmt.Println(resolveVersion())
		return
	case "-h", "--help":
		printUsage()
		return
	}

	fs := flag.NewFlagSet("gostunnel", flag.ExitOnError)
	fs.Usage = printUsage
	cfgPath := fs.String("config", "config.json", "path to JSON config file")
	logPath := fs.String("log", "", "optional log file path (overrides config log_file)")
	showVer := fs.Bool("version", false, "print version and exit")
	_ = fs.Parse(os.Args[1:])

	if *showVer {
		fmt.Println(resolveVersion())
		return
	}

	mode, err := detectConfigMode(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if mode == "server" {
		runServer(*cfgPath, *logPath)
	} else {
		runClient(*cfgPath, *logPath)
	}
}

func printUsage() {
	fmt.Println(`gostunnel - Minimal TLS/QUIC TCP/UDP Tunnel with Dual-Stack IPv4/IPv6 Failover

Usage:
  gostunnel --config <config.json> [--log <file.log>]
  gostunnel gencert [-out ./certs] [-days 365] [-hosts optional_list]
  gostunnel --version`)
}

func detectConfigMode(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var probe struct {
		Mode    string `json:"mode"`
		Servers []struct {
			Listen   string          `json:"listen"`
			Services json.RawMessage `json:"services"`
			Remotes  json.RawMessage `json:"remotes"`
			Forwards json.RawMessage `json:"forwards"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", fmt.Errorf("parse config %q: %w", path, err)
	}
	switch strings.ToLower(strings.TrimSpace(probe.Mode)) {
	case "server":
		return "server", nil
	case "client":
		return "client", nil
	case "":
		if len(probe.Servers) > 0 {
			first := probe.Servers[0]
			if len(first.Remotes) > 0 || len(first.Forwards) > 0 {
				return "client", nil
			}
			if first.Listen != "" || len(first.Services) > 0 {
				return "server", nil
			}
		}
		return "", fmt.Errorf("cannot determine mode from %q: set \"mode\" to \"server\" or \"client\"", path)
	default:
		return "", fmt.Errorf("unsupported mode %q in %q (expected \"server\" or \"client\")", probe.Mode, path)
	}
}

func newLogger(levelStr, logFile string) (*slog.Logger, func(), error) {
	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	var (
		w       io.Writer = os.Stdout
		cleanup           = func() {}
	)
	if logFile != "" {
		if dir := filepath.Dir(logFile); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, nil, fmt.Errorf("create log dir %q: %w", dir, err)
			}
		}
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, fmt.Errorf("open log file %q: %w", logFile, err)
		}
		w = f
		cleanup = func() { _ = f.Close() }
	}

	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), cleanup, nil
}

func reportStartupError(log *slog.Logger, logFile, message string, err error) {
	fmt.Fprintf(os.Stderr, "error: %s: %v\n", message, err)
	if logFile != "" {
		log.Error(message, "err", err)
	}
}

func runServer(cfgPath, logPath string) {
	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if logPath != "" {
		cfg.LogFile = logPath
	}

	log, closeLog, err := newLogger(cfg.LogLevel, cfg.LogFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer closeLog()

	srv, err := proxy.NewServer(cfg, log)
	if err != nil {
		reportStartupError(log, cfg.LogFile, "failed to initialize server", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Start(ctx); err != nil {
		reportStartupError(log, cfg.LogFile, "failed to start server", err)
		os.Exit(1)
	}

	<-ctx.Done()
	log.Info("shutting down server...")
	srv.Close()
}

func runClient(cfgPath, logPath string) {
	cfg, err := config.LoadClientConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if logPath != "" {
		cfg.LogFile = logPath
	}

	log, closeLog, err := newLogger(cfg.LogLevel, cfg.LogFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer closeLog()

	cli := proxy.NewClient(cfg, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := cli.Start(ctx); err != nil {
		reportStartupError(log, cfg.LogFile, "failed to start client", err)
		os.Exit(1)
	}

	<-ctx.Done()
	log.Info("shutting down client...")
	cli.Close()
}

func runGenCert(args []string) {
	fs := flag.NewFlagSet("gencert", flag.ExitOnError)
	outDir := fs.String("out", "./certs", "output directory for generated certificates")
	hosts := fs.String("hosts", "", "optional comma-separated hostnames/IPs (random if omitted)")
	days := fs.Int("days", 365, "certificate validity period in days")
	_ = fs.Parse(args)

	var hostList []string
	if strings.TrimSpace(*hosts) != "" {
		hostList = strings.Split(*hosts, ",")
	}
	if err := crypto.GenerateCerts(*outDir, hostList, *days); err != nil {
		fmt.Fprintf(os.Stderr, "gencert error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated random CA, server, and client certificates in %s\n", *outDir)
}
