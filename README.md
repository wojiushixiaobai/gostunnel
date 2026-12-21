# gostunnel

Minimal stunnel-like encrypted tunnel written in Go (zero external dependencies), focused strictly on **multi-port TCP and UDP** forwarding.

## Features

- **Multi-Port TCP & UDP Forwarding**: Forward any number of TCP/UDP ports over a single shared encrypted tunnel pool using named service routing (`forwards` on client, `services` allowlist on server).
- **TLS 1.3 Encryption & mTLS**: Certificate-based encryption with server verification and optional client certificate authentication (`require_client_cert`), plus built-in `gencert` command.
- **Accelerated Multiplexing**: Persistent TLS tunnels with 0-RTT multiplexed TCP streams and self-routing UDP datagrams (`TCP_NODELAY`, prioritized heartbeat frames).
- **Dual-Stack IPv4 / IPv6 Multi-Path Failover**: Resolves hostnames and explicit IPv4/IPv6 remotes into concurrent `tcp4`/`tcp6` paths, measures live RTT via heartbeats, routes traffic over the fastest path, and keeps slower paths as warm standbys for instant failover.
- **Heartbeat & Auto-Reconnect**: Active PING/PONG heartbeat detection with timeout cleanup and exponential-backoff reconnection with jitter.

## Build

```bash
go build -trimpath -ldflags="-s -w" -o bin/gostunnel .
# Cross-compile for linux/amd64:
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/gostunnel-linux-amd64 .
```

## Quick Start

1. Generate random CA, server, and client certificates (no `-hosts` required; client verifies CA signature without enforcing hostname match):

```bash
./bin/gostunnel gencert -out ./certs
```

2. Copy `config-server-example.json` or `config-client-example.json` to `config.json` and start:

```bash
./bin/gostunnel --config config.json
```

## Test

```bash
go test -v ./...
```
