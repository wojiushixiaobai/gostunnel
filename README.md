# gostunnel

Minimal stunnel-like encrypted tunnel written in Go, focused strictly on **multi-port TCP and UDP** forwarding.

## Features

- **Multi-Port TCP & UDP Forwarding**: Forward any number of TCP/UDP ports over independent encrypted tunnel pools for each server group using named service routing (`forwards` on client, `services` allowlist on server).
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

2. Start the server and client in separate terminals from the project directory.

```bash
./bin/gostunnel --config config-server-example.json
```

```bash
./bin/gostunnel --config config-client-example.json
```

The examples use the same generated certificates for both listeners. The client forwards local TCP ports 2222 and 2223 to the SSH service through tunnel ports 8443 and 9443 respectively. Set the backend targets to services running on your server.

## Per-server settings

Each entry in `servers` inherits the top-level TLS settings. Set individual fields in the entry's `tls` object to override them. Omitted booleans inherit their global value, and explicit `false` overrides `true`. Empty strings inherit the global value.

For example, to use a second certificate on the `alt` listener, add this field to its entry after provisioning the files. The global client CA and `require_client_cert` setting still apply.

```json
{
  "tls": {
    "cert_file": "certs/alt-server.crt",
    "key_file": "certs/alt-server.key"
  }
}
```

## Test

```bash
go test -v ./...
```
