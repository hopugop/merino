```
                     _
 _ __ ___   ___ _ __(_)_ __   ___
| '_ ` _ \ / _ \ '__| | '_ \ / _ \
| | | | | |  __/ |  | | | | | (_) |
|_| |_| |_|\___|_|  |_|_| |_|\___/
```

**A `SOCKS5` Proxy server written in Rust**

[![Crates.io](https://img.shields.io/crates/v/merino.svg)](https://crates.io/crates/merino)
[![stego](https://docs.rs/merino/badge.svg)](https://docs.rs/merino)
[![License](https://img.shields.io/crates/l/merino.svg)](https://github.com/hopugop/merino/blob/master/LICENSE.md)
[![dependency status](https://deps.rs/repo/github/hopugop/merino/status.svg)](https://deps.rs/repo/github/hopugop/merino)

## 🎁 Features

- Written in **100% Safe Rust**
- Multi-threaded connection handler
- Lightweight (Less than 0.6% CPU usage while surfing the web/streaming YouTube)
- Standalone binary (no system dependencies)
- `1+ Gb/second` connection speeds (**On Gigabit LAN network over ethernet. Results may vary!**)
- Tunable logging (by flags or `RUST_LOG` environmental variable)
- `SOCKS5` Compatible Authentication methods:
  - `NoAuth`
  - Username & Password
  - `GSSAPI` Coming Soon!
- `SOCKS4` / `SOCKS4a` `CONNECT` support (when `NoAuth` is enabled)

## 📦 Installation & 🏃 Usage

### Installation

```bash
cargo install merino
```

OR

```bash
git clone https://github.com/hopugop/merino
cd merino
cargo install --path .
```

OR

```bash
docker image pull ghcr.io/hopugop/merino:latest
```

### Usage

```bash
# Start a SOCKS5 Proxy server listening on port 1080 without authentication
merino --no-auth

# Use username/password authentication and read users from users.csv
cp users.example.csv users.csv && chmod 600 users.csv
# edit users.csv with real credentials, then start the proxy
merino --users users.csv

# Reload users.csv without restarting (a bad reload keeps the previous list)
kill -HUP "$(pgrep merino)"

# Load defaults from a TOML config file; explicit flags override the file
merino --config merino.toml

# Give active connections 30s to finish after SIGINT/SIGTERM before exiting
merino --no-auth --shutdown-grace 30

# Display a help menu
merino --help
```

Example `merino.toml` (keys mirror the CLI flags; unknown keys are rejected):

```toml
ip = "127.0.0.1"
port = 1080
no_auth = true
max_connections = 1024
dns_cache_ttl = 60
dns_cache_entries = 512
stats_addr = "127.0.0.1:9090"
shutdown_grace = 10
```

`SOCKS4` and `SOCKS4a` clients can `CONNECT` when `NoAuth` is enabled; a
USERPASS-only server rejects version-4 requests rather than bypassing
authentication. On `SIGINT`/`SIGTERM`, merino stops accepting new connections
immediately and drains in-flight ones for up to `--shutdown-grace` seconds
(default 10).

OR

```bash
docker container run --pull=always --name=merino -p=8001:8001 ghcr.io/hopugop/merino:latest --no-auth --port=8001
```

## 🧪 Development

```bash
# Unit + integration tests (protocol parsing, NOAUTH/USERPASS, CONNECT relay)
cargo test

# End-to-end handshake/relay and per-stage parse/DNS/lookup benchmarks
cargo bench

# Lints
cargo clippy --all-targets

# Code coverage (HTML report in target/llvm-cov/html; install once with
# `cargo install cargo-llvm-cov`)
cargo llvm-cov --all-targets --html
```

### Performance builds

Release builds already use fat LTO, a single codegen unit, `panic = "abort"`
and `strip = true`. Additional compile-time optimisations:

- **CPU baseline:** `.cargo/config.toml` targets `x86-64-v2` for Linux x86-64
  (portable to ~2009+ CPUs); the Docker images are built per platform
  (`amd64`, `amd64/v2`, `amd64/v3`, `arm64`). Override with
  `RUSTFLAGS="-C target-cpu=native" cargo build --release` for a local build.
- **Allocator:** the binary uses `mimalloc` by default. Build with
  `cargo build --release --no-default-features` to compare with the system
  allocator.
- **PGO:** `packaging/pgo.sh` builds an instrumented binary, runs a workload
  (the release tests by default, or a command after `--`), and rebuilds with
  `-Cprofile-use`. Set `MERINO_TARGET_CPU` to control the CPU baseline.

See [`AGENTS/ROADMAP.md`](AGENTS/ROADMAP.md) for the detailed roadmap,
[`AGENTS/PLAN.md`](AGENTS/PLAN.md) for the implementation plan, and
[`AGENTS/HARDENING.md`](AGENTS/HARDENING.md) for the security/hardening plan
(fuzzing, property tests, Miri, ASan/TSan, supply-chain checks).

### Hardening / performance flags

Both are off by default; the defaults keep the previous behaviour exactly.

```bash
# Cap simultaneous connections per source IP (0 = unlimited)
merino --no-auth --max-connections-per-ip 64

# Cache successful DNS lookups for 60s, at most 512 names
merino --no-auth --dns-cache-ttl 60 --dns-cache-entries 512
```

The DNS cache trades DNS-rebinding fidelity for latency: `getaddrinfo` does not
expose record TTLs, so entries live for `--dns-cache-ttl` rather than the
authoritative TTL, and only successful lookups are stored.

## 📊 Observability

Merino embeds a read-only HTTP service with real-time statistics — connected
clients, DNS cache activity, traffic and error counters — served by the same
binary. It is off by default:

```bash
# Serve the dashboard + JSON API on 127.0.0.1:9090
merino --no-auth --stats-addr 127.0.0.1:9090
```

`--stats-addr` accepts an IP literal or a hostname (resolved once at startup),
so a Tailscale DNS name works too:

```bash
# Serve on every address this node's tailscale name resolves to
merino --no-auth --stats-addr ${TAILSCALE_HOSTNAME}:9090
```

| Endpoint  | Purpose                                                    |
| --------- | ---------------------------------------------------------- |
| `GET /`   | Self-contained HTML dashboard (polling, no external assets) |
| `GET /stats` | JSON snapshot: server, connections, DNS cache, traffic, errors |
| `GET /clients` | Live per-connection rows (peer, state, command, bytes)    |
| `GET /healthz` | Plain-text liveness check for load balancers             |

`/stats` and `/clients` support `ETag` / `If-None-Match` conditional requests,
so an idle dashboard costs nothing. When a loopback bind is not enough:

```bash
# Require a bearer token whenever the listener is exposed
merino --no-auth --stats-addr 0.0.0.0:9090 --stats-token <TOKEN>
```

The statistics are collected with atomic counters and two `Mutex`-guarded map
touches per connection; relayed byte counts are added once per relay, never per
byte. See [`AGENTS/STATS_WEB_SERVICE_PLAN.md`](AGENTS/STATS_WEB_SERVICE_PLAN.md)
for the design.

# 🚥 Roadmap

- [x] IPV6 Support
- [ ] `SOCKS5` Authentication Methods
  - [x] `NOAUTH`
  - [x] `USERPASS`
  - [ ] `GSSAPI` Coming Soon!
- [ ] Custom plugin/middleware support
- [ ] `SOCKS5` Commands
  - [x] `CONNECT`
  - [x] `BIND`
  - [x] `ASSOCIATE`
- [x] Benchmarks & Unit tests
- [x] [Actix](https://github.com/actix-rs/actix) based backend
- [x] `SOCKS4`/`SOCKS4a` Support
