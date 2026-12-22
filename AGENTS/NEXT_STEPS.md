# Next Steps — Implementation Record

Follow-up work beyond the earlier roadmap/hardening plans, executed in order.

## Status

| Item | Status | Where |
| ---- | ------ | ----- |
| 1 — UDP relay hardening | done | `src/lib.rs` (`handle_udp_associate`, `peer_addr`) |
| 2 — Graceful drain on shutdown | done | `src/lib.rs` (`ShutdownHandle`, `accept_loop`), `src/main.rs` (`drain_connections`) |
| 3 — Users-file reload + config file | done | `src/lib.rs` (`UserStore`), `src/main.rs` (`--config`, SIGHUP) |
| 4 — SOCKS4 / SOCKS4a | done | `src/lib.rs` (`parse_request_v4`, `read_request_v4`) |
| 5 — Non-blocking benchmark job | done | `.github/workflows/security.yml` |

## 1 — UDP relay hardening

- Replies are only forwarded from destinations the client actually sent to;
  destinations are tracked in a bounded `VecDeque` (`MAX_UDP_DESTINATIONS = 64`)
  so a client cannot inject unsolicited datagrams into its own association
  through a third socket, nor grow per-association memory without bound.
- The first datagram must come from the same host as the TCP control
  connection (`SOCKClient::peer_addr`, set by the shared accept loop), so
  another host cannot pin an unused relay before the client speaks.
- Covered by `tests/relay.rs::udp_reply_from_uncontacted_source_is_dropped` and
  `tests/socks5.rs::udp_first_datagram_must_come_from_control_connection_host`.

## 2 — Graceful drain on shutdown

- `ShutdownHandle` (`watch` channel) is shared by `Merino`/`SocksServer` and
  the shared `accept_loop`; triggering it closes every listener and wakes the
  accept loops immediately.
- `Stats::active_connections()` exposes the live connection count.
- `main.rs` handles SIGINT/SIGTERM in one task: stop accept loops, wait for
  active connections to reach zero up to `--shutdown-grace` (default 10s),
  then stop the actix system. A timeout logs a warning and stops anyway.
- Covered by unit tests and `tests/cli.rs` drain / grace-expiry tests.

## 3 — Users-file reload + config file

- `UserStore` is an `Arc<RwLock<{Arc<Vec<User>>, credential_width}>>`; the
  accept loop snapshots it per accepted connection, so `replace` applies to
  new connections without disturbing in-flight handshakes.
- `SIGHUP` re-reads the users CSV through the same permission/malformed checks
  and swaps the store atomically; failures log a warning and keep the old list.
- `--config <PATH>` loads a TOML file whose keys mirror the CLI flags. Merge
  precedence is explicit CLI flags > config file > built-in defaults; unknown
  keys and post-merge conflicts (`no_auth` + `users`, `quiet` + `verbosity`)
  fail startup.
- Covered by `tests/cli.rs` (`signal_hup_reloads_users_file`,
  `config_file_starts_the_server`) and `main.rs` unit tests.

## 4 — SOCKS4 / SOCKS4a

- `parse_request_v4` is a pure `&[u8]` parser (fixed header, NUL-terminated
  USERID, SOCKS4a domain for `0.0.0.x` destinations); `read_request_v4` frames
  it from the stream within the handshake timeout.
- Version dispatch lives in `SOCKClient::negotiate`. SOCKS4 is accepted only
  when `NoAuth` is among the configured methods; a USERPASS-only server replies
  `0x5B` and closes. Unsupported commands (`CD != 1`) reply `0x5B`.
- Replies are 8-byte SOCKS4 frames; SOCKS5 replies are unchanged.
- Covered by unit tests, property tests, the `parse_request_v4` fuzz target,
  and integration tests on both backends.

## 5 — Non-blocking benchmark job

- `.github/workflows/security.yml` gains a `bench` job on pull requests running
  `cargo bench --locked -- --quick` with `continue-on-error: true`, so numbers
  are visible in CI without gating merges.
