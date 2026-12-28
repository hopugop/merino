use std::net::SocketAddr;
use std::net::ToSocketAddrs;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

const BIN: &str = env!("CARGO_BIN_EXE_merino");
const START_TIMEOUT: Duration = Duration::from_secs(10);

fn write_users_file(name: &str, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path =
        std::env::temp_dir().join(format!("merino-cli-test-{}-{name}.csv", std::process::id()));
    std::fs::write(&path, "username,password\nalice,secret\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn spawn(args: &[&str], rust_log: Option<&str>) -> Child {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match rust_log {
        Some(filter) => cmd.env("RUST_LOG", filter),
        None => cmd.env_remove("RUST_LOG"),
    };
    cmd.spawn().expect("failed to spawn merino")
}

/// Read stderr lines until the "Listening on <addr>" announcement, returning
/// the parsed address and every line seen so far (race-free startup on
/// `--port 0`).
async fn wait_until_listening(child: &mut Child) -> (SocketAddr, Vec<String>) {
    let stderr = child.stderr.as_mut().expect("stderr not piped");
    let mut lines = BufReader::new(stderr).lines();
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        let line = timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            lines.next_line(),
        )
        .await
        .expect("merino did not start listening in time")
        .expect("stderr read failed")
        .expect("stderr closed before merino started");
        seen.push(line.clone());
        if let Some(rest) = line.split("Listening on ").nth(1) {
            let addr = rest
                .split_whitespace()
                .next()
                .unwrap_or_else(|| panic!("no address in log line: {line}"));
            return (
                addr.parse()
                    .unwrap_or_else(|e| panic!("unparsable listen address {addr:?}: {e}")),
                seen,
            );
        }
    }
}

async fn wait_for_stdout_line(child: &mut Child, needle: &str) -> String {
    let stdout = child.stdout.as_mut().expect("stdout not piped");
    let mut lines = BufReader::new(stdout).lines();
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        let line = timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            lines.next_line(),
        )
        .await
        .expect("merino did not print the expected line in time")
        .expect("stdout read failed")
        .expect("stdout closed before merino printed the expected line");
        if line.contains(needle) {
            return line;
        }
    }
}

async fn greet_noauth(addr: SocketAddr) {
    let mut stream = timeout(START_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .expect("connect timed out")
        .expect("connect failed");
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
}

/// Connect to `addr`, retrying until it accepts.
///
/// The stats listener binds *after* the SOCKS one inside main, so a test that
/// sees the SOCKS "Listening on" line may still hit a not-yet-bound stats
/// port; retrying removes that startup race.
async fn connect_with_retry(addr: SocketAddr) -> tokio::net::TcpStream {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return stream,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("connect to {addr} failed: {e}"),
        }
    }
}

/// Ask a running server to stop via a signal and assert it exits cleanly.
async fn stop_with(child: &mut Child, signal: &str) {
    let pid = child
        .id()
        .expect("child should still be running")
        .to_string();
    let flag = format!("-{signal}");
    let signalled = Command::new("kill")
        .args([&flag, &pid])
        .status()
        .await
        .expect("failed to signal merino");
    assert!(signalled.success(), "kill {flag} failed");
    let status = timeout(START_TIMEOUT, child.wait())
        .await
        .expect("merino did not exit after the signal")
        .unwrap();
    assert!(status.success(), "merino should exit cleanly on {signal}");
}

async fn terminate(child: &mut Child) {
    stop_with(child, "TERM").await;
}

/// Send a signal without waiting for the child to exit.
async fn send_signal(child: &Child, signal: &str) {
    let pid = child
        .id()
        .expect("child should still be running")
        .to_string();
    let flag = format!("-{signal}");
    let signalled = Command::new("kill")
        .args([&flag, &pid])
        .status()
        .await
        .expect("failed to signal merino");
    assert!(signalled.success(), "kill {flag} failed");
}

/// Attempt a USERPASS authentication, returning true when accepted.
async fn userpass_accepted(addr: SocketAddr, user: &str, pass: &str) -> bool {
    let Ok(Ok(mut stream)) = timeout(START_TIMEOUT, tokio::net::TcpStream::connect(addr)).await
    else {
        return false;
    };
    if stream.write_all(&[0x05, 0x01, 0x02]).await.is_err() {
        return false;
    }
    let mut resp = [0u8; 2];
    if stream.read_exact(&mut resp).await.is_err() || resp != [0x05, 0x02] {
        return false;
    }
    let mut frame = vec![0x01, user.len() as u8];
    frame.extend_from_slice(user.as_bytes());
    frame.push(pass.len() as u8);
    frame.extend_from_slice(pass.as_bytes());
    if stream.write_all(&frame).await.is_err() {
        return false;
    }
    let mut status = [0u8; 2];
    if stream.read_exact(&mut status).await.is_err() {
        return false;
    }
    status == [0x01, 0x00]
}

/// Spawn a local TCP echo server returning its address.
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Open a no-auth CONNECT tunnel through the proxy to `target`.
async fn open_relay(proxy: SocketAddr, target: SocketAddr) -> tokio::net::TcpStream {
    let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "CONNECT failed");
    stream
}

#[tokio::test]
async fn version_and_help_succeed() {
    let out = Command::new(BIN).arg("--version").output().await.unwrap();
    assert!(out.status.success());

    let out = Command::new(BIN).arg("--help").output().await.unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("SOCKS5"));
}

#[tokio::test]
async fn conflicting_flags_fail() {
    let out = Command::new(BIN)
        .args(["--no-auth", "--users", "u.csv"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());

    let out = Command::new(BIN)
        .args(["--no-auth", "-v", "-q"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
}

#[tokio::test]
async fn noauth_binary_starts_serves_and_stops() {
    let mut child = spawn(&["--port", "0", "--no-auth", "-v"], Some("merino=info"));
    let (addr, lines) = wait_until_listening(&mut child).await;

    // RUST_LOG takes precedence over the verbosity flags, and says so.
    assert!(
        lines
            .iter()
            .any(|l| l.contains("overriden by environmental")),
        "expected RUST_LOG override warning, got: {lines:?}"
    );

    greet_noauth(addr).await;
    terminate(&mut child).await;
}

#[tokio::test]
async fn startup_prints_ready_message_with_build_info() {
    let mut command = Command::new(BIN);
    command
        .args(["--port", "0", "--no-auth"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .env("RUST_LOG", "merino=warn")
        .kill_on_drop(true);
    let mut child = command.spawn().expect("failed to spawn merino");
    let ready = wait_for_stdout_line(&mut child, "Merino ready").await;
    let body = ready
        .split("Merino ready: ")
        .nth(1)
        .expect("ready message missing payload");
    let parts: Vec<&str> = body.split(", ").collect();
    assert_eq!(parts.len(), 3, "unexpected ready message: {ready}");

    let time = parts[0]
        .strip_prefix("build time ")
        .expect("missing build time label");
    assert_eq!(time.len(), 20, "unexpected build time: {time}");
    assert!(time.ends_with('Z'), "build time should be UTC: {time}");
    assert!(time.contains('T'), "build time should be ISO 8601: {time}");

    let id = parts[1]
        .strip_prefix("build id ")
        .expect("missing build id label");
    assert!(!id.is_empty() && id != "unknown", "missing build id: {id}");
    assert!(
        id.chars().all(|c| c.is_ascii_hexdigit()),
        "unexpected build id: {id}"
    );

    let commit = parts[2]
        .strip_prefix("commit ")
        .expect("missing commit label");
    assert_eq!(commit.len(), 7, "commit should be short form: {commit}");
    assert!(
        commit.chars().all(|c| c.is_ascii_hexdigit()),
        "unexpected commit: {commit}"
    );

    terminate(&mut child).await;
}

#[tokio::test]
async fn dns_cache_flag_serves_repeated_domain_connects() {
    // Port 1 is privileged and nothing listens there, so the CONNECT reply is
    // a refusal rather than a timeout; resolution still has to succeed.
    // Using a fixed low port avoids borrowing from the ephemeral pool that
    // other tests bind and drop.
    let dead: u16 = 1;

    let mut child = spawn(&["--port", "0", "--no-auth", "--dns-cache-ttl", "60"], None);
    let (addr, _lines) = wait_until_listening(&mut child).await;

    // The second CONNECT of the same name is answered from the cache and must
    // behave exactly like the first.
    for attempt in 0..2 {
        let mut stream = timeout(START_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .expect("connect timed out")
            .expect("connect failed");
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut selected = [0u8; 2];
        stream.read_exact(&mut selected).await.unwrap();
        assert_eq!(selected, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x03, "localhost".len() as u8];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&dead.to_be_bytes());
        stream.write_all(&req).await.unwrap();

        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply[1], 0x05,
            "attempt {attempt}: expected connection refused, not a resolution failure"
        );
    }

    terminate(&mut child).await;
}

#[tokio::test]
async fn no_flags_defaults_to_noauth_and_warns() {
    let mut child = spawn(&["--port", "0"], None);
    let (addr, lines) = wait_until_listening(&mut child).await;

    assert!(
        lines.iter().any(|l| l.contains("defaulting to NOAUTH")),
        "expected NOAUTH default warning, got: {lines:?}"
    );
    greet_noauth(addr).await;
    terminate(&mut child).await;
}

#[tokio::test]
async fn ctrl_c_stops_server_cleanly() {
    let mut child = spawn(&["--port", "0", "--no-auth"], None);
    let addr = wait_until_listening(&mut child).await.0;
    greet_noauth(addr).await;
    stop_with(&mut child, "INT").await;
}

#[tokio::test]
async fn userpass_binary_authenticates_real_clients() {
    let path = write_users_file("auth", 0o600);
    let mut child = spawn(
        &["--port", "0", "--users", path.to_str().unwrap()],
        Some("merino=info"),
    );
    let addr = wait_until_listening(&mut child).await.0;

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x02]);

    let mut frame = vec![0x01, 5];
    frame.extend_from_slice(b"alice");
    frame.push(6);
    frame.extend_from_slice(b"secret");
    stream.write_all(&frame).await.unwrap();
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x01, 0x00]);

    drop(stream);
    terminate(&mut child).await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn busy_port_exits_with_error() {
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let mut child = spawn(&["--port", &port, "--no-auth"], None);
    let status = timeout(START_TIMEOUT, child.wait())
        .await
        .expect("merino should exit when the port is taken")
        .unwrap();
    assert!(!status.success());
}

#[tokio::test]
async fn world_readable_users_file_is_refused_at_startup() {
    let path = write_users_file("open", 0o644);
    let mut child = spawn(&["--port", "0", "--users", path.to_str().unwrap()], None);
    let status = timeout(START_TIMEOUT, child.wait())
        .await
        .expect("merino should exit on an insecure users file")
        .unwrap();
    assert!(!status.success());
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn quiet_flag_suppresses_logs() {
    let mut child = spawn(&["--port", "0", "--no-auth", "-q"], None);
    sleep(Duration::from_millis(500)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "-q server should be running"
    );
    let mut stderr = child.stderr.take().expect("stderr not piped");
    terminate(&mut child).await;
    let mut text = String::new();
    stderr.read_to_string(&mut text).await.unwrap();
    assert!(!text.contains("Listening"), "quiet mode logged: {text}");
}

#[tokio::test]
async fn stats_web_service_flag_serves_json() {
    // Reserve a loopback port, then free it so the child can bind it. The
    // ephemeral pool is shared by other tests; a short window exists, matching
    // how `busy_port_exits_with_error` already exercises ports.
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stats_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut child = spawn(
        &[
            "--port",
            "0",
            "--no-auth",
            "--stats-addr",
            &format!("127.0.0.1:{stats_port}"),
        ],
        None,
    );
    wait_until_listening(&mut child).await;

    let mut stream = connect_with_retry(SocketAddr::from(([127, 0, 0, 1], stats_port))).await;
    stream
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "got: {response}");
    assert!(
        response.contains("\"connections\"") && response.contains("\"traffic\""),
        "expected the stats snapshot, got: {response}"
    );

    terminate(&mut child).await;
}

#[tokio::test]
async fn stats_web_service_accepts_a_hostname_bind_addr() {
    // The deploy unit passes a Tailscale DNS name to --stats-addr; make sure a
    // hostname is resolved and bound instead of rejected like an IP-only parse
    // would. `localhost` keeps the test hermetic (no external DNS).
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stats_port = probe.local_addr().unwrap().port();
    drop(probe);

    // Pick the same first-resolved address the child will bind, so the
    // connect below matches whether localhost resolves v4- or v6-first.
    let bind_addr = format!("localhost:{stats_port}")
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();

    let mut child = spawn(
        &[
            "--port",
            "0",
            "--no-auth",
            "--stats-addr",
            &format!("localhost:{stats_port}"),
        ],
        None,
    );
    wait_until_listening(&mut child).await;

    let mut stream = connect_with_retry(bind_addr).await;
    stream
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "got: {response}");

    terminate(&mut child).await;
}

#[tokio::test]
async fn stats_web_service_requires_the_configured_token() {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stats_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut child = spawn(
        &[
            "--port",
            "0",
            "--no-auth",
            "--stats-addr",
            &format!("127.0.0.1:{stats_port}"),
            "--stats-token",
            "s3cret",
        ],
        None,
    );
    wait_until_listening(&mut child).await;

    let mut stream = connect_with_retry(SocketAddr::from(([127, 0, 0, 1], stats_port))).await;
    stream
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut denied = String::new();
    stream.read_to_string(&mut denied).await.unwrap();
    assert!(
        denied.starts_with("HTTP/1.1 401"),
        "tokenless request must be refused, got: {denied}"
    );

    let mut stream = connect_with_retry(SocketAddr::from(([127, 0, 0, 1], stats_port))).await;
    stream
        .write_all(
            b"GET /stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cret\r\n\r\n",
        )
        .await
        .unwrap();
    let mut allowed = String::new();
    stream.read_to_string(&mut allowed).await.unwrap();
    assert!(
        allowed.starts_with("HTTP/1.1 200"),
        "token request must succeed, got: {allowed}"
    );

    terminate(&mut child).await;
}

#[tokio::test]
async fn shutdown_drains_in_flight_connection_before_exiting() {
    let echo = spawn_tcp_echo().await;
    let mut child = spawn(&["--port", "0", "--no-auth", "--shutdown-grace", "5"], None);
    let (addr, _lines) = wait_until_listening(&mut child).await;

    let mut relay = open_relay(addr, echo).await;
    relay.write_all(b"one").await.unwrap();
    let mut buf = [0u8; 16];
    relay.read_exact(&mut buf[..3]).await.unwrap();
    assert_eq!(&buf[..3], b"one");

    send_signal(&child, "TERM").await;
    // The process must keep running while the connection is still open.
    sleep(Duration::from_millis(300)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "server should still be draining the active connection"
    );

    // The drained connection keeps relaying until the client closes it.
    relay.write_all(b"two").await.unwrap();
    relay.read_exact(&mut buf[..3]).await.unwrap();
    assert_eq!(&buf[..3], b"two");

    drop(relay);
    let status = timeout(START_TIMEOUT, child.wait())
        .await
        .expect("merino did not exit after draining")
        .unwrap();
    assert!(status.success(), "graceful drain should exit cleanly");
}

#[tokio::test]
async fn shutdown_grace_period_expires_with_active_connection() {
    let echo = spawn_tcp_echo().await;
    let mut child = spawn(&["--port", "0", "--no-auth", "--shutdown-grace", "1"], None);
    let (addr, _lines) = wait_until_listening(&mut child).await;

    let _relay = open_relay(addr, echo).await;
    send_signal(&child, "TERM").await;

    let started = tokio::time::Instant::now();
    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("merino should stop after the grace period")
        .unwrap();
    assert!(status.success(), "forced stop should still exit cleanly");
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "exited before the grace period elapsed"
    );
}

#[tokio::test]
async fn signal_hup_reloads_users_file() {
    let path = write_users_file("reload", 0o600);
    let mut child = spawn(
        &["--port", "0", "--users", path.to_str().unwrap()],
        Some("merino=info"),
    );
    let (addr, _lines) = wait_until_listening(&mut child).await;

    assert!(
        userpass_accepted(addr, "alice", "secret").await,
        "initial user should authenticate"
    );

    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&path, "username,password\nbob,hunter2\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    send_signal(&child, "HUP").await;

    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    let mut reloaded = false;
    while tokio::time::Instant::now() < deadline {
        if userpass_accepted(addr, "bob", "hunter2").await {
            reloaded = true;
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(reloaded, "reloaded user should authenticate after SIGHUP");
    assert!(
        !userpass_accepted(addr, "alice", "secret").await,
        "removed user must no longer authenticate"
    );

    terminate(&mut child).await;
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn config_file_starts_the_server() {
    let path = std::env::temp_dir().join(format!(
        "merino-cli-test-{}-config.toml",
        std::process::id()
    ));
    std::fs::write(&path, "port = 0\nno_auth = true\nshutdown_grace = 1\n").unwrap();

    let mut child = spawn(&["--config", path.to_str().unwrap()], None);
    let (addr, _lines) = wait_until_listening(&mut child).await;
    greet_noauth(addr).await;
    terminate(&mut child).await;

    let _ = std::fs::remove_file(&path);
}
