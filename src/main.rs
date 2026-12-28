#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), deny(warnings))]
#![warn(clippy::all)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#[macro_use]
extern crate log;

// Proxy connections are short-lived and highly concurrent; mimalloc reduces
// allocator contention on the multi-threaded accept/relay path compared to
// glibc/musl malloc. Build with `--no-default-features` for the system one.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use actix::Actor;
use clap::{ArgGroup, Parser};
use merino::*;
use serde_derive::Deserialize;
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::ToSocketAddrs;
use std::os::unix::prelude::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = merino::DEFAULT_SHUTDOWN_GRACE.as_secs();
const BUILD_TIME: &str = env!("MERINO_BUILD_TIME");
const BUILD_COMMIT: &str = env!("MERINO_COMMIT");

/// Logo to be printed at when merino is run
const LOGO: &str = r"
                      _
  _ __ ___   ___ _ __(_)_ __   ___
 | '_ ` _ \ / _ \ '__| | '_ \ / _ \
 | | | | | |  __/ |  | | | | | (_) |
 |_| |_| |_|\___|_|  |_|_| |_|\___/

 A SOCKS5 Proxy server written in Rust
";

fn format_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let time = seconds % 86_400;
    let hour = time / 3_600;
    let minute = (time % 3_600) / 60;
    let second = time % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn build_time() -> String {
    BUILD_TIME
        .parse::<u64>()
        .map(format_utc)
        .unwrap_or_else(|_| BUILD_TIME.to_string())
}

fn running_build_id() -> String {
    #[cfg(target_os = "linux")]
    if let Some(id) = elf_build_id(Path::new("/proc/self/exe")) {
        return id;
    }
    std::env::current_exe()
        .ok()
        .and_then(|path| elf_build_id(&path))
        .unwrap_or_else(|| "unknown".to_string())
}

fn elf_build_id(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut ident = [0u8; 16];
    file.read_exact(&mut ident).ok()?;
    if ident.get(0..4)? != b"\x7fELF" || *ident.get(4)? != 2 || *ident.get(5)? != 1 {
        return None;
    }

    file.seek(SeekFrom::Start(32)).ok()?;
    let phoff = read_u64(&mut file)?;
    file.seek(SeekFrom::Start(54)).ok()?;
    let phentsize = u64::from(read_u16(&mut file)?);
    let phnum = u64::from(read_u16(&mut file)?);
    if phentsize < 56 || phnum > 4096 {
        return None;
    }

    for index in 0..phnum {
        let offset = phoff.checked_add(index.checked_mul(phentsize)?)?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut header = [0u8; 56];
        file.read_exact(&mut header).ok()?;
        if le_u32(&header, 0)? != 4 {
            continue;
        }
        let note_offset = le_u64(&header, 8)?;
        let note_size = le_u64(&header, 32)?;
        if note_size > 1 << 20 {
            continue;
        }
        file.seek(SeekFrom::Start(note_offset)).ok()?;
        let mut notes = vec![0u8; usize::try_from(note_size).ok()?];
        file.read_exact(&mut notes).ok()?;
        if let Some(id) = gnu_build_id(&notes) {
            return Some(id);
        }
    }
    None
}

fn gnu_build_id(notes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos.checked_add(12)? <= notes.len() {
        let namesz = usize::try_from(le_u32(notes, pos)?).ok()?;
        let descsz = usize::try_from(le_u32(notes, pos.checked_add(4)?)?).ok()?;
        let kind = le_u32(notes, pos.checked_add(8)?)?;
        pos = pos.checked_add(12)?;
        let name_end = pos.checked_add(namesz)?;
        let name = notes.get(pos..name_end)?;
        pos = align4(name_end)?;
        let desc_end = pos.checked_add(descsz)?;
        let desc = notes.get(pos..desc_end)?;
        pos = align4(desc_end)?;
        if kind == 3 && name == b"GNU\0" && !desc.is_empty() {
            return Some(hex_bytes(desc));
        }
    }
    None
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|aligned| aligned & !3)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn read_u16(reader: &mut impl Read) -> Option<u16> {
    let mut bytes = [0u8; 2];
    reader.read_exact(&mut bytes).ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u64(reader: &mut impl Read) -> Option<u64> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes).ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[derive(Parser, Debug)]
#[command(version)]
#[command(group(
    ArgGroup::new("auth")
        .args(["no_auth", "users"]),
), group(
    ArgGroup::new("log")
        .args(["verbosity", "quiet"]),
))]
struct Opt {
    #[arg(short, long)]
    /// Set port to listen on
    port: Option<u16>,

    #[arg(short, long)]
    /// Set ip to listen on
    ip: Option<String>,

    #[arg(long)]
    /// Allow insecure configuration
    allow_insecure: bool,

    #[arg(long)]
    /// Allow unauthenticated connections
    no_auth: bool,

    #[arg(short, long)]
    /// CSV File with username/password pairs
    users: Option<PathBuf>,

    /// Maximum number of simultaneous client connections
    #[arg(long)]
    max_connections: Option<usize>,

    /// Cache successfully resolved domain names for this many seconds.
    /// 0 (the default) disables the cache, keeping a fresh lookup per request.
    #[arg(long, value_name = "SECONDS")]
    dns_cache_ttl: Option<u64>,

    /// Cap simultaneous connections from one source IP. 0 (the default)
    /// leaves one host able to occupy every --max-connections slot.
    #[arg(long, value_name = "N")]
    max_connections_per_ip: Option<usize>,

    /// Maximum number of names held in the DNS cache
    #[arg(long, value_name = "ENTRIES")]
    dns_cache_entries: Option<usize>,

    /// Serve real-time statistics over HTTP (off by default).
    /// Example: 127.0.0.1:9090. A hostname (e.g. a Tailscale DNS name) is
    /// resolved once at startup, like --ip. Endpoints: /, /stats, /clients, /healthz.
    #[arg(long, value_name = "ADDR:PORT")]
    stats_addr: Option<String>,

    /// Require this bearer token on every statistics request.
    /// Recommended whenever --stats-addr binds a non-loopback address.
    #[arg(long, value_name = "TOKEN")]
    stats_token: Option<String>,

    /// Log verbosity level. -vv for more verbosity.
    /// Environmental variable `RUST_LOG` overrides this flag!
    #[arg(short, action = clap::ArgAction::Count)]
    verbosity: u8,

    /// Seconds to let active connections finish after SIGINT/SIGTERM
    /// before stopping anyway.
    #[arg(long, value_name = "SECONDS")]
    shutdown_grace: Option<u64>,

    /// Do not output any logs (even errors!). Overrides `RUST_LOG`
    #[arg(short)]
    quiet: bool,

    /// Load defaults from a TOML configuration file.
    /// Explicit command-line flags take precedence over the file.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

/// Values accepted from the `--config` TOML file.
///
/// Every field is optional and mirrors the matching CLI flag; unknown keys are
/// rejected so a typo in the file fails startup instead of being ignored.
#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    port: Option<u16>,
    ip: Option<String>,
    allow_insecure: Option<bool>,
    no_auth: Option<bool>,
    users: Option<PathBuf>,
    max_connections: Option<usize>,
    dns_cache_ttl: Option<u64>,
    max_connections_per_ip: Option<usize>,
    dns_cache_entries: Option<usize>,
    stats_addr: Option<String>,
    stats_token: Option<String>,
    verbosity: Option<u8>,
    quiet: Option<bool>,
    shutdown_grace: Option<u64>,
}

/// Fully resolved runtime configuration (CLI flags over config file over
/// built-in defaults).
#[derive(Debug, PartialEq)]
struct Settings {
    port: u16,
    ip: String,
    allow_insecure: bool,
    no_auth: bool,
    users: Option<PathBuf>,
    max_connections: usize,
    dns_cache_ttl: u64,
    max_connections_per_ip: usize,
    dns_cache_entries: usize,
    stats_addr: Option<String>,
    stats_token: Option<String>,
    verbosity: u8,
    quiet: bool,
    shutdown_grace: u64,
}

/// Parse a TOML configuration file.
fn load_config(path: &Path) -> Result<FileConfig, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    toml::from_str(&text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid config file {:?}: {e}", path),
        )
        .into()
    })
}

/// Resolve CLI flags over the optional config file over built-in defaults.
fn merge_settings(opt: Opt) -> Result<Settings, Box<dyn Error>> {
    let file = match opt.config.as_deref() {
        Some(path) => load_config(path)?,
        None => FileConfig::default(),
    };

    let settings = Settings {
        port: opt.port.or(file.port).unwrap_or(1080),
        ip: opt
            .ip
            .or(file.ip)
            .unwrap_or_else(|| "127.0.0.1".to_string()),
        allow_insecure: opt.allow_insecure || file.allow_insecure.unwrap_or(false),
        no_auth: opt.no_auth || file.no_auth.unwrap_or(false),
        users: opt.users.or(file.users),
        max_connections: opt
            .max_connections
            .or(file.max_connections)
            .unwrap_or(merino::DEFAULT_MAX_CONNECTIONS),
        dns_cache_ttl: opt.dns_cache_ttl.or(file.dns_cache_ttl).unwrap_or(0),
        max_connections_per_ip: opt
            .max_connections_per_ip
            .or(file.max_connections_per_ip)
            .unwrap_or(0),
        dns_cache_entries: opt
            .dns_cache_entries
            .or(file.dns_cache_entries)
            .unwrap_or(merino::DEFAULT_DNS_CACHE_ENTRIES),
        stats_addr: opt.stats_addr.or(file.stats_addr),
        stats_token: opt.stats_token.or(file.stats_token),
        verbosity: if opt.verbosity != 0 {
            opt.verbosity
        } else {
            file.verbosity.unwrap_or(0)
        },
        quiet: opt.quiet || file.quiet.unwrap_or(false),
        shutdown_grace: opt
            .shutdown_grace
            .or(file.shutdown_grace)
            .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS),
    };

    if settings.no_auth && settings.users.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--no-auth and --users are mutually exclusive",
        )
        .into());
    }
    if settings.quiet && settings.verbosity != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "-q/--quiet and -v/--verbosity are mutually exclusive",
        )
        .into());
    }

    Ok(settings)
}

/// Map the `-v`/`-vv` verbosity flags to a `RUST_LOG` filter.
fn log_level_for(verbosity: u8) -> &'static str {
    match verbosity {
        1 => "merino=DEBUG",
        2 => "merino=TRACE",
        _ => "merino=INFO",
    }
}

/// Decide which authentication methods to advertise.
///
/// A users file enables `USERPASS`, `--no-auth` enables `NOAUTH`, and when
/// neither is configured `NOAUTH` is used so a plain `merino` invocation still
/// starts a working proxy.
fn select_auth_methods(no_auth: bool, users_file: Option<&Path>) -> Vec<u8> {
    let mut methods = Vec::new();
    if no_auth {
        methods.push(merino::AuthMethods::NoAuth as u8);
    }
    if users_file.is_some() {
        methods.push(merino::AuthMethods::UserPass as u8);
    }
    if methods.is_empty() {
        methods.push(merino::AuthMethods::NoAuth as u8);
    }
    methods
}

/// Load users from a CSV file, rejecting files that group or others can access
/// unless `allow_insecure` is set.
fn load_users(users_file: &Path, allow_insecure: bool) -> Result<Vec<User>, Box<dyn Error>> {
    let file = std::fs::File::open(users_file)?;

    let metadata = file.metadata()?;
    // 0o077 is (S_IRWXG | S_IRWXO) or the group **and** "others" permission
    // bits in Unix. The users file must not be readable, writable, or
    // executable by anyone but the owner.
    if (metadata.mode() & 0o077) > 0 && !allow_insecure {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Permissions {:o} for {:?} are too open. It is recommended that \
                your users file is NOT accessible by group or others. To override \
                this check, set --allow-insecure",
                metadata.mode() & 0o777,
                users_file
            ),
        )
        .into());
    }

    let mut users: Vec<User> = Vec::new();
    let mut rdr = csv::Reader::from_reader(file);
    for result in rdr.deserialize() {
        let record: User = result?;
        trace!("Loaded user: {}", record.username);
        users.push(record);
    }

    if users.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("No users loaded from {users_file:?}. Check configuration."),
        )
        .into());
    }

    Ok(users)
}

/// Resolve a `--stats-addr` value into the address to bind.
///
/// Accepts an IP literal (`127.0.0.1:9090`, `[::1]:9090`) or a hostname
/// (e.g. a Tailscale DNS name such as `host.ts.net:9090`), mirroring how
/// `--ip` may name the bind address. A hostname is resolved once at startup;
/// the first resolved address is used.
fn resolve_stats_addr(addr: &str) -> Result<std::net::SocketAddr, Box<dyn Error>> {
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {addr}"),
            )
        })
        .map_err(Into::into)
}

/// Wait for SIGINT (Ctrl+C) or, on Unix, SIGTERM.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Wait for in-flight connections to finish, up to `grace`.
///
/// The accept loops have already been asked to stop by the time this runs, so
/// the only remaining work is to watch the active-connection count drop to
/// zero. When the grace period elapses with connections still open, the caller
/// stops the runtime anyway.
async fn drain_connections(stats: &Stats, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        let active = stats.active_connections();
        if active == 0 {
            info!("All connections drained");
            return;
        }
        if Instant::now() >= deadline {
            warn!(
                "Shutdown grace period elapsed with {} active connection(s); stopping anyway",
                active
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("{}", LOGO);

    let opt = merge_settings(Opt::parse())?;

    // Setup logging
    let log_env = env::var("RUST_LOG");

    if !opt.quiet {
        let mut builder = pretty_env_logger::formatted_timed_builder();
        match &log_env {
            // An explicit RUST_LOG takes precedence over the verbosity flags.
            Ok(filter) => {
                builder.parse_filters(filter);
            }
            Err(_) => {
                builder.parse_filters(log_level_for(opt.verbosity));
            }
        }
        builder.init();
    }

    if let (Ok(filter), true) = (&log_env, opt.verbosity != 0) {
        warn!(
            "Log level is overriden by environmental variable to `{}`",
            filter
        );
    }

    // Setup Proxy settings

    let auth_methods = select_auth_methods(opt.no_auth, opt.users.as_deref());

    // Fall back to NOAUTH when no authentication method was configured so a
    // plain `merino` invocation starts a working proxy instead of failing.
    if !opt.no_auth && opt.users.is_none() {
        warn!(
            "No authentication method configured, defaulting to NOAUTH. \
            Use --users <FILE> to require username/password authentication."
        );
    }

    let authed_users: Vec<User> = match opt.users.as_deref() {
        Some(users_file) => load_users(users_file, opt.allow_insecure)?,
        None => Vec::new(),
    };

    // Start the actix system and the proxy server actor. The actor must be
    // created from inside the system's runtime context.
    let sys = actix::System::new();
    let mut server = sys.block_on(SocksServer::bind(
        opt.port,
        &opt.ip,
        auth_methods,
        authed_users,
        None,
    ))?;
    server.set_max_connections(opt.max_connections);
    server.set_max_connections_per_ip(opt.max_connections_per_ip);

    // Statistics are always collected; only the HTTP listener is opt-in.
    // The addr may be an IP literal or a hostname; hostnames are resolved to
    // an address here so the listener uses a plain SocketAddr below.
    let stats_addr: Option<std::net::SocketAddr> = opt
        .stats_addr
        .as_deref()
        .map(resolve_stats_addr)
        .transpose()?;
    let stats = Arc::new(merino::Stats::new());
    stats.note_listeners(server.local_addrs());
    server.set_stats(stats.clone());
    let shutdown = server.shutdown_handle();
    let users_handle = server.users_handle();
    let grace = Duration::from_secs(opt.shutdown_grace);
    let users_file = opt.users.clone();
    let allow_insecure = opt.allow_insecure;
    if opt.dns_cache_ttl > 0 {
        server.set_dns_cache(
            Duration::from_secs(opt.dns_cache_ttl),
            opt.dns_cache_entries,
        );
    }
    let stats_token: Option<Arc<str>> = opt.stats_token.as_deref().map(Arc::from);

    sys.block_on(async move {
        server.start();

        if let Some(addr) = stats_addr {
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => listener,
                Err(e) => {
                    error!("Failed to bind stats listener on {addr}: {e}");
                    return Err(e);
                }
            };
            info!("Stats HTTP service listening on {addr}");
            if !addr.ip().is_loopback() && stats_token.is_none() {
                warn!(
                    "Stats HTTP service is exposed on a non-loopback address \
                    without --stats-token"
                );
            }
            let stats = stats.clone();
            let token = stats_token.clone();
            actix::spawn(async move {
                merino::serve_stats(listener, stats, token).await;
            });
        }

        #[cfg(unix)]
        if let Some(path) = users_file {
            actix::spawn(async move {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(mut hup) => loop {
                        if hup.recv().await.is_none() {
                            break;
                        }
                        match load_users(&path, allow_insecure) {
                            Ok(users) => {
                                let count = users_handle.replace(users);
                                info!("Reloaded {} user(s) from {:?}", count, path);
                            }
                            Err(e) => warn!(
                                "Failed to reload users from {:?}: {}; keeping previous list",
                                path, e
                            ),
                        }
                    },
                    Err(e) => warn!("Failed to install SIGHUP handler: {}", e),
                }
            });
        }

        actix::spawn(async move {
            wait_for_shutdown_signal().await;
            info!("Shutdown signal received, stopping accept loops");
            shutdown.shutdown();
            drain_connections(&stats, grace).await;
            actix::System::current().stop();
        });
        println!(
            "Merino ready: build time {}, build id {}, commit {}",
            build_time(),
            running_build_id(),
            BUILD_COMMIT
        );
        Ok(())
    })?;
    sys.run()?;

    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::os::unix::fs::PermissionsExt;

    fn write_temp_csv(name: &str, contents: &str, mode: u32) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("merino-test-{}-{name}.csv", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn merged(args: &[&str]) -> Settings {
        merge_settings(Opt::try_parse_from(args).unwrap()).unwrap()
    }

    #[test]
    fn defaults_when_no_auth() {
        let opt = merged(&["merino", "--no-auth"]);
        assert_eq!(opt.port, 1080);
        assert_eq!(opt.ip, "127.0.0.1");
        assert!(opt.no_auth);
        assert!(!opt.allow_insecure);
        assert_eq!(opt.max_connections, merino::DEFAULT_MAX_CONNECTIONS);
        assert_eq!(opt.dns_cache_ttl, 0);
        assert_eq!(opt.max_connections_per_ip, 0);
        assert_eq!(opt.dns_cache_entries, merino::DEFAULT_DNS_CACHE_ENTRIES);
        assert!(opt.users.is_none());
        assert!(opt.stats_addr.is_none());
        assert_eq!(opt.verbosity, 0);
        assert!(!opt.quiet);
    }

    #[test]
    fn no_auth_and_users_are_mutually_exclusive() {
        assert!(Opt::try_parse_from(["merino", "--no-auth", "--users", "u.csv"]).is_err());
    }

    #[test]
    fn verbosity_and_quiet_are_mutually_exclusive() {
        assert!(Opt::try_parse_from(["merino", "--no-auth", "-v", "-q"]).is_err());
    }

    #[test]
    fn parses_full_configuration() {
        let opt = merged(&[
            "merino",
            "--ip",
            "0.0.0.0",
            "--port",
            "9000",
            "--users",
            "u.csv",
            "--allow-insecure",
            "--max-connections",
            "7",
            "-vv",
        ]);
        assert_eq!(opt.ip, "0.0.0.0");
        assert_eq!(opt.port, 9000);
        assert_eq!(opt.max_connections, 7);
        assert_eq!(opt.verbosity, 2);
        assert!(opt.allow_insecure);
        assert_eq!(opt.users.as_deref(), Some(Path::new("u.csv")));
    }

    #[test]
    fn config_file_sets_defaults_and_cli_overrides() {
        let path =
            std::env::temp_dir().join(format!("merino-test-{}-config.toml", std::process::id()));
        std::fs::write(
            &path,
            "port = 9000\nip = \"0.0.0.0\"\nno_auth = true\nmax_connections = 42\n\
             dns_cache_ttl = 30\ndns_cache_entries = 99\nshutdown_grace = 3\n\
             stats_addr = \"127.0.0.1:9090\"\nverbosity = 1\n",
        )
        .unwrap();

        let config = path.to_str().unwrap();
        let settings = merged(&["merino", "--config", config]);
        assert_eq!(settings.port, 9000);
        assert_eq!(settings.ip, "0.0.0.0");
        assert!(settings.no_auth);
        assert_eq!(settings.max_connections, 42);
        assert_eq!(settings.dns_cache_ttl, 30);
        assert_eq!(settings.dns_cache_entries, 99);
        assert_eq!(settings.shutdown_grace, 3);
        assert_eq!(settings.stats_addr.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(settings.verbosity, 1);

        // Explicit flags win over the file.
        let settings = merged(&[
            "merino",
            "--config",
            config,
            "--port",
            "1234",
            "--max-connections",
            "5",
            "-vv",
        ]);
        assert_eq!(settings.port, 1234);
        assert_eq!(settings.max_connections, 5);
        assert_eq!(settings.verbosity, 2);
        assert_eq!(settings.ip, "0.0.0.0");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn config_file_rejects_unknown_keys() {
        let path = std::env::temp_dir().join(format!(
            "merino-test-{}-bad-config.toml",
            std::process::id()
        ));
        std::fs::write(&path, "porrt = 9000\n").unwrap();
        let err = merge_settings(
            Opt::try_parse_from(["merino", "--config", path.to_str().unwrap()]).unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Invalid config file"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn config_file_conflicts_are_rejected_after_merge() {
        let path = std::env::temp_dir().join(format!(
            "merino-test-{}-conflict-config.toml",
            std::process::id()
        ));
        // File enables no_auth while the CLI asks for a users file.
        std::fs::write(&path, "no_auth = true\n").unwrap();
        let err = merge_settings(
            Opt::try_parse_from([
                "merino",
                "--config",
                path.to_str().unwrap(),
                "--users",
                "u.csv",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn config_file_quiet_and_verbosity_conflict() {
        let path = std::env::temp_dir().join(format!(
            "merino-test-{}-log-config.toml",
            std::process::id()
        ));
        std::fs::write(&path, "quiet = true\nverbosity = 2\n").unwrap();
        let err = merge_settings(
            Opt::try_parse_from(["merino", "--config", path.to_str().unwrap()]).unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn log_level_maps_verbosity() {
        assert_eq!(log_level_for(0), "merino=INFO");
        assert_eq!(log_level_for(1), "merino=DEBUG");
        assert_eq!(log_level_for(2), "merino=TRACE");
        assert_eq!(log_level_for(9), "merino=INFO");
    }

    #[test]
    fn auth_methods_selection() {
        assert_eq!(
            select_auth_methods(true, None),
            vec![AuthMethods::NoAuth as u8]
        );
        assert_eq!(
            select_auth_methods(true, Some(Path::new("u.csv"))),
            vec![AuthMethods::NoAuth as u8, AuthMethods::UserPass as u8]
        );
        assert_eq!(
            select_auth_methods(false, Some(Path::new("u.csv"))),
            vec![AuthMethods::UserPass as u8]
        );
        assert_eq!(
            select_auth_methods(false, None),
            vec![AuthMethods::NoAuth as u8]
        );
    }

    #[test]
    fn load_users_reads_private_file() {
        let path = write_temp_csv(
            "ok",
            "username,password\nalice,secret\nbob,hunter2\n",
            0o600,
        );
        let users = load_users(&path, false).unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0], User::new("alice", "secret"));
        assert_eq!(users[1], User::new("bob", "hunter2"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_rejects_world_readable_file() {
        let path = write_temp_csv("open", "username,password\nalice,secret\n", 0o644);
        assert!(load_users(&path, false).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_rejects_group_readable_file() {
        let path = write_temp_csv("group", "username,password\nalice,secret\n", 0o640);
        assert!(load_users(&path, false).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_rejects_group_writable_file() {
        let path = write_temp_csv("group-write", "username,password\nalice,secret\n", 0o620);
        assert!(load_users(&path, false).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_allows_world_readable_with_insecure_flag() {
        let path = write_temp_csv("insecure", "username,password\nalice,secret\n", 0o644);
        assert!(load_users(&path, true).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_allows_group_readable_with_insecure_flag() {
        let path = write_temp_csv("insecure-group", "username,password\nalice,secret\n", 0o640);
        assert!(load_users(&path, true).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_errors_on_missing_file() {
        let path = std::env::temp_dir().join("merino-test-missing-xyz.csv");
        assert!(load_users(&path, false).is_err());
    }

    #[test]
    fn load_users_errors_on_malformed_csv() {
        let path = write_temp_csv("malformed", "username,password\nalice\n", 0o600);
        assert!(load_users(&path, false).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_errors_on_empty_list() {
        let path = write_temp_csv("empty", "username,password\n", 0o600);
        assert!(load_users(&path, false).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn drain_returns_immediately_with_no_active_connections() {
        let stats = Arc::new(Stats::new());
        let started = Instant::now();
        drain_connections(&stats, Duration::from_secs(5)).await;
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn drain_waits_for_active_connection_up_to_grace() {
        let stats = Arc::new(Stats::new());
        let guard = stats.begin_client("127.0.0.1:1".parse().unwrap(), None);
        let started = Instant::now();
        drain_connections(&stats, Duration::from_millis(100)).await;
        assert!(started.elapsed() >= Duration::from_millis(90));
        assert_eq!(stats.active_connections(), 1);
        drop(guard);

        let started = Instant::now();
        drain_connections(&stats, Duration::from_secs(5)).await;
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn shutdown_grace_flag_defaults() {
        let opt = merged(&["merino", "--no-auth"]);
        assert_eq!(opt.shutdown_grace, merino::DEFAULT_SHUTDOWN_GRACE.as_secs());
    }

    #[test]
    fn resolve_stats_addr_accepts_ip_literal() {
        assert_eq!(
            resolve_stats_addr("127.0.0.1:9090").unwrap(),
            "127.0.0.1:9090".parse().unwrap()
        );
        assert_eq!(
            resolve_stats_addr("[::1]:9090").unwrap(),
            "[::1]:9090".parse().unwrap()
        );
    }

    #[test]
    fn resolve_stats_addr_resolves_a_hostname() {
        // localhost resolves to a loopback address on every supported host.
        let addr = resolve_stats_addr("localhost:9090").unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.port(), 9090);
    }

    #[test]
    fn resolve_stats_addr_rejects_garbage() {
        assert!(resolve_stats_addr("no-port-here").is_err());
        assert!(resolve_stats_addr(":notaport").is_err());
    }

    #[test]
    fn format_utc_converts_known_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_utc(1_798_477_862), "2026-12-28T17:11:02Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn gnu_build_id_extracts_matching_note() {
        let mut notes = Vec::new();
        notes.extend_from_slice(&4u32.to_le_bytes());
        notes.extend_from_slice(&3u32.to_le_bytes());
        notes.extend_from_slice(&3u32.to_le_bytes());
        notes.extend_from_slice(b"XYZ\0");
        notes.extend_from_slice(&[1, 2, 3]);
        notes.push(0);
        notes.extend_from_slice(&4u32.to_le_bytes());
        notes.extend_from_slice(&4u32.to_le_bytes());
        notes.extend_from_slice(&3u32.to_le_bytes());
        notes.extend_from_slice(b"GNU\0");
        notes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(gnu_build_id(&notes), Some("deadbeef".to_string()));
        assert_eq!(gnu_build_id(&[]), None);
    }

    #[test]
    fn elf_build_id_reads_a_note_segment() {
        let notes = {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&4u32.to_le_bytes());
            bytes.extend_from_slice(&2u32.to_le_bytes());
            bytes.extend_from_slice(&3u32.to_le_bytes());
            bytes.extend_from_slice(b"GNU\0");
            bytes.extend_from_slice(&[0xca, 0xfe]);
            bytes.extend_from_slice(&[0, 0]);
            bytes
        };
        let path = std::env::temp_dir().join(format!("merino-test-{}-elf", std::process::id()));
        let mut elf = vec![0u8; 128];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&4u32.to_le_bytes());
        elf[72..80].copy_from_slice(&128u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(notes.len() as u64).to_le_bytes());
        elf.extend_from_slice(&notes);
        std::fs::write(&path, &elf).unwrap();
        assert_eq!(elf_build_id(&path), Some("cafe".to_string()));

        std::fs::write(&path, b"not an elf").unwrap();
        assert_eq!(elf_build_id(&path), None);
        let _ = std::fs::remove_file(&path);
    }
}
