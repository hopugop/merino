#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#[macro_use]
extern crate serde_derive;
#[macro_use]
extern crate log;
use snafu::Snafu;

mod actors;
pub mod stats;
pub use actors::{SocksConnection, SocksServer};
pub use stats::{Stats, serve_stats};

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Version of socks
const SOCKS_VERSION: u8 = 0x05;

/// SOCKS4 / SOCKS4a protocol version.
const SOCKS4_VERSION: u8 = 0x04;

/// Maximum USERID / SOCKS4a domain length accepted in a version-4 request.
const MAX_SOCKS4_FIELD: usize = 255;

const RESERVED: u8 = 0x00;

/// Default time budget for establishing the outbound TCP connection to the
/// requested destination.
///
/// This bounds only connection establishment, never the relay that follows, so
/// a long-lived proxied connection is unaffected once it is up. When no timeout
/// is configured this is used instead of the previous 500 ms fallback, which was
/// too short for any destination beyond the local network and was misreported as
/// a connection refusal.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Head start given to the first outbound connect attempt before the remaining
/// addresses begin to race it (RFC 8305 "Happy Eyeballs" recommendation).
///
/// The first address in `getaddrinfo` order is usually the one the destination
/// prefers (typically IPv6); 250 ms is long enough for a healthy path to win
/// immediately while still bailing out quickly when that path is blackholed.
const CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How often an in-flight relay publishes running byte totals to its stats row.
///
/// `copy_bidirectional` only returns its counts once both directions finish, so
/// the live client view needs a periodic read to stay current. A quarter second
/// keeps the dashboard responsive without turning the relay loop into a spin.
const LIVE_RELAY_INTERVAL: Duration = Duration::from_millis(250);

/// Size of each per-direction buffer in the counted relay.
///
/// Matches the 8 KiB default `tokio::io::copy_bidirectional` uses, so the
/// instrumented relay moves the same amount of data per syscall as before.
const RELAY_BUF_SIZE: usize = 8 * 1024;

/// How many distinct destinations one UDP association remembers.
///
/// Replies are only forwarded from destinations the client has actually sent
/// to, so the proxy cannot be used to inject unsolicited datagrams into a
/// client's association. Keeping the list bounded prevents a client that walks
/// the address space from growing per-association memory without limit; the
/// oldest destination is forgotten once the cap is reached.
const MAX_UDP_DESTINATIONS: usize = 64;

/// Default maximum number of client connections handled at once.
///
/// Accepted connections beyond this limit wait in the accept loop until a
/// slot frees, applying kernel-level backpressure instead of spawning an
/// unbounded number of tasks/actors.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// Default time active connections are given to finish after a shutdown
/// signal stops the accept loops.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Default time budget for the whole SOCKS5 handshake (greeting + auth) before
/// the server gives up on a slow or stalled client. Protects against
/// slowloris-style connections that trickle bytes to hold a task open.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct User {
    pub username: String,
    password: String,
}

impl User {
    /// Create a new user from a username / password pair
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// A credential list that can be swapped while the server is running.
///
/// The accept loop takes a snapshot per connection, so a reload (for example
/// on `SIGHUP`) applies to every connection accepted afterwards without
/// disturbing handshakes already in progress or requiring a restart.
#[derive(Clone)]
pub struct UserStore {
    inner: Arc<RwLock<UserSnapshot>>,
}

struct UserSnapshot {
    users: Arc<Vec<User>>,
    credential_width: usize,
}

impl UserStore {
    /// Build a store seeded with `users`.
    pub fn new(users: Vec<User>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(UserSnapshot {
                credential_width: credential_width(&users),
                users: Arc::new(users),
            })),
        }
    }

    /// Snapshot the current credential list and its comparison width.
    pub fn snapshot(&self) -> (Arc<Vec<User>>, usize) {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        (Arc::clone(&guard.users), guard.credential_width)
    }

    /// Replace the credential list atomically, returning the new user count.
    ///
    /// Connections already in their handshake keep the snapshot they started
    /// with; every connection accepted afterwards sees the new list.
    pub fn replace(&self, users: Vec<User>) -> usize {
        let width = credential_width(&users);
        let count = users.len();
        let mut guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = UserSnapshot {
            users: Arc::new(users),
            credential_width: width,
        };
        count
    }

    /// Number of users currently configured.
    pub fn len(&self) -> usize {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.users.len()
    }

    /// Whether the credential list is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct SocksReply {
    // From rfc 1928 (S6),
    // the server evaluates the request, and returns a reply formed as follows:
    //
    //    +----+-----+-------+------+----------+----------+
    //    |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    //    +----+-----+-------+------+----------+----------+
    //    | 1  |  1  | X'00' |  1   | Variable |    2     |
    //    +----+-----+-------+------+----------+----------+
    //
    // Where:
    //
    //      o  VER    protocol version: X'05'
    //      o  REP    Reply field:
    //         o  X'00' succeeded
    //         o  X'01' general SOCKS server failure
    //         o  X'02' connection not allowed by ruleset
    //         o  X'03' Network unreachable
    //         o  X'04' Host unreachable
    //         o  X'05' Connection refused
    //         o  X'06' TTL expired
    //         o  X'07' Command not supported
    //         o  X'08' Address type not supported
    //         o  X'09' to X'FF' unassigned
    //      o  RSV    RESERVED
    //      o  ATYP   address type of following address
    //         o  IP V4 address: X'01'
    //         o  DOMAINNAME: X'03'
    //         o  IP V6 address: X'04'
    //      o  BND.ADDR       server bound address
    //      o  BND.PORT       server bound port in network octet order
    //
    buf: Vec<u8>,
}

impl SocksReply {
    /// Build a reply with an all-zero `BND.ADDR` / `BND.PORT`.
    ///
    /// Used for `CONNECT` and for error replies, where no server-bound address
    /// is meaningful.
    pub fn new(status: ResponseCode) -> Self {
        Self::from_bound(status, None)
    }

    /// Build a reply advertising the server-bound address `bound`, as required
    /// by the first `BIND` and `UDP ASSOCIATE` replies (RFC 1928 §6).
    pub fn with_addr(status: ResponseCode, bound: SocketAddr) -> Self {
        Self::from_bound(status, Some(bound))
    }

    fn from_bound(status: ResponseCode, bound: Option<SocketAddr>) -> Self {
        let mut buf = Vec::with_capacity(22);
        buf.push(SOCKS_VERSION);
        buf.push(status as u8);
        buf.push(RESERVED);
        match bound {
            Some(SocketAddr::V4(addr)) => {
                buf.push(AddrType::V4 as u8);
                buf.extend_from_slice(&addr.ip().octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
            Some(SocketAddr::V6(addr)) => {
                buf.push(AddrType::V6 as u8);
                buf.extend_from_slice(&addr.ip().octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
            None => {
                buf.push(AddrType::V4 as u8);
                buf.extend_from_slice(&[0, 0, 0, 0]);
                buf.extend_from_slice(&[0, 0]);
            }
        }
        Self { buf }
    }

    pub async fn send<T>(&self, stream: &mut T) -> io::Result<()>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        stream.write_all(&self.buf[..]).await?;
        Ok(())
    }

    /// The raw wire representation of this reply.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

#[derive(Error, Debug)]
pub enum MerinoError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),

    #[error("Socks error: {0}")]
    Socks(#[from] ResponseCode),
}

#[derive(Debug, Clone, Copy, Snafu)]
/// Possible SOCKS5 Response Codes
pub enum ResponseCode {
    Success = 0x00,
    #[snafu(display("SOCKS5 Server Failure"))]
    Failure = 0x01,
    #[snafu(display("SOCKS5 Rule failure"))]
    RuleFailure = 0x02,
    #[snafu(display("network unreachable"))]
    NetworkUnreachable = 0x03,
    #[snafu(display("host unreachable"))]
    HostUnreachable = 0x04,
    #[snafu(display("connection refused"))]
    ConnectionRefused = 0x05,
    #[snafu(display("TTL expired"))]
    TtlExpired = 0x06,
    #[snafu(display("Command not supported"))]
    CommandNotSupported = 0x07,
    #[snafu(display("Addr Type not supported"))]
    AddrTypeNotSupported = 0x08,
}

impl From<MerinoError> for ResponseCode {
    fn from(e: MerinoError) -> Self {
        match e {
            MerinoError::Socks(e) => e,
            MerinoError::Io(_) => ResponseCode::Failure,
        }
    }
}

/// DST.addr variant types
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrType {
    /// IP V4 address: X'01'
    V4 = 0x01,
    /// DOMAINNAME: X'03'
    Domain = 0x03,
    /// IP V6 address: X'04'
    V6 = 0x04,
}

impl AddrType {
    /// Parse Byte to Command
    pub fn from(n: usize) -> Option<AddrType> {
        match n {
            1 => Some(AddrType::V4),
            3 => Some(AddrType::Domain),
            4 => Some(AddrType::V6),
            _ => None,
        }
    }

    // /// Return the size of the AddrType
    // fn size(&self) -> u8 {
    //     match self {
    //         AddrType::V4 => 4,
    //         AddrType::Domain => 1,
    //         AddrType::V6 => 16
    //     }
    // }
}

/// SOCK5 CMD Type
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockCommand {
    Connect = 0x01,
    Bind = 0x02,
    UdpAssosiate = 0x3,
}

impl SockCommand {
    /// Parse Byte to Command
    pub fn from(n: usize) -> Option<SockCommand> {
        match n {
            1 => Some(SockCommand::Connect),
            2 => Some(SockCommand::Bind),
            3 => Some(SockCommand::UdpAssosiate),
            _ => None,
        }
    }
}

/// Client Authentication Methods
pub enum AuthMethods {
    /// No Authentication
    NoAuth = 0x00,
    // GssApi = 0x01,
    /// Authenticate with a username / password
    UserPass = 0x02,
    /// Cannot authenticate
    NoMethods = 0xFF,
}

/// Bind a listener for every address `ip` resolves to.
///
/// `ip` may be an IP literal or a hostname. When a hostname resolves to both
/// IPv4 and IPv6 addresses (for example `localhost` on a dual-stack host),
/// every address is bound so the server accepts connections over both
/// families and on every interface the name maps to. Duplicate addresses are
/// collapsed. Addresses that fail to bind are logged and skipped; an error is
/// returned only when none could be bound.
pub(crate) async fn bind_all(ip: &str, port: u16) -> io::Result<Vec<TcpListener>> {
    let mut seen = HashSet::new();
    let addrs: Vec<SocketAddr> = lookup_host((ip, port))
        .await?
        .filter(|addr| seen.insert(*addr))
        .collect();

    bind_listeners(&addrs).map_err(|e| {
        if addrs.is_empty() {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {ip}"),
            )
        } else {
            e
        }
    })
}

/// Bind a listener for every address, skipping ones that fail.
///
/// Every address is tried even if an earlier one failed; an error is returned
/// only when none could be bound, reporting the last bind failure.
pub(crate) fn bind_listeners(addrs: &[SocketAddr]) -> io::Result<Vec<TcpListener>> {
    let mut listeners = Vec::new();
    let mut last_err = None;
    for addr in addrs {
        match bind_listener(addr) {
            Ok(listener) => {
                if let Ok(bound) = listener.local_addr() {
                    info!("Listening on {bound}");
                }
                listeners.push(listener);
            }
            Err(e) => {
                warn!("Failed to bind {addr}: {e}");
                last_err = Some(e);
            }
        }
    }

    if !listeners.is_empty() {
        return Ok(listeners);
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses supplied to bind",
        )
    }))
}

fn bind_listener(addr: &SocketAddr) -> io::Result<TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

/// Handle that asks a running server to stop accepting new connections.
///
/// Cloning it is cheap. [`ShutdownHandle::shutdown`] is idempotent and wakes
/// every accept loop so its listener is closed immediately; connections that
/// were already accepted are left alone to finish on their own.
#[derive(Clone)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
}

impl ShutdownHandle {
    pub(crate) fn new() -> (Self, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(false);
        (Self { tx }, rx)
    }

    /// Ask all accept loops to stop taking new connections.
    pub fn shutdown(&self) {
        let _ = self.tx.send_replace(true);
    }

    /// Whether shutdown has already been requested.
    pub fn is_shutdown(&self) -> bool {
        *self.tx.borrow()
    }
}

pub struct Merino {
    listeners: Vec<TcpListener>,
    users: UserStore,
    auth_methods: Arc<Vec<u8>>,
    // Timeout for connections
    timeout: Option<Duration>,
    max_connections: usize,
    /// Optional positive DNS cache for `Domain` destinations; off by default.
    dns_cache: Option<Arc<DnsCache>>,
    /// Optional per-source connection cap; off by default.
    per_ip: Option<Arc<PerIpLimiter>>,
    /// Always-on statistics shared with the web service and each connection.
    stats: Arc<Stats>,
    shutdown: ShutdownHandle,
    shutdown_rx: watch::Receiver<bool>,
}

impl Merino {
    /// Create a new Merino instance
    pub async fn new(
        port: u16,
        ip: &str,
        auth_methods: Vec<u8>,
        users: Vec<User>,
        timeout: Option<Duration>,
    ) -> io::Result<Self> {
        let (shutdown, shutdown_rx) = ShutdownHandle::new();
        Ok(Merino {
            listeners: bind_all(ip, port).await?,
            auth_methods: Arc::new(auth_methods),
            users: UserStore::new(users),
            timeout,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            dns_cache: None,
            per_ip: None,
            stats: Arc::new(Stats::new()),
            shutdown,
            shutdown_rx,
        })
    }

    /// Handle that can stop this server from accepting new connections.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }

    /// Credential store shared with this server, for runtime reloads.
    pub fn users_handle(&self) -> UserStore {
        self.users.clone()
    }

    /// Share `stats` with the server and every connection it accepts.
    ///
    /// The default is a private instance; sharing lets the embedded web
    /// service serve the same counters (see `--stats-addr`).
    pub fn set_stats(&mut self, stats: Arc<Stats>) {
        self.stats = stats;
    }

    /// Set the maximum number of simultaneous client connections.
    ///
    /// Zero is clamped to one so the accept loop can never deadlock.
    pub fn set_max_connections(&mut self, max: usize) {
        self.max_connections = max.max(1);
    }

    /// Enable the positive DNS cache for `Domain` destinations.
    ///
    /// `ttl` bounds how long a resolved name is reused and `max_entries` caps
    /// the cache size; both are honoured by [`DnsCache`]. Off by default:
    /// caching client-supplied names trades DNS-rebinding fidelity for
    /// latency, so it is opt-in. Negative results are never cached.
    pub fn set_dns_cache(&mut self, ttl: Duration, max_entries: usize) {
        let cache = Arc::new(DnsCache::new(ttl, max_entries));
        self.stats.register_dns(Arc::clone(&cache));
        self.dns_cache = Some(cache);
    }

    /// Cap how many simultaneous connections a single source IP may hold.
    ///
    /// Zero disables the cap (the default). Without it one host can occupy
    /// every slot of [`set_max_connections`](Self::set_max_connections) and
    /// starve the rest. Excess connections are closed immediately rather than
    /// queued, so a throttled client cannot pin the process' backlog.
    pub fn set_max_connections_per_ip(&mut self, max: usize) {
        self.per_ip = (max > 0).then(|| Arc::new(PerIpLimiter::new(max)));
    }

    /// Return the first address a listener is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listeners
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no listeners bound"))?
            .local_addr()
    }

    /// Return the address of every listener this server is bound to
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.listeners.iter().map(TcpListener::local_addr).collect()
    }

    pub async fn serve(&mut self) {
        info!("Serving Connections...");
        let addrs: Vec<SocketAddr> = self
            .listeners
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect();
        self.stats.note_listeners(&addrs);
        let listeners = std::mem::take(&mut self.listeners);
        let semaphore = Arc::new(Semaphore::new(self.max_connections));
        let mut set = tokio::task::JoinSet::new();
        let ctx = ServerContext {
            users: self.users.clone(),
            auth_methods: self.auth_methods.clone(),
            timeout: self.timeout,
            dns_cache: self.dns_cache.clone(),
            per_ip: self.per_ip.clone(),
            stats: self.stats.clone(),
            shutdown: self.shutdown_rx.clone(),
        };
        for listener in listeners {
            let semaphore = semaphore.clone();
            let ctx = ctx.clone();
            let run_stats = ctx.stats.clone();
            set.spawn(accept_loop(
                listener,
                semaphore,
                ctx,
                move |client, client_addr, permit, ip_slot| {
                    let run_stats = run_stats.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ip_slot = ip_slot;
                        run_client(client, client_addr, run_stats).await;
                    });
                },
            ));
        }
        while set.join_next().await.is_some() {}
    }
}

/// Per-source cap on simultaneous connections.
///
/// The global connection cap protects the process as a whole, but one source
/// can still occupy every slot and starve everyone else. This bounds how many
/// connections a single IP address holds at once. Off unless configured with
/// [`Merino::set_max_connections_per_ip`] /
/// [`SocksServer::set_max_connections_per_ip`].
///
/// This is resource control at accept time, not policy: address/command
/// allow-lists and request rewriting remain the (unimplemented) middleware
/// work, which can layer on top.
struct PerIpLimiter {
    limit: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

/// A held per-IP slot. Dropping it (when the connection ends) frees the slot.
struct IpSlot {
    ip: IpAddr,
    limiter: Arc<PerIpLimiter>,
}

impl PerIpLimiter {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Reserve a slot for `ip`, or `None` when it already holds `limit`.
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let mut counts = lock_counts(&self.counts);
        let held = counts.entry(ip).or_insert(0);
        if *held >= self.limit {
            return None;
        }
        *held += 1;
        Some(IpSlot {
            ip,
            limiter: Arc::clone(self),
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = lock_counts(&self.limiter.counts);
        if let Some(held) = counts.get_mut(&self.ip) {
            *held -= 1;
            if *held == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Lock a counter map, recovering from a poisoned lock.
///
/// A panic elsewhere only means some thread died mid-update; the counts stay
/// usable, and refusing every later connection over it would be worse.
fn lock_counts(
    counts: &Mutex<HashMap<IpAddr, usize>>,
) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
    match counts.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Everything the accept loop needs that every connection shares.
#[derive(Clone)]
pub(crate) struct ServerContext {
    users: UserStore,
    auth_methods: Arc<Vec<u8>>,
    timeout: Option<Duration>,
    dns_cache: Option<Arc<DnsCache>>,
    per_ip: Option<Arc<PerIpLimiter>>,
    stats: Arc<Stats>,
    shutdown: watch::Receiver<bool>,
}

/// Accept loop shared by both backends.
///
/// One slot of `semaphore` is acquired *before* each `accept`, so excess
/// connections wait in the kernel backlog instead of spawning unbounded
/// tasks/actors. The accepted client (with its local address recorded) and the
/// permit are handed to `on_accept`, which owns the permit for the lifetime of
/// the connection and decides how to run it — a Tokio task for [`Merino`], an
/// actor for [`SocksServer`].
///
/// A failed `accept` releases the slot and keeps serving; the two backends had
/// drifted on exactly this point before the loop was shared.
pub(crate) async fn accept_loop<F>(
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    ctx: ServerContext,
    mut on_accept: F,
) where
    F: FnMut(SOCKClient<TcpStream>, SocketAddr, OwnedSemaphorePermit, Option<IpSlot>)
        + Send
        + 'static,
{
    let mut shutdown = ctx.shutdown.clone();

    loop {
        if *shutdown.borrow() {
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            permit = semaphore.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                // The semaphore is never closed; treat it as a stop signal anyway.
                Err(_) => break,
            },
        };

        let accepted = tokio::select! {
            biased;
            _ = shutdown.changed() => Err(io::Error::other("shutdown requested")),
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, client_addr)) => {
                // Refuse a source that is already at its per-IP limit before
                // building a client for it. The global permit is released so
                // the slot it briefly held is not wasted.
                let ip_slot = match &ctx.per_ip {
                    Some(limiter) => match limiter.try_acquire(client_addr.ip()) {
                        Some(slot) => Some(slot),
                        None => {
                            debug!(
                                "Per-IP connection limit reached for {}, closing",
                                client_addr.ip()
                            );
                            ctx.stats.note_refused_per_ip();
                            drop(permit);
                            drop(stream);
                            continue;
                        }
                    },
                    None => None,
                };

                let local_addr = stream.local_addr().ok();
                let (users, credential_width) = ctx.users.snapshot();
                let mut client = SOCKClient::with_credential_width(
                    stream,
                    users,
                    ctx.auth_methods.clone(),
                    ctx.timeout,
                    credential_width,
                );
                client.set_local_addr(local_addr);
                client.set_peer_addr(Some(client_addr));
                client.set_stats(Arc::clone(&ctx.stats));
                if let Some(cache) = &ctx.dns_cache {
                    client.set_dns_cache(Arc::clone(cache));
                }
                ctx.stats.note_accepted();
                on_accept(client, client_addr, permit, ip_slot);
            }
            Err(e) => {
                if *shutdown.borrow() {
                    drop(permit);
                    break;
                }
                warn!("Accept error: {:?}", e);
                drop(permit);
            }
        }
    }
    info!("Accept loop stopped");
}

/// Whether an I/O error is just the peer going away rather than a proxy fault.
///
/// A client that opens a connection and then hangs up (or is reset) part-way
/// through the SOCKS greeting produces `UnexpectedEof` from `read_exact`, or a
/// reset/broken-pipe on the reply write. These are routine for a public proxy —
/// health checks, scanners, clients that give up — so they must not be logged as
/// server errors.
fn is_disconnect_kind(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

fn is_client_disconnect(error: &MerinoError) -> bool {
    matches!(error, MerinoError::Io(io) if is_disconnect_kind(io.kind()))
}

/// Whether an error only killed this connection rather than the proxy itself.
///
/// These are the routine failures a public proxy sees when a client picks an
/// unreachable, refusing, or blackholed destination: the connect or handshake
/// budget elapses (`TTL expired`), the remote endpoint rejects the connection
/// (`connection refused`), the destination name or network is unreachable, or a
/// relay socket stops answering and the kernel reports `ETIMEDOUT`. The proxy
/// itself is unaffected — it keeps serving — so these must be logged at INFO,
/// not as server errors.
fn is_connection_failure(error: &MerinoError) -> bool {
    match error {
        MerinoError::Io(io) => io.kind() == io::ErrorKind::TimedOut,
        MerinoError::Socks(
            ResponseCode::NetworkUnreachable
            | ResponseCode::HostUnreachable
            | ResponseCode::ConnectionRefused
            | ResponseCode::TtlExpired,
        ) => true,
        _ => false,
    }
}

/// Relay bytes both ways while publishing running byte totals to `stats`.
///
/// `tokio::io::copy_bidirectional` only reports its counts after both
/// directions finish, so an open relay's per-connection row would otherwise
/// read zero until close. This drives the two directions itself with a shared
/// running count and a timer that publishes it into `counters` as bytes move.
async fn copy_bidirectional_counted<A, B>(
    a: &mut A,
    b: &mut B,
    stats: Option<Arc<Stats>>,
    counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let progress = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
    let mut up_buf = vec![0u8; RELAY_BUF_SIZE];
    let mut down_buf = vec![0u8; RELAY_BUF_SIZE];
    let mut a_open = true;
    let mut b_open = true;

    let relay = async {
        while a_open || b_open {
            tokio::select! {
                read = a.read(&mut up_buf), if a_open => {
                    match read? {
                        0 => { a_open = false; let _ = b.shutdown().await; }
                        n => {
                            b.write_all(up_buf.get(..n).unwrap_or(&[])).await?;
                            b.flush().await?;
                            progress.0.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
                read = b.read(&mut down_buf), if b_open => {
                    match read? {
                        0 => { b_open = false; let _ = a.shutdown().await; }
                        n => {
                            a.write_all(down_buf.get(..n).unwrap_or(&[])).await?;
                            a.flush().await?;
                            progress.1.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        io::Result::Ok(())
    };
    tokio::pin!(relay);

    let publish = async {
        match (&stats, &counters) {
            (Some(_stats), Some(counters)) => {
                let mut ticker = tokio::time::interval(LIVE_RELAY_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    counters
                        .0
                        .store(progress.0.load(Ordering::Relaxed), Ordering::Relaxed);
                    counters
                        .1
                        .store(progress.1.load(Ordering::Relaxed), Ordering::Relaxed);
                }
            }
            _ => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(publish);

    tokio::select! {
        result = &mut relay => result?,
        _ = &mut publish => unreachable!("the progress ticker never completes"),
    }

    let up = progress.0.load(Ordering::Relaxed);
    let down = progress.1.load(Ordering::Relaxed);
    if let Some(counters) = &counters {
        counters.0.store(up, Ordering::Relaxed);
        counters.1.store(down, Ordering::Relaxed);
    }
    Ok((up, down))
}

/// Drive a single client connection to completion, replying with an error code
/// and shutting the stream down when the SOCKS negotiation fails.
pub(crate) async fn run_client<T>(
    mut client: SOCKClient<T>,
    client_addr: SocketAddr,
    stats: Arc<Stats>,
) where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let guard = stats.begin_client(client_addr, client.local_addr);
    client.client_id = Some(guard.id);
    client.relay_counters = Some(guard.relay_counters());
    match client.init().await {
        Ok(_) => {}
        Err(error) => {
            let disconnected = is_client_disconnect(&error);
            let connection_failure = is_connection_failure(&error);
            match (disconnected, connection_failure) {
                (true, _) => debug!(
                    "Client disconnected during handshake: {}, client: {:?}",
                    error, client_addr
                ),
                (false, true) => info!("Connection failed: {:?}, client: {:?}", error, client_addr),
                (false, false) => {
                    error!("Error! {:?}, client: {:?}", error, client_addr);
                }
            }

            let code: ResponseCode = error.into();
            if disconnected {
                stats.note_disconnect();
            } else {
                stats.note_error(code as u8);
            }

            // A failure the client was already told about during
            // authentication must not be answered twice.
            if !client.replied
                && let Err(e) = client.send_error_reply(code).await
            {
                if is_disconnect_kind(e.kind()) {
                    debug!("Client already gone, reply not sent: {:?}", e);
                } else {
                    warn!("Failed to send error code: {:?}", e);
                }
            }

            if let Err(e) = client.shutdown().await {
                if is_disconnect_kind(e.kind()) {
                    debug!("Client already gone, shutdown skipped: {:?}", e);
                } else {
                    warn!("Failed to shutdown TcpStream: {:?}", e);
                }
            };
        }
    }
}

pub struct SOCKClient<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> {
    stream: T,
    auth_nmethods: u8,
    auth_methods: Arc<Vec<u8>>,
    authed_users: Arc<Vec<User>>,
    socks_version: u8,
    timeout: Option<Duration>,
    handshake_timeout: Duration,
    /// Local address of the client-facing connection, when known. Used as the
    /// interface to bind `BIND` listeners and `UDP ASSOCIATE` sockets on.
    local_addr: Option<SocketAddr>,
    /// Remote address of the client-facing TCP connection, when known. A UDP
    /// association is pinned to a datagram source from the same host as the
    /// control connection, so another host cannot take over an unused relay
    /// before the real client sends its first datagram.
    peer_addr: Option<SocketAddr>,
    /// True once the client has been answered during authentication, so the
    /// error path in `run_client` does not write a second reply.
    replied: bool,
    /// Longest username/password in `authed_users`, used as the fixed width of
    /// the constant-time credential comparison so its cost does not depend on
    /// how long the client's input is.
    credential_width: usize,
    /// Optional positive DNS cache shared with the rest of the server.
    dns_cache: Option<Arc<DnsCache>>,
    /// Always-on statistics shared with the rest of the server; `None` in
    /// standalone clients constructed without a server (tests, benches).
    stats: Option<Arc<Stats>>,
    /// Registry id assigned by `run_client`, used to update per-connection
    /// state in [`Stats`].
    client_id: Option<u64>,
    /// Live relay-byte atomics for this connection, shared with its client row
    /// so progress is visible before the relay finishes.
    relay_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
}

impl<T> SOCKClient<T>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    /// Create a new SOCKClient
    pub fn new(
        stream: T,
        authed_users: Arc<Vec<User>>,
        auth_methods: Arc<Vec<u8>>,
        timeout: Option<Duration>,
    ) -> Self {
        let credential_width = credential_width(&authed_users);
        Self::with_credential_width(
            stream,
            authed_users,
            auth_methods,
            timeout,
            credential_width,
        )
    }

    /// Create a client with a caller-supplied constant-time comparison width.
    ///
    /// [`SOCKClient::new`] derives it from the credential list; the accept loop
    /// already knows the width for the whole server, so it passes it in rather
    /// than rescanning the list on every connection.
    pub(crate) fn with_credential_width(
        stream: T,
        authed_users: Arc<Vec<User>>,
        auth_methods: Arc<Vec<u8>>,
        timeout: Option<Duration>,
        credential_width: usize,
    ) -> Self {
        SOCKClient {
            stream,
            auth_nmethods: 0,
            socks_version: 0,
            authed_users,
            auth_methods,
            timeout,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            local_addr: None,
            peer_addr: None,
            replied: false,
            credential_width,
            dns_cache: None,
            stats: None,
            client_id: None,
            relay_counters: None,
        }
    }

    /// Create a new SOCKClient with no auth
    pub fn new_no_auth(stream: T, timeout: Option<Duration>) -> Self {
        // FIXME: use option here
        let authed_users: Arc<Vec<User>> = Arc::new(Vec::new());
        let auth_methods: Arc<Vec<u8>> = Arc::new(vec![AuthMethods::NoAuth as u8]);

        SOCKClient {
            stream,
            auth_nmethods: 0,
            socks_version: 0,
            authed_users,
            auth_methods,
            timeout,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            local_addr: None,
            peer_addr: None,
            replied: false,
            credential_width: 0,
            dns_cache: None,
            stats: None,
            client_id: None,
            relay_counters: None,
        }
    }

    /// Record the local address of the client-facing connection.
    ///
    /// `BIND` and `UDP ASSOCIATE` bind their listeners on the same interface
    /// the client reached the proxy through, so the advertised `BND.ADDR` is
    /// reachable.
    pub fn set_local_addr(&mut self, local_addr: Option<SocketAddr>) {
        self.local_addr = local_addr;
    }

    /// Record the remote address of the client-facing connection.
    ///
    /// Used to pin a UDP association to the host that opened its control
    /// connection.
    pub(crate) fn set_peer_addr(&mut self, peer_addr: Option<SocketAddr>) {
        self.peer_addr = peer_addr;
    }

    /// Share the server's positive DNS cache with this connection.
    pub(crate) fn set_dns_cache(&mut self, cache: Arc<DnsCache>) {
        self.dns_cache = Some(cache);
    }

    /// Share the server's always-on statistics with this connection.
    pub fn set_stats(&mut self, stats: Arc<Stats>) {
        self.stats = Some(stats);
    }

    /// Override the maximum time allowed for the SOCKS5 handshake.
    pub fn set_handshake_timeout(&mut self, timeout: Duration) {
        self.handshake_timeout = timeout;
    }

    /// Mutable getter for inner stream
    pub fn stream_mut(&mut self) -> &mut T {
        &mut self.stream
    }

    /// Check if username + password pair are valid.
    ///
    /// Takes the raw bytes read off the wire so a login needs no allocation;
    /// credentials loaded from the CSV are byte-comparable.
    ///
    /// The comparison is written to avoid early exit on a mismatch and to
    /// inspect every configured user, so the work done does not reveal which
    /// entry (if any) matched or how far a wrong password got.
    fn authed(&self, username: &[u8], password: &[u8]) -> bool {
        let mut found = false;
        for candidate in self.authed_users.iter() {
            let username_ok = ct_eq(
                username,
                candidate.username.as_bytes(),
                self.credential_width,
            );
            let password_ok = ct_eq(
                password,
                candidate.password.as_bytes(),
                self.credential_width,
            );
            found |= username_ok & password_ok;
        }
        found
    }

    /// Shutdown a client
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Answer the request with a success reply in the client's protocol.
    ///
    /// SOCKS4 clients get the 8-byte version-4 reply; SOCKS5 clients get the
    /// standard reply, carrying `bound` when one was supplied.
    async fn send_success_reply(&mut self, bound: Option<SocketAddr>) -> io::Result<()> {
        if self.socks_version == SOCKS4_VERSION {
            let reply = socks4_reply(ResponseCode::Success);
            return self.stream.write_all(&reply).await;
        }
        match bound {
            Some(addr) => {
                SocksReply::with_addr(ResponseCode::Success, addr)
                    .send(&mut self.stream)
                    .await
            }
            None => {
                SocksReply::new(ResponseCode::Success)
                    .send(&mut self.stream)
                    .await
            }
        }
    }

    /// Answer with an error reply in the protocol version the client speaks.
    pub(crate) async fn send_error_reply(&mut self, status: ResponseCode) -> io::Result<()> {
        if self.socks_version == SOCKS4_VERSION {
            let reply = socks4_reply(status);
            return self.stream.write_all(&reply).await;
        }
        SocksReply::new(status).send(&mut self.stream).await
    }

    /// Drive a connection: negotiate (bounded by the handshake timeout) and
    /// then relay.
    ///
    /// Only the negotiation — greeting, authentication and reading the request
    /// — is subject to [`SOCKClient::set_handshake_timeout`]. The relay itself
    /// is intentionally unbounded so long-lived proxied connections are not
    /// torn down after the handshake budget elapses. A stalled client is
    /// disconnected with a `TTL expired` reply.
    pub async fn init(&mut self) -> Result<(), MerinoError> {
        let req = match timeout(self.handshake_timeout, self.negotiate()).await {
            Ok(result) => result?,
            Err(_) => {
                warn!(
                    "SOCKS handshake timed out after {:?}",
                    self.handshake_timeout
                );
                if let Some(stats) = self.stats.as_ref() {
                    stats.note_handshake_timeout();
                }
                return Err(MerinoError::Socks(ResponseCode::TtlExpired));
            }
        };

        self.handle_request(req).await?;
        Ok(())
    }

    async fn negotiate(&mut self) -> Result<SOCKSReq, MerinoError> {
        debug!("New connection");
        let mut header = [0u8; 2];
        // Read a byte from the stream and determine the version being requested
        self.stream.read_exact(&mut header).await?;

        self.socks_version = header[0];
        self.auth_nmethods = header[1];

        trace!(
            "Version: {} Auth nmethods: {}",
            self.socks_version, self.auth_nmethods
        );

        match self.socks_version {
            SOCKS_VERSION => {
                // Authenticate w/ client
                self.auth().await?;
                // Read the request (still inside the handshake budget).
                SOCKSReq::from_stream(&mut self.stream).await
            }
            SOCKS4_VERSION => {
                // SOCKS4 has no authentication method negotiation. It is only
                // safe to accept when NOAUTH is one of the configured methods;
                // otherwise a version-4 client would bypass USERPASS entirely.
                if !self.auth_methods.contains(&(AuthMethods::NoAuth as u8)) {
                    warn!("SOCKS4 client rejected: this server requires authentication");
                    if let Some(stats) = self.stats.as_ref() {
                        stats.note_auth_failure();
                    }
                    self.replied = true;
                    let reply = socks4_reply(ResponseCode::Failure);
                    self.stream.write_all(&reply).await?;
                    self.shutdown().await?;
                    return Err(MerinoError::Socks(ResponseCode::Failure));
                }
                read_request_v4(&mut self.stream, header[1]).await
            }
            _ => {
                warn!("Init: Unsupported version: SOCKS{}", self.socks_version);
                self.shutdown().await?;
                Err(MerinoError::Socks(ResponseCode::Failure))
            }
        }
    }

    async fn auth(&mut self) -> Result<(), MerinoError> {
        debug!("Authenticating");
        // Get valid auth methods
        let methods = self.get_avalible_methods().await?;
        trace!("methods: {:?}", methods);

        let mut response = [0u8; 2];

        // Set the version in the response
        response[0] = SOCKS_VERSION;

        if methods.contains(&(AuthMethods::UserPass as u8)) {
            // Set the default auth method (NO AUTH)
            response[1] = AuthMethods::UserPass as u8;

            debug!("Sending USER/PASS packet");
            self.stream.write_all(&response).await?;

            let mut header = [0u8; 2];

            // Read a byte from the stream and determine the version being requested
            self.stream.read_exact(&mut header).await?;

            // Username parsing
            let ulen = header[1] as usize;

            let mut username = vec![0; ulen];

            self.stream.read_exact(&mut username).await?;

            // Password Parsing
            let mut plen = [0u8; 1];
            self.stream.read_exact(&mut plen).await?;

            let mut password = vec![0; plen[0] as usize];
            self.stream.read_exact(&mut password).await?;

            // Re-parse the assembled frame through the pure parser so the
            // sub-negotiation version is validated in exactly one place.
            let mut frame = Vec::with_capacity(2 + username.len() + 1 + password.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(&username);
            frame.push(plen[0]);
            frame.extend_from_slice(&password);
            let (parsed, _) = parse_userpass(&frame)?;

            // Answer the client here rather than letting `run_client` do it:
            // the USERPASS sub-negotiation reply is 2 bytes wide, unlike the
            // fixed 10-byte SOCKS5 reply. `replied` stops the error path from
            // answering the same failure a second time.
            if parsed.version != 0x01 {
                warn!(
                    "Invalid USERPASS sub-negotiation version: {}",
                    parsed.version
                );
                if let Some(stats) = self.stats.as_ref() {
                    stats.note_auth_failure();
                }
                self.replied = true;
                let response = [1, ResponseCode::Failure as u8];
                self.stream.write_all(&response).await?;
                self.shutdown().await?;
                return Err(MerinoError::Socks(ResponseCode::Failure));
            }

            // Compare the bytes as they arrived: copying them into `String`s
            // first allocates twice per login and buys nothing, because CSV
            // credentials are already byte-comparable.
            if self.authed(parsed.username, parsed.password) {
                debug!(
                    "Access Granted. User: {}",
                    String::from_utf8_lossy(parsed.username)
                );
                let response = [1, ResponseCode::Success as u8];
                self.stream.write_all(&response).await?;
                Ok(())
            } else {
                debug!(
                    "Access Denied. User: {}",
                    String::from_utf8_lossy(parsed.username)
                );
                if let Some(stats) = self.stats.as_ref() {
                    stats.note_auth_failure();
                }
                self.replied = true;
                let response = [1, ResponseCode::Failure as u8];
                self.stream.write_all(&response).await?;

                // Shutdown, then fail rather than returning `Ok(())`: reading
                // a request from an unauthenticated client would let it skip
                // authentication entirely.
                self.shutdown().await?;
                Err(MerinoError::Socks(ResponseCode::Failure))
            }
        } else if methods.contains(&(AuthMethods::NoAuth as u8)) {
            // set the default auth method (no auth)
            response[1] = AuthMethods::NoAuth as u8;
            debug!("Sending NOAUTH packet");
            self.stream.write_all(&response).await?;
            debug!("NOAUTH sent");
            Ok(())
        } else {
            warn!("Client has no suitable Auth methods!");
            if let Some(stats) = self.stats.as_ref() {
                stats.note_auth_failure();
            }
            response[1] = AuthMethods::NoMethods as u8;
            self.stream.write_all(&response).await?;
            self.shutdown().await?;

            Err(MerinoError::Socks(ResponseCode::Failure))
        }
    }

    /// Read a request from the stream and handle it.
    ///
    /// Kept for API compatibility; [`SOCKClient::init`] performs the same read
    /// as part of the bounded negotiation and then calls `handle_request`
    /// directly. The read is bounded by
    /// [`SOCKClient::set_handshake_timeout`] — the same budget `init` applies —
    /// so callers of this method are not exposed to a client that connects and
    /// never speaks.
    pub async fn handle_client(&mut self) -> Result<usize, MerinoError> {
        let req = match timeout(
            self.handshake_timeout,
            SOCKSReq::from_stream(&mut self.stream),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                warn!("SOCKS request timed out after {:?}", self.handshake_timeout);
                if let Some(stats) = self.stats.as_ref() {
                    stats.note_handshake_timeout();
                }
                return Err(MerinoError::Socks(ResponseCode::TtlExpired));
            }
        };

        self.handle_request(req).await
    }

    /// Handle an already-parsed request (connect + relay).
    async fn handle_request(&mut self, req: SOCKSReq) -> Result<usize, MerinoError> {
        debug!("Starting to relay data");

        // Log Request
        let displayed_addr = pretty_print_addr(&req.addr_type, &req.addr);
        info!(
            "New Request: Command: {:?} Addr: {}, Port: {}",
            req.command, displayed_addr, req.port
        );
        if let Some(stats) = self.stats.as_ref() {
            stats.note_request(self.client_id, req.command);
        }

        // Respond
        match req.command {
            // Use the Proxy to connect to the specified addr/port
            SockCommand::Connect => {
                debug!("Handling CONNECT Command");

                // A name that does not resolve is a property of the requested
                // destination, not a server failure, so it gets its own code.
                // `InvalidInput` is the other arm of `addr_to_socket`: a
                // malformed address, which is a bad request rather than an
                // unreachable host.
                let sock_addr = addr_to_socket(
                    &req.addr_type,
                    &req.addr,
                    req.port,
                    self.dns_cache.as_deref(),
                )
                .await
                .map_err(|e| match e.kind() {
                    io::ErrorKind::InvalidInput => MerinoError::Io(e),
                    _ => dns_failure_error(),
                })?;

                trace!("Connecting to: {:?}", sock_addr);

                let time_out = self.timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);

                let mut target = timeout(time_out, connect_any(&sock_addr))
                    .await
                    .map_err(|_| connect_timeout_error())?
                    .map_err(connect_error)?;

                trace!("Connected!");

                self.send_success_reply(None).await?;

                trace!("copy bidirectional");
                match copy_bidirectional_counted(
                    &mut self.stream,
                    &mut target,
                    self.stats.clone(),
                    self.relay_counters.clone(),
                )
                .await
                {
                    // ignore not connected for shutdown error
                    Err(e) if e.kind() == std::io::ErrorKind::NotConnected => {
                        trace!("already closed");
                        Ok(0)
                    }
                    Err(e) => Err(MerinoError::Io(e)),
                    Ok((s_to_t, t_to_s)) => {
                        if let Some(stats) = self.stats.as_ref() {
                            stats.note_relay(s_to_t, t_to_s);
                        }
                        Ok(t_to_s as usize)
                    }
                }
            }
            // Listen for a single inbound connection and relay it back.
            SockCommand::Bind => self.handle_bind(&req).await,
            // Relay UDP datagrams for the lifetime of the control connection.
            SockCommand::UdpAssosiate => self.handle_udp_associate(&req).await,
        }
    }

    /// Interface the `BIND` / `UDP ASSOCIATE` sockets should be bound to.
    ///
    /// Prefers the local address of the client-facing connection so the
    /// advertised `BND.ADDR` is reachable by the client; falls back to the
    /// unspecified IPv4 address when it is unknown.
    fn local_interface(&self) -> IpAddr {
        self.local_addr
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |addr| addr.ip())
    }

    /// Handle a `BIND` request (RFC 1928 §4).
    ///
    /// Binds an ephemeral listener on the proxy interface, replies with its
    /// address, waits for the anticipated inbound connection and then relays
    /// between it and the client until either side closes.
    async fn handle_bind(&mut self, req: &SOCKSReq) -> Result<usize, MerinoError> {
        debug!("Handling BIND Command");

        let listener = TcpListener::bind(SocketAddr::new(self.local_interface(), 0)).await?;
        let bound = listener.local_addr()?;
        info!("BIND listening on {}", bound);

        SocksReply::with_addr(ResponseCode::Success, bound)
            .send(&mut self.stream)
            .await?;

        let time_out = self.timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
        let (mut inbound, peer) = match timeout(time_out, listener.accept()).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(MerinoError::Io(e)),
            Err(_) => return Err(connect_timeout_error()),
        };
        trace!("BIND inbound connection from {}", peer);

        // Validate the client's expected peer when it supplied a concrete
        // address; 0.0.0.0 / :: means "any".
        if let Some(expected) = expected_ip(&req.addr_type, &req.addr)
            && expected != peer.ip()
        {
            warn!("BIND peer {} does not match requested {}", peer, expected);
            return Err(MerinoError::Socks(ResponseCode::RuleFailure));
        }

        // Second reply carries the address of the connected peer.
        SocksReply::with_addr(ResponseCode::Success, peer)
            .send(&mut self.stream)
            .await?;

        trace!("BIND relay");
        match copy_bidirectional_counted(
            &mut self.stream,
            &mut inbound,
            self.stats.clone(),
            self.relay_counters.clone(),
        )
        .await
        {
            Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                trace!("already closed");
                Ok(0)
            }
            Err(e) => Err(MerinoError::Io(e)),
            Ok((s_to_t, t_to_s)) => {
                if let Some(stats) = self.stats.as_ref() {
                    stats.note_relay(s_to_t, t_to_s);
                }
                Ok(t_to_s as usize)
            }
        }
    }

    /// Handle a `UDP ASSOCIATE` request (RFC 1928 §7).
    ///
    /// Binds an ephemeral UDP socket on the proxy interface, replies with its
    /// address, then relays datagrams between the client and their destinations
    /// until the TCP control connection closes.
    async fn handle_udp_associate(&mut self, req: &SOCKSReq) -> Result<usize, MerinoError> {
        debug!("Handling UDP ASSOCIATE Command");

        let socket = UdpSocket::bind(SocketAddr::new(self.local_interface(), 0)).await?;
        let bound = socket.local_addr()?;
        info!("UDP ASSOCIATE bound to {}", bound);

        SocksReply::with_addr(ResponseCode::Success, bound)
            .send(&mut self.stream)
            .await?;

        let expected_client = expected_ip(&req.addr_type, &req.addr);
        let control_peer_ip = self.peer_addr.map(|addr| addr.ip());
        let mut client_addr: Option<SocketAddr> = None;
        let mut destinations: VecDeque<SocketAddr> = VecDeque::new();
        let mut buf = vec![0u8; 65535];
        let mut control = [0u8; 1];

        loop {
            tokio::select! {
                read = self.stream.read(&mut control) => match read {
                    // EOF or a read error on the control channel tears the
                    // association down.
                    Ok(0) | Err(_) => {
                        debug!("UDP control connection closed");
                        break;
                    }
                    // Any data on the control channel is ignored.
                    Ok(_) => continue,
                },
                recv = socket.recv_from(&mut buf) => {
                    let (n, src) = match recv {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!("UDP recv error: {}", e);
                            break;
                        }
                    };
                    let Some(data) = buf.get(..n) else {
                        // `recv_from` never reports more than the buffer holds.
                        continue;
                    };

                    match client_addr {
                        None => {
                            // The first datagram identifies the client, unless
                            // it contradicts the address the client declared
                            // or comes from a different host than the one that
                            // opened the control connection.
                            let expected_ok =
                                expected_client.is_none_or(|expected| expected == src.ip());
                            let peer_ok = control_peer_ip.is_none_or(|peer| peer == src.ip());
                            if !expected_ok || !peer_ok {
                                warn!(
                                    "UDP datagram from unexpected source {}, dropping",
                                    src
                                );
                                continue;
                            }
                            client_addr = Some(src);
                        }
                        Some(client) if client == src => {}
                        Some(client) => {
                            // Only replies from destinations this client has
                            // actually sent to are relayed back; anything else
                            // could be unsolicited injection from another host.
                            if !destinations.contains(&src) {
                                debug!(
                                    "Dropping UDP datagram from uncontacted source {} for {}",
                                    src, client
                                );
                                continue;
                            }
                            // A reply from a contacted destination: re-frame it
                            // with the sender's address and forward to client.
                            let mut out = encode_udp_header(src);
                            out.extend_from_slice(data);
                            if let Some(stats) = self.stats.as_ref() {
                                stats.note_udp_reply(out.len() as u64);
                            }
                            if let Err(e) = socket.send_to(&out, client).await {
                                warn!("UDP relay to client failed: {}", e);
                            }
                            continue;
                        }
                    }

                    // Datagram from the client: forward the payload on.
                    let (header, consumed) = match parse_udp_header(data) {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            warn!("Invalid UDP header: {:?}", e);
                            continue;
                        }
                    };
                    if header.frag != 0 {
                        warn!("UDP fragmentation unsupported (FRAG={})", header.frag);
                        continue;
                    }
                    let target =
                        match addr_to_socket(
                            &header.addr_type,
                            header.addr,
                            header.port,
                            self.dns_cache.as_deref(),
                        )
                        .await
                        {
                            Ok(addrs) => addrs,
                            Err(e) => {
                                warn!("UDP destination resolution failed: {}", e);
                                continue;
                            }
                        };
                    if let Some(dest) = target.first().copied()
                        && let Some(payload) = data.get(consumed..)
                    {
                        if !destinations.contains(&dest) {
                            if destinations.len() >= MAX_UDP_DESTINATIONS
                                && let Some(evicted) = destinations.pop_front()
                            {
                                debug!("UDP destination table full, forgetting {}", evicted);
                            }
                            destinations.push_back(dest);
                        }
                        if let Some(stats) = self.stats.as_ref() {
                            stats.note_udp_datagram(payload.len() as u64);
                        }
                        if let Err(e) = socket.send_to(payload, dest).await {
                            warn!("UDP forward to {} failed: {}", dest, e);
                        }
                    }
                }
            }
        }

        Ok(0)
    }

    /// Return the avalible methods based on `self.auth_nmethods`
    async fn get_avalible_methods(&mut self) -> io::Result<Vec<u8>> {
        let mut methods: Vec<u8> = Vec::with_capacity(self.auth_nmethods as usize);
        for _ in 0..self.auth_nmethods {
            let mut method = [0u8; 1];
            self.stream.read_exact(&mut method).await?;
            if self.auth_methods.contains(&method[0]) {
                methods.append(&mut method.to_vec());
            }
        }
        Ok(methods)
    }
}

/// Error reported when the bounded outbound connect attempt runs out of time.
///
/// A timeout is not the same as the peer refusing the connection, so it is
/// reported as `TTL expired` (RFC 1928 §6) rather than `connection refused`.
/// This lets a client tell a blackholed or merely slow destination apart from
/// one that is actively rejecting the connection.
fn connect_timeout_error() -> MerinoError {
    MerinoError::Socks(ResponseCode::TtlExpired)
}

/// Error reported when the destination name cannot be resolved.
///
/// A name that does not resolve is `host unreachable` (RFC 1928 §6), which
/// lets a client tell it apart from a generic server failure.
fn dns_failure_error() -> MerinoError {
    MerinoError::Socks(ResponseCode::HostUnreachable)
}

/// Map a failed outbound connect to the closest reply code of RFC 1928 §6.
///
/// Only refusal was distinguished before, so every network error a client
/// could act on — unroutable network, unreachable host, bad local address —
/// came back as the generic `Failure` (`0x01`).
fn connect_error(error: io::Error) -> MerinoError {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => MerinoError::Socks(ResponseCode::ConnectionRefused),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::NetworkDown => {
            MerinoError::Socks(ResponseCode::NetworkUnreachable)
        }
        io::ErrorKind::HostUnreachable | io::ErrorKind::AddrNotAvailable => {
            MerinoError::Socks(ResponseCode::HostUnreachable)
        }
        _ => MerinoError::Io(error),
    }
}

/// Establish a TCP connection to the first address in `addrs` that accepts,
/// racing every remaining address after a short head start (RFC 8305
/// "Happy Eyeballs").
///
/// A strictly-ordered [`TcpStream::connect`] over the whole list hangs when
/// the first address is *blackholed* — routable, but with packets silently
/// dropped (for example an IPv6 prefix the upstream no longer forwards). The
/// kernel then burns its full SYN-retry window (minutes) before reporting an
/// error, so the caller's connection timeout expires and the IPv4 addresses
/// later in the list are never tried at all. Racing the remaining addresses
/// after a 250 ms head start lets a reachable path win while the broken one is
/// still retrying its SYN.
///
/// The first attempt starts immediately; each later attempt starts
/// [`CONNECT_ATTEMPT_DELAY`] after the previous one, with every delay running
/// concurrently rather than back-to-back (a cumulative loop sleep would take
/// O(N²): 250 ms · N(N−1)/2, e.g. 47 s for a 20-address answer, longer than
/// the connect budget). The first successful connection wins and all other
/// attempts are aborted. When every attempt fails, the last observed error is
/// returned.
async fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    // A bounded channel lets exactly one outcome be delivered per drain; the
    // first success the loop receives becomes the winner.
    let (result_tx, mut result_rx) = mpsc::channel::<io::Result<TcpStream>>(1);
    let mut attempts = JoinSet::new();

    for (index, addr) in addrs.iter().copied().enumerate() {
        let tx = result_tx.clone();
        attempts.spawn(async move {
            // Each attempt waits its own fixed offset from t=0 before
            // connecting, so the attempts overlap instead of serialising.
            if index > 0 {
                tokio::time::sleep(CONNECT_ATTEMPT_DELAY * index as u32).await;
            }
            // Every attempt reports its outcome; a slower success cannot
            // displace the winner because the receiver drains only one.
            let _ = tx.send(TcpStream::connect(addr).await).await;
        });
    }
    // Drop the sender kept in this scope so `result_rx` observes the channel
    // closing once every attempt has finished.
    drop(result_tx);

    let mut last_error: Option<io::Error> = None;
    loop {
        match result_rx.recv().await {
            Some(Ok(stream)) => {
                // The race is decided: cancel attempts still waiting so no
                // blackholed SYN keeps a task (and its socket) alive.
                attempts.abort_all();
                return Ok(stream);
            }
            Some(Err(error)) => {
                // A completed-but-failed attempt: remember the latest failure
                // and keep waiting for a live connection.
                last_error = Some(error);
            }
            None => {
                // Every attempt finished and none delivered a stream.
                attempts.abort_all();
                return Err(last_error.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "no address could be connected to",
                    )
                }));
            }
        }
    }
}

/// Default lifetime of an entry in the optional DNS cache.
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default entry cap for the optional DNS cache.
pub const DEFAULT_DNS_CACHE_ENTRIES: usize = 1024;

/// A resolved name held in the DNS cache.
struct CacheEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
    inserted_at: Instant,
}

/// Positive cache for `Domain` destination lookups.
///
/// Every domain `CONNECT` or `UDP ASSOCIATE` otherwise pays a full
/// `getaddrinfo` round (~0.25-0.5 ms measured on loopback, far more than the
/// rest of the handshake), which is worth avoiding when clients re-resolve the
/// same handful of names.
///
/// Deliberate properties, because caching client-supplied names trades
/// DNS-rebinding fidelity for latency:
///
/// - **Off unless configured.** [`Merino::set_dns_cache`] /
///   [`SocksServer::set_dns_cache`] enable it; the default is a fresh lookup
///   per request, preserving the previous behaviour exactly.
/// - **Only positive answers.** An empty result is never stored, so a name
///   that failed to resolve is retried next time.
/// - **Bounded.** At most `max_entries` names; expired entries are dropped
///   first and the oldest is evicted if that is not enough.
/// - **TTL is the cache's own, not the record's.** `getaddrinfo` does not
///   expose the authoritative TTL, so an entry lives for the configured
///   duration rather than the DNS answer's.
struct DnsCache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<String, CacheEntry>>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
    expired_dropped: AtomicU64,
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            expired_dropped: AtomicU64::new(0),
        }
    }

    /// Return the cached addresses for `name` when a live entry exists.
    fn get(&self, name: &str) -> Option<Vec<SocketAddr>> {
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            // A poisoned lock only means some other thread panicked while
            // updating the cache; falling back to a fresh lookup is safe.
            Err(poisoned) => poisoned.into_inner(),
        };

        let Some(entry) = entries.get(name) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if entry.expires_at <= Instant::now() {
            entries.remove(name);
            self.expired_dropped.fetch_add(1, Ordering::Relaxed);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(entry.addrs.clone())
    }

    /// Cache a successful lookup. Empty results are ignored.
    fn insert(&self, name: String, addrs: &[SocketAddr]) {
        if addrs.is_empty() {
            return;
        }

        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };

        let now = Instant::now();
        if entries.len() >= self.max_entries {
            let mut expired = 0u64;
            entries.retain(|_, entry| {
                if entry.expires_at > now {
                    true
                } else {
                    expired += 1;
                    false
                }
            });
            if expired > 0 {
                self.expired_dropped.fetch_add(expired, Ordering::Relaxed);
            }
            if entries.len() >= self.max_entries
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.inserted_at)
                    .map(|(name, _)| name.clone())
            {
                entries.remove(&oldest);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }

        entries.insert(
            name,
            CacheEntry {
                addrs: addrs.to_vec(),
                expires_at: now + self.ttl,
                inserted_at: now,
            },
        );
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    /// Point-in-time view of the cache for the statistics snapshot.
    fn snapshot(&self) -> crate::stats::DnsSnapshot {
        let now = Instant::now();
        let entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut names: Vec<crate::stats::DnsName> = entries
            .iter()
            .map(|(name, entry)| crate::stats::DnsName {
                name: sanitize_domain(name.as_bytes()),
                expires_in_secs: entry.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect();
        names.sort_by_key(|name| name.expires_in_secs);
        names.truncate(crate::stats::TOP_LIST_LEN);
        crate::stats::DnsSnapshot {
            enabled: true,
            ttl_secs: self.ttl.as_secs(),
            max_entries: self.max_entries,
            entries: entries.len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            expired_dropped: self.expired_dropped.load(Ordering::Relaxed),
            names,
        }
    }
}

/// Convert an address and AddrType to a SocketAddr
async fn addr_to_socket(
    addr_type: &AddrType,
    addr: &[u8],
    port: u16,
    cache: Option<&DnsCache>,
) -> io::Result<Vec<SocketAddr>> {
    match addr_type {
        AddrType::V6 => {
            let octets = <[u8; 16]>::try_from(addr).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "IPv6 address must be 16 bytes")
            })?;

            Ok(vec![SocketAddr::from(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            ))])
        }
        AddrType::V4 => {
            let octets = <[u8; 4]>::try_from(addr).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "IPv4 address must be 4 bytes")
            })?;

            Ok(vec![SocketAddr::from(SocketAddrV4::new(
                Ipv4Addr::from(octets),
                port,
            ))])
        }
        AddrType::Domain => {
            let mut domain = String::from_utf8_lossy(addr).to_string();
            domain.push(':');
            domain.push_str(&port.to_string());

            if let Some(cache) = cache
                && let Some(addrs) = cache.get(&domain)
            {
                trace!("DNS cache hit for {}", domain);
                return Ok(addrs);
            }

            let addrs: Vec<SocketAddr> = lookup_host(domain.clone()).await?.collect();
            if let Some(cache) = cache {
                cache.insert(domain, &addrs);
            }
            Ok(addrs)
        }
    }
}

/// Render client-supplied domain bytes for logging.
///
/// Names arrive from the network and are logged verbatim (see
/// `SOCKClient::handle_request`), so anything outside printable ASCII is shown
/// as a `\xNN` escape. Without this a client could push ANSI escapes or forged
/// log lines into an operator's terminal. Only the rendered form is escaped —
/// the bytes on the wire are untouched.
fn sanitize_domain(addr: &[u8]) -> String {
    let mut rendered = String::with_capacity(addr.len());
    for &byte in addr {
        match byte {
            0x20..=0x7e => rendered.push(char::from(byte)),
            _ => rendered.push_str(&format!("\\x{:02x}", byte)),
        }
    }
    rendered
}

/// Convert an AddrType and address to String
pub fn pretty_print_addr(addr_type: &AddrType, addr: &[u8]) -> String {
    match addr_type {
        AddrType::Domain => sanitize_domain(addr),
        AddrType::V4 => match addr {
            [a, b, c, d, ..] => format!("{a}.{b}.{c}.{d}"),
            _ => format!("<invalid ipv4: {} bytes>", addr.len()),
        },
        AddrType::V6 => {
            let Some(octets) = addr
                .get(..16)
                .and_then(|first| <[u8; 16]>::try_from(first).ok())
            else {
                return format!("<invalid ipv6: {} bytes>", addr.len());
            };

            Ipv6Addr::from(octets)
                .segments()
                .iter()
                .map(|segment| format!("{segment:x}"))
                .collect::<Vec<String>>()
                .join(":")
        }
    }
}

/// Extract a concrete IP from a request address, or `None` when the address is
/// a domain or the unspecified address (`0.0.0.0` / `::`), meaning "any".
fn expected_ip(addr_type: &AddrType, addr: &[u8]) -> Option<IpAddr> {
    let ip = match addr_type {
        AddrType::V4 => {
            let octets = addr
                .get(..4)
                .and_then(|first| <[u8; 4]>::try_from(first).ok())?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        AddrType::V6 => {
            let octets = addr
                .get(..16)
                .and_then(|first| <[u8; 16]>::try_from(first).ok())?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        AddrType::Domain => return None,
    };

    (!ip.is_unspecified()).then_some(ip)
}

/// A parsed RFC 1928 §7 UDP request header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpRequest<'a> {
    pub frag: u8,
    pub addr_type: AddrType,
    pub addr: &'a [u8],
    pub port: u16,
}

/// Parse a SOCKS5 UDP request header
/// (`RSV, RSV, FRAG, ATYP, DST.ADDR, DST.PORT`) from a byte slice.
///
/// Returns the header and the number of bytes consumed; the remaining bytes are
/// the datagram payload.
pub fn parse_udp_header(bytes: &[u8]) -> Result<(UdpRequest<'_>, usize), MerinoError> {
    let [_rsv, _rsv2, frag, atyp, rest @ ..] = bytes else {
        return Err(truncated());
    };
    let addr_type = AddrType::from(usize::from(*atyp))
        .ok_or(MerinoError::Socks(ResponseCode::AddrTypeNotSupported))?;

    let (addr, rest) = take_addr(rest, addr_type)?;
    let (port, rest) = take_port(rest)?;

    Ok((
        UdpRequest {
            frag: *frag,
            addr_type,
            addr,
            port,
        },
        bytes.len() - rest.len(),
    ))
}

/// Encode an RFC 1928 §7 UDP request header for `addr` with `FRAG = 0`.
pub fn encode_udp_header(addr: SocketAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(22);
    buf.push(RESERVED);
    buf.push(RESERVED);
    buf.push(0);
    match addr {
        SocketAddr::V4(addr) => {
            buf.push(AddrType::V4 as u8);
            buf.extend_from_slice(&addr.ip().octets());
            buf.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            buf.push(AddrType::V6 as u8);
            buf.extend_from_slice(&addr.ip().octets());
            buf.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    buf
}

/// Proxy User Request
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SOCKSReq {
    pub version: u8,
    pub command: SockCommand,
    pub addr_type: AddrType,
    pub addr: Vec<u8>,
    pub port: u16,
}

/// Error used by the pure parsers when a message ends before all of its
/// declared fields have been read.
/// Split the first `len` bytes off the front of a frame.
///
/// Everything the parsers take off the wire goes through here, so the bounds
/// check lives in one place instead of at every indexing site.
fn take(bytes: &[u8], len: usize) -> Result<(&[u8], &[u8]), MerinoError> {
    if bytes.len() < len {
        return Err(truncated());
    }
    Ok(bytes.split_at(len))
}

/// Take the address described by `addr_type` off the front of a frame,
/// returning it with the bytes that follow.
fn take_addr(bytes: &[u8], addr_type: AddrType) -> Result<(&[u8], &[u8]), MerinoError> {
    match addr_type {
        AddrType::Domain => match bytes {
            [dlen, rest @ ..] => take(rest, usize::from(*dlen)),
            [] => Err(truncated()),
        },
        AddrType::V4 => take(bytes, 4),
        AddrType::V6 => take(bytes, 16),
    }
}

/// Take a big-endian port off the front of a frame.
fn take_port(bytes: &[u8]) -> Result<(u16, &[u8]), MerinoError> {
    match bytes {
        [hi, lo, rest @ ..] => Ok((u16::from(*hi) << 8 | u16::from(*lo), rest)),
        _ => Err(truncated()),
    }
}

pub(crate) fn truncated() -> MerinoError {
    MerinoError::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated SOCKS message",
    ))
}

/// Longest username or password in the list, or zero when it is empty.
///
/// This is the fixed width used by [`ct_eq`], so it is computed once per
/// server rather than per login.
fn credential_width(users: &[User]) -> usize {
    users
        .iter()
        .map(|user| user.username.len().max(user.password.len()))
        .max()
        .unwrap_or(0)
}

/// Compare two byte strings with the same work for every input length.
///
/// `width` is the longest credential this server stores, so the loop runs a
/// fixed number of iterations whatever the incoming bytes are: timing reveals
/// neither the stored credential length nor where the incoming value first
/// diverges. The length check is folded into the accumulator instead of
/// short-circuiting. A value longer than `width` is rejected by that length
/// mismatch — the wire caps credentials at 255 bytes, so it cannot spuriously
/// match.
///
/// Cost is proportional to `width` rather than to the actual length compared,
/// so the scan is measurably slower than the previous length-short-circuiting
/// version: `benches/parse.rs` measures 1.75x on a 10k-user list (110 -> 193
/// us of lookup) and no change for the small lists this proxy is normally run
/// with. Padding to the 255-byte wire maximum instead was measured at 46x
/// (4.1 ms), so the per-server width is what makes the trade bearable.
fn ct_eq(a: &[u8], b: &[u8], width: usize) -> bool {
    let mut diff = u8::from(a.len() != b.len());
    for i in 0..width {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// Parse the SOCKS5 greeting (`VER, NMETHODS, METHODS..`) from a byte slice.
///
/// Returns `(version, nmethods, methods, consumed)`. Only the bytes belonging
/// to the greeting are inspected; trailing pipelined data is left untouched.
pub fn parse_greeting(bytes: &[u8]) -> Result<(u8, u8, Vec<u8>, usize), MerinoError> {
    let [version, nmethods, rest @ ..] = bytes else {
        return Err(truncated());
    };
    let methods = take(rest, usize::from(*nmethods))?.0.to_vec();
    let consumed = 2 + methods.len();

    Ok((*version, *nmethods, methods, consumed))
}

/// A parsed USERPASS sub-negotiation frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPassRequest<'a> {
    pub version: u8,
    pub username: &'a [u8],
    pub password: &'a [u8],
}

/// Parse a USERPASS sub-negotiation frame
/// (`VER, ULEN, UNAME.., PLEN, PASSWD..`) from a byte slice.
///
/// Returns the parsed request and the number of bytes consumed.
pub fn parse_userpass(bytes: &[u8]) -> Result<(UserPassRequest<'_>, usize), MerinoError> {
    let [version, ulen, rest @ ..] = bytes else {
        return Err(truncated());
    };

    let (username, rest) = take(rest, usize::from(*ulen))?;

    let [plen, rest @ ..] = rest else {
        return Err(truncated());
    };
    let (password, rest) = take(rest, usize::from(*plen))?;

    Ok((
        UserPassRequest {
            version: *version,
            username,
            password,
        },
        bytes.len() - rest.len(),
    ))
}

/// Parse a SOCKS5 request (`VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT`) from a
/// byte slice.
///
/// Returns the request and the number of bytes consumed. The address length is
/// derived from `ATYP`, and the slice must contain exactly that many address
/// bytes plus the two port bytes; anything short yields `truncated()`.
pub fn parse_request(bytes: &[u8]) -> Result<(SOCKSReq, usize), MerinoError> {
    let [version, command, _rsv, atyp, rest @ ..] = bytes else {
        return Err(truncated());
    };
    let command = SockCommand::from(usize::from(*command))
        .ok_or(MerinoError::Socks(ResponseCode::CommandNotSupported))?;
    let addr_type = AddrType::from(usize::from(*atyp))
        .ok_or(MerinoError::Socks(ResponseCode::AddrTypeNotSupported))?;

    let (addr, rest) = take_addr(rest, addr_type)?;
    let (port, rest) = take_port(rest)?;

    Ok((
        SOCKSReq {
            version: *version,
            command,
            addr_type,
            addr: addr.to_vec(),
            port,
        },
        bytes.len() - rest.len(),
    ))
}

/// Encode an 8-byte SOCKS4 reply for `status`.
///
/// Only GRANTED (0x5A) and REJECTED (0x5B) are produced: this proxy does not
/// implement the RFC 1413 ident check, so the ident-specific codes never
/// apply.
fn socks4_reply(status: ResponseCode) -> [u8; 8] {
    let code = match status {
        ResponseCode::Success => 0x5A,
        _ => 0x5B,
    };
    [0x00, code, 0x00, 0x00, 0, 0, 0, 0]
}

/// Parse a SOCKS4 / SOCKS4a request
/// (`VN, CD, DSTPORT, DSTIP, USERID NUL [SOCKS4a DOMAIN NUL]`) from a slice.
///
/// `CD` 1 (`CONNECT`) maps to [`SockCommand::Connect`]; other commands are
/// rejected with [`ResponseCode::CommandNotSupported`]. A `DSTIP` of
/// `0.0.0.x` with `x != 0` marks a SOCKS4a request whose destination follows
/// the `USERID` as a NUL-terminated domain name. Returns the request and the
/// number of bytes consumed.
pub fn parse_request_v4(bytes: &[u8]) -> Result<(SOCKSReq, usize), MerinoError> {
    let [
        version,
        command,
        port_hi,
        port_lo,
        ip0,
        ip1,
        ip2,
        ip3,
        rest @ ..,
    ] = bytes
    else {
        return Err(truncated());
    };
    if *version != SOCKS4_VERSION {
        return Err(MerinoError::Socks(ResponseCode::Failure));
    }
    let command = match *command {
        0x01 => SockCommand::Connect,
        _ => return Err(MerinoError::Socks(ResponseCode::CommandNotSupported)),
    };
    let port = u16::from_be_bytes([*port_hi, *port_lo]);
    let ip = [*ip0, *ip1, *ip2, *ip3];

    let userid_end = rest.iter().position(|&b| b == 0).ok_or_else(truncated)?;
    if userid_end > MAX_SOCKS4_FIELD {
        return Err(truncated());
    }
    let (_, tail) = take(rest, userid_end + 1)?;

    if ip
        .first_chunk::<3>()
        .is_some_and(|prefix| *prefix == [0, 0, 0])
        && ip.get(3).is_some_and(|last| *last != 0)
    {
        // SOCKS4a: the destination is a NUL-terminated domain name.
        let domain_end = tail.iter().position(|&b| b == 0).ok_or_else(truncated)?;
        if domain_end == 0 || domain_end > MAX_SOCKS4_FIELD {
            return Err(truncated());
        }
        let (domain, rest) = take(tail, domain_end)?;
        let (_, rest) = take(rest, 1)?;
        return Ok((
            SOCKSReq {
                version: SOCKS4_VERSION,
                command,
                addr_type: AddrType::Domain,
                addr: domain.to_vec(),
                port,
            },
            bytes.len() - rest.len(),
        ));
    }

    Ok((
        SOCKSReq {
            version: SOCKS4_VERSION,
            command,
            addr_type: AddrType::V4,
            addr: ip.to_vec(),
            port,
        },
        bytes.len() - tail.len(),
    ))
}

/// Read one NUL-terminated SOCKS4 field from `stream`, returning it without
/// the terminator.
async fn read_socks4_field<T>(stream: &mut T, what: &str) -> Result<Vec<u8>, MerinoError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut field = Vec::new();
    loop {
        if field.len() > MAX_SOCKS4_FIELD {
            warn!("SOCKS4 {} exceeds {} bytes", what, MAX_SOCKS4_FIELD);
            return Err(MerinoError::Socks(ResponseCode::Failure));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            return Ok(field);
        }
        field.push(byte[0]);
    }
}

/// Read and parse a SOCKS4 / SOCKS4a request from `stream`.
///
/// `command` is the `CD` byte already consumed along with the version byte.
async fn read_request_v4<T>(stream: &mut T, command: u8) -> Result<SOCKSReq, MerinoError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut fixed = [0u8; 6];
    stream.read_exact(&mut fixed).await?;
    let mut frame = Vec::with_capacity(16);
    frame.push(SOCKS4_VERSION);
    frame.push(command);
    frame.extend_from_slice(&fixed);

    let userid = read_socks4_field(stream, "USERID").await?;
    frame.extend_from_slice(&userid);
    frame.push(0);

    // `fixed` is DSTPORT(2) followed by DSTIP(4); SOCKS4a uses 0.0.0.x with
    // a non-zero x.
    let is_v4a = fixed.get(2..5) == Some(&[0, 0, 0]) && fixed.get(5).is_some_and(|last| *last != 0);
    if is_v4a {
        let domain = read_socks4_field(stream, "domain").await?;
        frame.extend_from_slice(&domain);
        frame.push(0);
    }

    let (req, _) = parse_request_v4(&frame)?;
    Ok(req)
}

impl SOCKSReq {
    /// Parse a SOCKS Req from a TcpStream
    async fn from_stream<T>(stream: &mut T) -> Result<Self, MerinoError>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // From rfc 1928 (S4), the SOCKS request is formed as follows:
        //
        //    +----+-----+-------+------+----------+----------+
        //    |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
        //    +----+-----+-------+------+----------+----------+
        //    | 1  |  1  | X'00' |  1   | Variable |    2     |
        //    +----+-----+-------+------+----------+----------+
        //
        // Where:
        //
        //      o  VER    protocol version: X'05'
        //      o  CMD
        //         o  CONNECT X'01'
        //         o  BIND X'02'
        //         o  UDP ASSOCIATE X'03'
        //      o  RSV    RESERVED
        //      o  ATYP   address type of following address
        //         o  IP V4 address: X'01'
        //         o  DOMAINNAME: X'03'
        //         o  IP V6 address: X'04'
        //      o  DST.ADDR       desired destination address
        //      o  DST.PORT desired destination port in network octet
        //         order
        trace!("Server waiting for connect");
        // Read the fixed request header first so the address type is known.
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;
        trace!("Server received {:?}", header);

        if header[0] != SOCKS_VERSION {
            warn!("from_stream Unsupported version: SOCKS{}", header[0]);
            return Err(MerinoError::Socks(ResponseCode::Failure));
        }

        // Reject unsupported commands / address types before reading the
        // variable-length body, matching the original error replies. The
        // error is returned (not written here) so `run_client` can send the
        // correct reply before shutting the stream down.
        if SockCommand::from(header[1] as usize).is_none() {
            warn!("Invalid Command");
            return Err(MerinoError::Socks(ResponseCode::CommandNotSupported));
        }
        let addr_type = match AddrType::from(header[3] as usize) {
            Some(addr) => addr,
            None => {
                error!("No Addr");
                return Err(MerinoError::Socks(ResponseCode::AddrTypeNotSupported));
            }
        };

        // Assemble the complete frame byte-for-byte, then hand it to the pure
        // parser. Keeping the wire format in one place makes it directly
        // fuzzable and avoids duplicated length arithmetic.
        let mut frame = Vec::with_capacity(22);
        frame.extend_from_slice(&header);

        match addr_type {
            AddrType::Domain => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                frame.push(dlen[0]);
                let mut domain = vec![0u8; dlen[0] as usize];
                stream.read_exact(&mut domain).await?;
                frame.extend_from_slice(&domain);
            }
            AddrType::V4 => {
                let mut addr = [0u8; 4];
                stream.read_exact(&mut addr).await?;
                frame.extend_from_slice(&addr);
            }
            AddrType::V6 => {
                let mut addr = [0u8; 16];
                stream.read_exact(&mut addr).await?;
                frame.extend_from_slice(&addr);
            }
        }

        // Read DST.port
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await?;
        frame.extend_from_slice(&port);

        let (req, _consumed) = parse_request(&frame)?;
        Ok(req)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // Tests may index for brevity: a panic here is a failed test, not a
    // production hazard.
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn addr_type_from_byte() {
        assert_eq!(AddrType::from(1), Some(AddrType::V4));
        assert_eq!(AddrType::from(3), Some(AddrType::Domain));
        assert_eq!(AddrType::from(4), Some(AddrType::V6));
        assert_eq!(AddrType::from(0), None);
        assert_eq!(AddrType::from(2), None);
        assert_eq!(AddrType::from(255), None);
    }

    #[test]
    fn sock_command_from_byte() {
        assert!(matches!(SockCommand::from(1), Some(SockCommand::Connect)));
        assert!(matches!(SockCommand::from(2), Some(SockCommand::Bind)));
        assert!(matches!(
            SockCommand::from(3),
            Some(SockCommand::UdpAssosiate)
        ));
        assert!(SockCommand::from(0).is_none());
        assert!(SockCommand::from(4).is_none());
        assert!(SockCommand::from(255).is_none());
    }

    #[test]
    fn pretty_print_ipv4() {
        assert_eq!(
            pretty_print_addr(&AddrType::V4, &[127, 0, 0, 1]),
            "127.0.0.1"
        );
        assert_eq!(pretty_print_addr(&AddrType::V4, &[8, 8, 4, 4]), "8.8.4.4");
    }

    #[test]
    fn pretty_print_ipv6() {
        let raw = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        assert_eq!(
            pretty_print_addr(&AddrType::V6, &raw),
            "2001:db8:0:0:0:0:0:1"
        );
    }

    #[test]
    fn pretty_print_domain() {
        assert_eq!(
            pretty_print_addr(&AddrType::Domain, b"example.com"),
            "example.com"
        );
    }

    #[test]
    fn pretty_print_domain_escapes_control_bytes() {
        // A client-supplied name must never reach a log verbatim: ANSI escape,
        // CR/LF injection and non-ASCII bytes are all escaped.
        assert_eq!(
            pretty_print_addr(&AddrType::Domain, b"\x1b[31mexample.com"),
            "\\x1b[31mexample.com"
        );
        assert_eq!(
            pretty_print_addr(&AddrType::Domain, b"a\x00b\x0ac\x0dd\xff"),
            "a\\x00b\\x0ac\\x0dd\\xff"
        );
        // Printable ASCII, spaces included, is passed through untouched.
        assert_eq!(pretty_print_addr(&AddrType::Domain, b"a b~!"), "a b~!");
    }

    #[test]
    fn user_store_swaps_credentials_atomically() {
        let store = UserStore::new(vec![User::new("alice", "secret")]);
        assert_eq!(store.len(), 1);
        let (users, width) = store.snapshot();
        assert_eq!(users.len(), 1);
        assert_eq!(width, 6);

        let count = store.replace(vec![
            User::new("bob", "hunter2"),
            User::new("carol", "passphrase"),
        ]);
        assert_eq!(count, 2);
        let (users, width) = store.snapshot();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].username, "bob");
        assert_eq!(width, 10);
    }

    #[test]
    fn parse_socks4_connect() {
        let mut frame = vec![0x04, 0x01, 0x01, 0xbb, 127, 0, 0, 1];
        frame.extend_from_slice(b"user\0");
        let (req, consumed) = parse_request_v4(&frame).unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(req.version, 0x04);
        assert_eq!(req.command, SockCommand::Connect);
        assert_eq!(req.addr_type, AddrType::V4);
        assert_eq!(req.addr, vec![127, 0, 0, 1]);
        assert_eq!(req.port, 0x01bb);
    }

    #[test]
    fn parse_socks4a_connect() {
        let mut frame = vec![0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1];
        frame.extend_from_slice(b"\0");
        frame.extend_from_slice(b"example.com\0");
        let (req, consumed) = parse_request_v4(&frame).unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(req.addr_type, AddrType::Domain);
        assert_eq!(req.addr, b"example.com".to_vec());
        assert_eq!(req.port, 80);
    }

    #[test]
    fn parse_socks4_rejects_malformed_frames() {
        // Truncated fixed header.
        assert!(parse_request_v4(&[0x04, 0x01, 0x00]).is_err());
        // Missing USERID terminator.
        assert!(parse_request_v4(&[0x04, 0x01, 0, 80, 127, 0, 0, 1, b'x']).is_err());
        // SOCKS4a with no domain name.
        assert!(parse_request_v4(&[0x04, 0x01, 0, 80, 0, 0, 0, 1, 0, 0]).is_err());
        // SOCKS4a with an unterminated domain.
        let mut frame = vec![0x04, 0x01, 0, 80, 0, 0, 0, 1, 0];
        frame.extend_from_slice(b"example.com");
        assert!(parse_request_v4(&frame).is_err());
        // Wrong version.
        assert!(matches!(
            parse_request_v4(&[0x05, 0x01, 0, 80, 127, 0, 0, 1, 0]),
            Err(MerinoError::Socks(ResponseCode::Failure))
        ));
        // BIND is not supported over the v4 path.
        assert!(matches!(
            parse_request_v4(&[0x04, 0x02, 0, 80, 127, 0, 0, 1, 0]),
            Err(MerinoError::Socks(ResponseCode::CommandNotSupported))
        ));
        // Oversized USERID.
        let mut frame = vec![0x04, 0x01, 0, 80, 127, 0, 0, 1];
        frame.extend_from_slice(&[b'x'; 300]);
        frame.push(0);
        assert!(parse_request_v4(&frame).is_err());
    }

    #[test]
    fn socks4_reply_codes() {
        assert_eq!(
            socks4_reply(ResponseCode::Success),
            [0, 0x5a, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            socks4_reply(ResponseCode::Failure),
            [0, 0x5b, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            socks4_reply(ResponseCode::ConnectionRefused),
            [0, 0x5b, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn socks_reply_wire_format() {
        let success = SocksReply::new(ResponseCode::Success);
        assert_eq!(success.buf, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let failure = SocksReply::new(ResponseCode::ConnectionRefused);
        assert_eq!(failure.buf, [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn method_and_response_codes_match_rfc() {
        assert_eq!(AuthMethods::NoAuth as u8, 0x00);
        assert_eq!(AuthMethods::UserPass as u8, 0x02);
        assert_eq!(AuthMethods::NoMethods as u8, 0xFF);

        assert_eq!(ResponseCode::Success as u8, 0x00);
        assert_eq!(ResponseCode::Failure as u8, 0x01);
        assert_eq!(ResponseCode::RuleFailure as u8, 0x02);
        assert_eq!(ResponseCode::NetworkUnreachable as u8, 0x03);
        assert_eq!(ResponseCode::HostUnreachable as u8, 0x04);
        assert_eq!(ResponseCode::ConnectionRefused as u8, 0x05);
        assert_eq!(ResponseCode::TtlExpired as u8, 0x06);
        assert_eq!(ResponseCode::CommandNotSupported as u8, 0x07);
        assert_eq!(ResponseCode::AddrTypeNotSupported as u8, 0x08);
    }

    #[test]
    fn merino_error_to_response_code() {
        let socks: ResponseCode = MerinoError::Socks(ResponseCode::HostUnreachable).into();
        assert_eq!(socks as u8, ResponseCode::HostUnreachable as u8);

        let io: ResponseCode = MerinoError::Io(io::Error::other("boom")).into();
        assert_eq!(io as u8, ResponseCode::Failure as u8);
    }

    #[test]
    fn client_disconnects_are_classified() {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(is_disconnect_kind(kind));
            assert!(is_client_disconnect(&MerinoError::Io(io::Error::new(
                kind, "gone"
            ))));
        }

        // Genuine proxy faults and unrelated I/O errors must still be reported.
        assert!(!is_client_disconnect(&MerinoError::Socks(
            ResponseCode::HostUnreachable
        )));
        assert!(!is_client_disconnect(&MerinoError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nope"
        ))));
        assert!(!is_disconnect_kind(io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn connection_failures_are_classified() {
        // Routine per-connection failures must be logged at INFO, not ERROR.
        for code in [
            ResponseCode::NetworkUnreachable,
            ResponseCode::HostUnreachable,
            ResponseCode::ConnectionRefused,
            ResponseCode::TtlExpired,
        ] {
            assert!(is_connection_failure(&MerinoError::Socks(code)));
        }
        assert!(is_connection_failure(&MerinoError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "snooze"
        ))));

        // Genuine proxy faults and unrelated failures stay at ERROR.
        assert!(!is_connection_failure(&MerinoError::Socks(
            ResponseCode::Failure
        )));
        assert!(!is_connection_failure(&MerinoError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nope"
        ))));
        // Disconnects belong to the debug bucket, not INFO.
        assert!(!is_connection_failure(&MerinoError::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "hang up"
        ))));
    }

    #[test]
    fn default_connect_timeout_is_reasonable() {
        // Guards against reintroducing the old 500 ms fallback, which was too
        // short for any destination beyond the local network.
        assert!(DEFAULT_CONNECT_TIMEOUT >= Duration::from_secs(5));
    }

    #[test]
    fn connect_timeout_maps_to_ttl_expired() {
        assert!(matches!(
            connect_timeout_error(),
            MerinoError::Socks(ResponseCode::TtlExpired)
        ));
    }

    #[tokio::test]
    async fn addr_to_socket_ipv4() {
        let addr = addr_to_socket(&AddrType::V4, &[127, 0, 0, 1], 8080, None)
            .await
            .unwrap();
        assert_eq!(
            addr,
            vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(127, 0, 0, 1),
                8080
            ))]
        );
    }

    #[tokio::test]
    async fn addr_to_socket_ipv6() {
        let raw = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let addr = addr_to_socket(&AddrType::V6, &raw, 443, None)
            .await
            .unwrap();
        assert_eq!(
            addr,
            vec![SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                443,
                0,
                0
            ))]
        );
    }

    #[test]
    fn user_deserializes_from_csv() {
        let data = "username,password\nalice,secret\n";
        let mut rdr = csv::Reader::from_reader(data.as_bytes());
        let users: Vec<User> = rdr.deserialize().map(|r| r.unwrap()).collect();
        assert_eq!(
            users,
            vec![User {
                username: "alice".into(),
                password: "secret".into(),
            }]
        );
    }

    #[test]
    fn parse_greeting_basic() {
        let (version, nmethods, methods, consumed) =
            parse_greeting(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        assert_eq!(version, 0x05);
        assert_eq!(nmethods, 0x02);
        assert_eq!(methods, vec![0x00, 0x02]);
        assert_eq!(consumed, 4);
    }

    #[test]
    fn parse_greeting_leaves_pipelined_bytes() {
        let (_, _, methods, consumed) = parse_greeting(&[0x05, 0x01, 0x00, 0xAA, 0xBB]).unwrap();
        assert_eq!(methods, vec![0x00]);
        assert_eq!(consumed, 3);
    }

    #[test]
    fn parse_greeting_truncated_errors() {
        assert!(parse_greeting(&[]).is_err());
        assert!(parse_greeting(&[0x05]).is_err());
        // claims two methods but supplies one
        assert!(parse_greeting(&[0x05, 0x02, 0x00]).is_err());
    }

    #[test]
    fn parse_userpass_basic() {
        let frame = [0x01, 0x02, b'a', b'b', 0x03, b'x', b'y', b'z'];
        let (parsed, consumed) = parse_userpass(&frame).unwrap();
        assert_eq!(parsed.version, 0x01);
        assert_eq!(parsed.username, b"ab");
        assert_eq!(parsed.password, b"xyz");
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn parse_userpass_truncated_errors() {
        assert!(parse_userpass(&[]).is_err());
        assert!(parse_userpass(&[0x01, 0x05, b'a']).is_err());
        // no password length byte
        assert!(parse_userpass(&[0x01, 0x01, b'a']).is_err());
        // password length exceeds body
        assert!(parse_userpass(&[0x01, 0x01, b'a', 0x04, b'b']).is_err());
    }

    #[test]
    fn parse_request_ipv4_roundtrip() {
        let frame = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90];
        let (req, consumed) = parse_request(&frame).unwrap();
        assert_eq!(req.version, 0x05);
        assert_eq!(req.command, SockCommand::Connect);
        assert_eq!(req.addr_type, AddrType::V4);
        assert_eq!(req.addr, vec![127, 0, 0, 1]);
        assert_eq!(req.port, 8080);
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn parse_request_domain_roundtrip() {
        let mut frame = vec![0x05, 0x01, 0x00, 0x03, 11];
        frame.extend_from_slice(b"example.com");
        frame.extend_from_slice(&443u16.to_be_bytes());
        let (req, consumed) = parse_request(&frame).unwrap();
        assert_eq!(req.addr_type, AddrType::Domain);
        assert_eq!(req.addr, b"example.com");
        assert_eq!(req.port, 443);
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn parse_request_rejects_bad_command_and_addr_type() {
        assert!(matches!(
            parse_request(&[0x05, 0x09, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
            Err(MerinoError::Socks(ResponseCode::CommandNotSupported))
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x02, 0, 0, 0, 0]),
            Err(MerinoError::Socks(ResponseCode::AddrTypeNotSupported))
        ));
    }

    #[test]
    fn parse_request_truncated_errors() {
        assert!(parse_request(&[0x05, 0x01, 0x00]).is_err());
        // claims 4-byte IPv4 but supplies 3
        assert!(parse_request(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3]).is_err());
        // full address but no port
        assert!(parse_request(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00]).is_err());
        // domain length exceeds body
        assert!(parse_request(&[0x05, 0x01, 0x00, 0x03, 200, b'a']).is_err());
    }

    #[test]
    fn pretty_print_short_addresses_do_not_panic() {
        assert!(pretty_print_addr(&AddrType::V4, &[1, 2]).contains("invalid"));
        assert!(pretty_print_addr(&AddrType::V6, &[1, 2, 3]).contains("invalid"));
    }

    #[test]
    fn connect_error_maps_network_failures_to_reply_codes() {
        let code_of = |kind: io::ErrorKind| match connect_error(io::Error::from(kind)) {
            MerinoError::Socks(code) => code,
            other => panic!("expected a SOCKS reply code, got {other:?}"),
        };

        assert!(matches!(
            code_of(io::ErrorKind::ConnectionRefused),
            ResponseCode::ConnectionRefused
        ));
        assert!(matches!(
            code_of(io::ErrorKind::NetworkUnreachable),
            ResponseCode::NetworkUnreachable
        ));
        assert!(matches!(
            code_of(io::ErrorKind::NetworkDown),
            ResponseCode::NetworkUnreachable
        ));
        assert!(matches!(
            code_of(io::ErrorKind::HostUnreachable),
            ResponseCode::HostUnreachable
        ));
        assert!(matches!(
            code_of(io::ErrorKind::AddrNotAvailable),
            ResponseCode::HostUnreachable
        ));

        // Anything the client cannot act on stays a generic failure.
        assert!(matches!(
            connect_error(io::Error::from(io::ErrorKind::PermissionDenied)),
            MerinoError::Io(_)
        ));
    }

    #[test]
    fn dns_failure_is_host_unreachable() {
        assert!(matches!(
            dns_failure_error(),
            MerinoError::Socks(ResponseCode::HostUnreachable)
        ));
    }

    #[test]
    fn ct_eq_is_equality() {
        let width = 8;
        assert!(ct_eq(b"secret", b"secret", width));
        assert!(!ct_eq(b"secret", b"secrez", width));
        assert!(!ct_eq(b"secret", b"secret2", width));
        assert!(!ct_eq(b"", b"x", width));
        assert!(ct_eq(b"", b"", width));
        // A value longer than the configured width still cannot match a
        // shorter one by being truncated.
        assert!(!ct_eq(b"secrets!", b"secret", width));
        assert!(!ct_eq(b"secret", b"secrets!", width));
        // Embedded NULs are compared rather than treated as padding.
        assert!(!ct_eq(b"sec\0ret", b"secret", width));
    }

    #[test]
    fn credential_width_is_the_longest_value() {
        assert_eq!(credential_width(&[]), 0);
        assert_eq!(
            credential_width(&[User::new("alice", "secret")]),
            "secret".len()
        );
        assert_eq!(
            credential_width(&[User::new("alice", "secret"), User::new("bob", "hunter2!")]),
            "hunter2!".len()
        );
    }

    #[test]
    fn per_ip_limiter_bounds_each_source_and_releases_on_drop() {
        let limiter = Arc::new(PerIpLimiter::new(1));
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();

        let held = limiter.try_acquire(ip).expect("first slot");
        assert!(
            limiter.try_acquire(ip).is_none(),
            "a source at its limit must be refused"
        );
        // Other sources are not affected by one being at its limit.
        let other_held = limiter.try_acquire(other).expect("other source allowed");

        drop(held);
        assert!(
            limiter.try_acquire(ip).is_some(),
            "dropping the slot frees it"
        );
        drop(other_held);
    }

    #[test]
    fn dns_cache_returns_positive_entries_only() {
        let cache = DnsCache::new(Duration::from_secs(60), 8);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();

        // Nothing cached yet.
        assert_eq!(cache.get("example.com:80"), None);

        cache.insert("example.com:80".to_string(), &[addr]);
        assert_eq!(cache.get("example.com:80"), Some(vec![addr]));

        // A failed lookup must not be remembered: the name is retried.
        cache.insert("nxdomain.invalid:80".to_string(), &[]);
        assert_eq!(cache.get("nxdomain.invalid:80"), None);
        // The port is part of the key.
        assert_eq!(cache.get("example.com:443"), None);
    }

    #[test]
    fn dns_cache_expires_after_its_ttl() {
        let cache = DnsCache::new(Duration::ZERO, 8);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        cache.insert("example.com:80".to_string(), &[addr]);

        // Already past its expiry, so it is dropped rather than returned.
        assert_eq!(cache.get("example.com:80"), None);
        assert!(cache.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn dns_cache_is_bounded_and_evicts_the_oldest() {
        let cache = DnsCache::new(Duration::from_secs(60), 2);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();

        for name in ["first:80", "second:80", "third:80"] {
            cache.insert(name.to_string(), &[addr]);
        }

        assert_eq!(cache.entries.lock().unwrap().len(), 2);
        assert!(cache.get("third:80").is_some(), "newest entry survives");
    }

    #[test]
    fn dns_cache_has_at_least_one_slot() {
        let cache = DnsCache::new(Duration::from_secs(60), 0);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        cache.insert("example.com:80".to_string(), &[addr]);
        assert_eq!(cache.get("example.com:80"), Some(vec![addr]));
    }

    #[test]
    fn dns_cache_accounts_hits_misses_evictions_and_expiry() {
        let cache = DnsCache::new(Duration::from_secs(60), 2);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();

        // Miss (nothing cached yet), then hits once inserted.
        assert_eq!(cache.get("example.com:80"), None);
        cache.insert("example.com:80".to_string(), &[addr]);
        assert_eq!(cache.get("example.com:80"), Some(vec![addr]));
        assert_eq!(cache.get("example.com:80"), Some(vec![addr]));

        // Empty results are never cached and still count as a miss.
        cache.insert("nxdomain.invalid:80".to_string(), &[]);
        assert_eq!(cache.get("nxdomain.invalid:80"), None);

        // Filling past capacity evicts the oldest entry.
        cache.insert("a:80".to_string(), &[addr]);
        cache.insert("b:80".to_string(), &[addr]);
        cache.insert("c:80".to_string(), &[addr]);

        let snap = cache.snapshot();
        assert_eq!(snap.hits, 2);
        assert_eq!(snap.misses, 2);
        assert_eq!(snap.inserts, 4);
        assert_eq!(snap.evictions, 2);
        assert_eq!(snap.entries, 2);
        assert_eq!(snap.names.len(), 2);
        assert!(snap.enabled);
        assert_eq!(snap.max_entries, 2);

        // A zero-TTL entry is dropped on read and counted as expired.
        let expired = DnsCache::new(Duration::ZERO, 8);
        expired.insert("gone:80".to_string(), &[addr]);
        assert_eq!(expired.get("gone:80"), None);
        let snap = expired.snapshot();
        assert_eq!(snap.expired_dropped, 1);
        assert_eq!(snap.entries, 0);
    }

    #[tokio::test]
    async fn new_no_auth_builds_client() {
        let (_peer, stream) = tokio::io::duplex(64);
        let mut client = SOCKClient::new_no_auth(stream, Some(Duration::from_secs(1)));
        assert_eq!(client.auth_nmethods, 0);
        assert_eq!(client.socks_version, 0);
        assert_eq!(client.auth_methods.as_slice(), &[AuthMethods::NoAuth as u8]);
        let _ = client.stream_mut();
    }

    #[tokio::test]
    async fn addr_to_socket_rejects_short_addresses() {
        assert!(
            addr_to_socket(&AddrType::V4, &[1, 2, 3], 0, None)
                .await
                .is_err()
        );
        assert!(
            addr_to_socket(&AddrType::V6, &[0u8; 15], 0, None)
                .await
                .is_err()
        );
    }

    #[test]
    fn parse_request_truncated_domain_and_v6() {
        // domain ATYP with no length byte
        assert!(parse_request(&[0x05, 0x01, 0x00, 0x03]).is_err());
        // IPv6 ATYP with a short address
        assert!(parse_request(&[0x05, 0x01, 0x00, 0x04, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn socks_reply_with_ipv4_bound_addr() {
        let reply = SocksReply::with_addr(
            ResponseCode::Success,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 4321)),
        );
        let port = 4321u16.to_be_bytes();
        assert_eq!(
            reply.as_bytes(),
            &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]]
        );
    }

    #[test]
    fn socks_reply_with_ipv6_bound_addr() {
        let reply = SocksReply::with_addr(
            ResponseCode::Success,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                443,
                0,
                0,
            )),
        );
        assert_eq!(reply.as_bytes().len(), 22);
        assert_eq!(reply.as_bytes()[0], 0x05);
        assert_eq!(reply.as_bytes()[1], 0x00);
        assert_eq!(reply.as_bytes()[3], 0x04);
        assert_eq!(
            &reply.as_bytes()[4..20],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(&reply.as_bytes()[20..22], &443u16.to_be_bytes());
    }

    #[test]
    fn parse_udp_header_ipv4() {
        let frame = [0, 0, 0, 0x01, 127, 0, 0, 1, 0x1F, 0x90, b'h', b'i'];
        let (header, consumed) = parse_udp_header(&frame).unwrap();
        assert_eq!(header.frag, 0);
        assert_eq!(header.addr_type, AddrType::V4);
        assert_eq!(header.addr, &[127, 0, 0, 1]);
        assert_eq!(header.port, 8080);
        assert_eq!(consumed, 10);
        assert_eq!(&frame[consumed..], b"hi");
    }

    #[test]
    fn parse_udp_header_domain_and_frag() {
        let mut frame = vec![0, 0, 0x03, 0x03, 11];
        frame.extend_from_slice(b"example.com");
        frame.extend_from_slice(&443u16.to_be_bytes());
        let (header, consumed) = parse_udp_header(&frame).unwrap();
        assert_eq!(header.frag, 0x03);
        assert_eq!(header.addr_type, AddrType::Domain);
        assert_eq!(header.addr, b"example.com");
        assert_eq!(header.port, 443);
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn parse_udp_header_rejects_truncated_and_bad_type() {
        assert!(parse_udp_header(&[]).is_err());
        assert!(parse_udp_header(&[0, 0, 0]).is_err());
        // ATYP 0x02 is reserved
        assert!(matches!(
            parse_udp_header(&[0, 0, 0, 0x02]),
            Err(MerinoError::Socks(ResponseCode::AddrTypeNotSupported))
        ));
        // claims IPv4 but only 3 address bytes
        assert!(parse_udp_header(&[0, 0, 0, 0x01, 1, 2, 3]).is_err());
        // address present but no port
        assert!(parse_udp_header(&[0, 0, 0, 0x01, 127, 0, 0, 1, 0x00]).is_err());
    }

    #[test]
    fn encode_udp_header_roundtrips() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9000));
        let encoded = encode_udp_header(addr);
        assert_eq!(encoded[0], 0);
        assert_eq!(encoded[1], 0);
        assert_eq!(encoded[2], 0);
        let (header, consumed) = parse_udp_header(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(header.addr, &[127, 0, 0, 1]);
        assert_eq!(header.port, 9000);
    }

    #[test]
    fn expected_ip_only_accepts_concrete_addresses() {
        assert_eq!(
            expected_ip(&AddrType::V4, &[127, 0, 0, 1]),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(expected_ip(&AddrType::V4, &[0, 0, 0, 0]), None);
        assert_eq!(expected_ip(&AddrType::Domain, b"example.com"), None);
        assert_eq!(expected_ip(&AddrType::V4, &[1, 2]), None);
    }

    #[test]
    fn expected_ip_handles_ipv6() {
        let octets = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        assert_eq!(
            expected_ip(&AddrType::V6, &octets),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
        );
        assert_eq!(expected_ip(&AddrType::V6, &[0u8; 16]), None);
        assert_eq!(expected_ip(&AddrType::V6, &[0u8; 8]), None);
    }

    #[test]
    fn parse_udp_header_truncates_domain_and_ipv6() {
        // domain ATYP with no length byte
        assert!(parse_udp_header(&[0, 0, 0, 0x03]).is_err());
        // declared domain length exceeds the body
        assert!(parse_udp_header(&[0, 0, 0, 0x03, 200, b'a']).is_err());
        // IPv6 ATYP with a short address
        assert!(parse_udp_header(&[0, 0, 0, 0x04, 1, 2, 3]).is_err());
        assert!(
            parse_udp_header(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .is_err()
        );
    }

    #[test]
    fn encode_udp_header_ipv6_roundtrips() {
        let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let addr = SocketAddr::V6(SocketAddrV6::new(ip6, 4444, 0, 0));
        let encoded = encode_udp_header(addr);
        assert_eq!(&encoded[..4], &[0, 0, 0, 0x04]);
        let (header, consumed) = parse_udp_header(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(header.addr, &ip6.octets()[..]);
        assert_eq!(header.port, 4444);
    }

    #[test]
    fn bind_listeners_reports_empty_input() {
        let err = bind_listeners(&[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn bind_listeners_reports_last_failure_when_none_succeed() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let err = bind_listeners(&addrs).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn bind_listeners_skips_failed_addresses() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_addr = taken.local_addr().unwrap();
        let listeners = bind_listeners(&[taken_addr, "127.0.0.1:0".parse().unwrap()]).unwrap();
        assert_eq!(listeners.len(), 1);
        assert_ne!(listeners[0].local_addr().unwrap(), taken_addr);
    }

    #[tokio::test]
    async fn handle_client_relays_a_prepared_request() {
        let (mut peer, stream) = tokio::io::duplex(1024);
        let mut client = SOCKClient::new(
            stream,
            Arc::new(Vec::new()),
            Arc::new(vec![AuthMethods::NoAuth as u8]),
            None,
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = sock.write_all(&buf[..n]).await;
        });

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target.port().to_be_bytes());
        peer.write_all(&req).await.unwrap();

        let relay = tokio::spawn(async move { client.handle_client().await });

        let mut reply = [0u8; 10];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00);

        peer.write_all(b"hi").await.unwrap();
        let mut echoed = [0u8; 2];
        peer.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hi");

        drop(peer);
        assert_eq!(relay.await.unwrap().unwrap(), 2);
        echo.abort();
    }

    #[tokio::test]
    async fn auth_failure_replies_once_and_closes() {
        let (mut peer, stream) = tokio::io::duplex(1024);
        let mut client = SOCKClient::new(
            stream,
            Arc::new(vec![User::new("alice", "secret")]),
            Arc::new(vec![AuthMethods::UserPass as u8]),
            None,
        );
        client.set_handshake_timeout(Duration::from_secs(5));

        let handshake = tokio::spawn(async move { client.init().await });

        // Greeting offering USERPASS.
        peer.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut selection = [0u8; 2];
        peer.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [0x05, 0x02]);

        // Wrong password.
        let mut frame = vec![0x01, 5];
        frame.extend_from_slice(b"alice");
        frame.push(6);
        frame.extend_from_slice(b"wrong!");
        peer.write_all(&frame).await.unwrap();

        let mut response = [0u8; 2];
        peer.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [0x01, 0x01]);

        let err = handshake
            .await
            .unwrap()
            .expect_err("a rejected login must fail the handshake");
        assert!(matches!(err, MerinoError::Socks(ResponseCode::Failure)));

        // Even if the client pushes a request past the failed login it is not
        // served, and no second reply follows the failure.
        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&80u16.to_be_bytes());
        let _ = peer.write_all(&request).await;

        let mut trailing = Vec::new();
        peer.read_to_end(&mut trailing).await.unwrap();
        assert!(trailing.is_empty(), "unexpected bytes: {trailing:?}");
    }

    #[tokio::test]
    async fn handle_client_times_out_within_the_handshake_budget() {
        let (peer, stream) = tokio::io::duplex(64);
        let mut client = SOCKClient::new(
            stream,
            Arc::new(Vec::new()),
            Arc::new(vec![AuthMethods::NoAuth as u8]),
            None,
        );
        client.set_handshake_timeout(Duration::from_millis(50));

        // The peer never speaks, so the read must be abandoned once the
        // handshake budget runs out instead of hanging forever.
        let err = client
            .handle_client()
            .await
            .expect_err("a silent client must not be served");
        assert!(matches!(err, MerinoError::Socks(ResponseCode::TtlExpired)));
        drop(peer);
    }

    #[tokio::test]
    async fn from_stream_rejects_unsupported_version() {
        let (mut peer, stream) = tokio::io::duplex(64);
        peer.write_all(&[0x04, 0x01, 0x00, 0x01]).await.unwrap();
        let mut stream = stream;
        let err = SOCKSReq::from_stream(&mut stream).await.unwrap_err();
        assert!(matches!(err, MerinoError::Socks(ResponseCode::Failure)));
    }

    #[tokio::test]
    async fn from_stream_parses_ipv6_request() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut frame = vec![0x05, 0x01, 0x00, 0x04];
        frame.extend_from_slice(&[0u8; 16]);
        frame.extend_from_slice(&[0x00, 0x50]);
        peer.write_all(&frame).await.unwrap();
        let mut stream = stream;
        let req = SOCKSReq::from_stream(&mut stream).await.unwrap();
        assert_eq!(req.addr_type, AddrType::V6);
        assert_eq!(req.addr.len(), 16);
        assert_eq!(req.port, 80);
    }

    #[tokio::test]
    async fn bind_all_reports_bind_failure() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let err = bind_all("127.0.0.1", port).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    /// Acquire a loopback port guaranteed to refuse connections: bind it, read
    /// the port and drop the listener so nothing is listening anymore.
    async fn dead_loopback_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    #[tokio::test]
    async fn connect_any_skips_a_refused_address() {
        let echo = spawn_loopback_echo().await;
        let dead = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dead_loopback_port().await);
        let addrs = vec![SocketAddr::V4(dead), echo];

        // The first address refuses instantly; the racer must fall through to
        // the healthy one instead of giving up.
        let stream = connect_any(&addrs).await.expect("must fall back to echo");
        assert_eq!(stream.peer_addr().unwrap(), echo);
    }

    #[tokio::test]
    async fn connect_any_wins_with_the_first_healthy_address() {
        let first = spawn_loopback_echo().await;
        let second = spawn_loopback_echo().await;

        let stream = connect_any(&[first, second])
            .await
            .expect("first healthy address must win");
        assert_eq!(stream.peer_addr().unwrap(), first);
    }

    #[tokio::test]
    async fn connect_any_reports_a_failure_when_every_address_refuses() {
        let dead_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dead_loopback_port().await);
        let dead_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dead_loopback_port().await);

        let err = connect_any(&[SocketAddr::V4(dead_a), SocketAddr::V4(dead_b)])
            .await
            .expect_err("all-refusing address list must error");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn connect_any_reports_addr_not_available_for_an_empty_list() {
        let err = connect_any(&[]).await.expect_err("empty list must error");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn connect_any_does_not_serialise_many_attempts() {
        // Attempt delays run concurrently, so a large answer finishes in about
        // N·250 ms rather than 250 ms·N(N−1)/2. With a dozen refusing
        // addresses plus one live echo, the old serialised stagger would have
        // needed ~16.5 s of pure delay; the concurrent one lands near 3 s.
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for _ in 0..12 {
            addrs.push(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                dead_loopback_port().await,
            )));
        }
        let echo = spawn_loopback_echo().await;
        addrs.push(echo);

        let stream = tokio::time::timeout(Duration::from_secs(5), connect_any(&addrs))
            .await
            .expect("many-address race must finish well inside the budget")
            .expect("must fall through to the echo");
        assert_eq!(stream.peer_addr().unwrap(), echo);
        assert_eq!(addrs.len(), 13, "test must exercise the multi-address path");
    }

    /// Spawn a loopback echo server and return its address.
    async fn spawn_loopback_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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
}
