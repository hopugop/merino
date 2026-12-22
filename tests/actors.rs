mod support;

use actix::Actor;
use merino::*;
use std::net::SocketAddr;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

async fn start_actors(auth_methods: Vec<u8>, users: Vec<User>) -> SocketAddr {
    let server = SocksServer::bind(0, "127.0.0.1", auth_methods, users, None)
        .await
        .expect("failed to bind SocksServer");
    let addr = server.local_addr().expect("failed to read local addr");
    server.start();
    addr
}

async fn start_actors_no_auth() -> SocketAddr {
    start_actors(vec![AuthMethods::NoAuth as u8], Vec::new()).await
}

async fn start_actors_userpass(users: Vec<User>) -> SocketAddr {
    start_actors(
        vec![AuthMethods::NoAuth as u8, AuthMethods::UserPass as u8],
        users,
    )
    .await
}

#[actix::test]
async fn listens_on_every_resolved_address() {
    let server = SocksServer::bind(
        0,
        "localhost",
        vec![AuthMethods::NoAuth as u8],
        Vec::new(),
        None,
    )
    .await
    .expect("failed to bind SocksServer");
    let addrs = server.local_addrs().to_vec();
    assert!(!addrs.is_empty(), "expected at least one bound address");
    server.start();

    for addr in addrs {
        let mut stream = connect(addr).await;
        assert_eq!(greet(&mut stream, &[0x00]).await, 0x00);
    }
}

#[actix::test]
async fn noauth_negotiation_succeeds() {
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x00]).await, 0x00);
}

#[actix::test]
async fn noauth_server_rejects_userpass_only_client() {
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x02]).await, 0xFF);
}

#[actix::test]
async fn userpass_success_then_connect_relays_data() {
    let echo = spawn_echo().await;
    let addr = start_actors_userpass(vec![User::new("alice", "secret")]).await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x02]).await, 0x02);
    assert_eq!(userpass_auth(&mut stream, "alice", "secret").await, 0x00);

    assert_eq!(
        request_ipv4(&mut stream, 0x01, [127, 0, 0, 1], echo.port()).await,
        0x00
    );

    stream.write_all(b"hello actors").await.unwrap();
    let mut buf = [0u8; 12];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&buf, b"hello actors");
}

#[actix::test]
async fn userpass_bad_credentials_are_rejected() {
    let addr = start_actors_userpass(vec![User::new("alice", "secret")]).await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x02]).await, 0x02);
    assert_eq!(userpass_auth(&mut stream, "alice", "wrong").await, 0x01);

    let mut buf = [0u8; 1];
    let n = timeout(IO_TIMEOUT, stream.read(&mut buf))
        .await
        .expect("expected connection to close")
        .unwrap();
    assert_eq!(n, 0);
}

#[actix::test]
async fn connect_relays_data_bidirectionally() {
    let echo = spawn_echo().await;
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x00]).await, 0x00);
    assert_eq!(
        request_ipv4(&mut stream, 0x01, [127, 0, 0, 1], echo.port()).await,
        0x00
    );

    stream.write_all(b"actors echo").await.unwrap();
    let mut buf = [0u8; 11];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&buf, b"actors echo");
}

#[actix::test]
async fn connect_by_domain_name_succeeds() {
    let echo = spawn_echo().await;
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x00]).await, 0x00);
    assert_eq!(
        request_domain(&mut stream, 0x01, "localhost", echo.port()).await,
        0x00
    );
}

#[actix::test]
async fn connect_to_dead_port_is_refused() {
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    };
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    assert_eq!(greet(&mut stream, &[0x00]).await, 0x00);
    assert_eq!(
        request_ipv4(&mut stream, 0x01, [127, 0, 0, 1], dead.port()).await,
        0x05
    );
}

#[actix::test]
async fn bind_relays_an_inbound_connection() {
    let addr = start_actors_no_auth().await;
    let mut control = connect(addr).await;

    assert_eq!(greet(&mut control, &[0x00]).await, 0x00);
    let first = send_request_ipv4(&mut control, 0x02, [127, 0, 0, 1], 0).await;
    assert_eq!(first[1], 0x00);
    let (bnd_ip, bnd_port) = parse_bnd(&first);

    let mut peer = connect(SocketAddr::new(bnd_ip.into(), bnd_port)).await;
    assert_eq!(read_reply(&mut control).await[1], 0x00);

    peer.write_all(b"actors peer").await.unwrap();
    let mut buf = [0u8; 11];
    timeout(IO_TIMEOUT, control.read_exact(&mut buf))
        .await
        .expect("bind relay timed out")
        .unwrap();
    assert_eq!(&buf, b"actors peer");
}

#[actix::test]
async fn udp_associate_relays_datagrams() {
    let echo = spawn_udp_echo().await;
    let addr = start_actors_no_auth().await;
    let mut control = connect(addr).await;

    assert_eq!(greet(&mut control, &[0x00]).await, 0x00);
    let reply = send_request_ipv4(&mut control, 0x03, [0, 0, 0, 0], 0).await;
    assert_eq!(reply[1], 0x00);
    let (bnd_ip, bnd_port) = parse_bnd(&reply);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay = SocketAddr::new(bnd_ip.into(), bnd_port);
    client
        .send_to(&udp_packet(echo, b"actors-udp"), relay)
        .await
        .unwrap();

    let mut buf = [0u8; 128];
    let (n, _) = timeout(IO_TIMEOUT, client.recv_from(&mut buf))
        .await
        .expect("udp relay timed out")
        .unwrap();
    assert_eq!(&buf[10..n], b"actors-udp");
}

#[actix::test]
async fn unsupported_version_is_rejected() {
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    stream.write_all(&[0x06, 0x01, 0x00]).await.unwrap();

    let mut buf = [0u8; 1];
    let n = timeout(IO_TIMEOUT, stream.read(&mut buf))
        .await
        .expect("expected connection to close")
        .unwrap();
    assert_eq!(n, 0);
}

#[actix::test]
async fn socks4_connect_relays_data() {
    use std::net::IpAddr;

    let echo = spawn_echo().await;
    let addr = start_actors_no_auth().await;
    let mut stream = connect(addr).await;

    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&echo.port().to_be_bytes());
    match echo.ip() {
        IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => panic!("echo server should be IPv4"),
    }
    req.extend_from_slice(b"user\0");
    stream.write_all(&req).await.unwrap();

    let mut reply = [0u8; 8];
    timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("SOCKS4 reply timed out")
        .unwrap();
    assert_eq!(reply[1], 0x5a, "SOCKS4 CONNECT should be granted");

    stream.write_all(b"actors-v4").await.unwrap();
    let mut buf = [0u8; 9];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("relay timed out")
        .unwrap();
    assert_eq!(&buf, b"actors-v4");
}
