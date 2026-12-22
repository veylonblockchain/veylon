//! TCP hole punching: two nodes that are both behind home routers open a direct connection.
//!
//! Both nodes use ONE local port for (a) the short HTTP call to the public rendezvous node, which
//! tells them their address as seen from outside, and (b) the connection attempts to each other.
//! A router that keeps the same outside port for the same inside port (most do) then lets the two
//! simultaneous attempts meet: each side's outgoing SYN opens the way for the other's.
//! Nothing here opens a port on the router, listens, or serves anything: it is outbound only.
//! A router that picks a new outside port for every destination (symmetric / random) makes the
//! attempt fail, and the nodes keep talking through the relay.
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// A fresh local port in the dynamic range, free right now.
pub fn free_port() -> u16 {
    let seed = veylon_crypto::hash::random32();
    for i in 0..32 {
        let p = 20000 + (u16::from_le_bytes([seed[i], seed[i + 1]]) % 40000);
        if bind(p).is_ok() {
            return p;
        }
    }
    0
}

/// An unconnected IPv4 TCP socket bound to `port` that may be bound again at once (the port is reused
/// for the call to the rendezvous node and for each attempt).
pub fn bind(port: u16) -> std::io::Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    s.set_reuse_port(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    Ok(s)
}

/// One TCP connection attempt from `port`.
pub fn connect_from(port: u16, remote: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    let s = bind(port)?;
    s.connect_timeout(&remote.into(), timeout)?;
    let t: TcpStream = s.into();
    t.set_nodelay(true).ok();
    Ok(t)
}

/// A plain HTTP request to `remote` made FROM `port`, so the answering node sees the same outside
/// address that the punching attempts will use.
pub fn http_from(port: u16, remote: SocketAddr, method: &str, path: &str, body: &[u8], timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let mut s = connect_from(port, remote, timeout.min(Duration::from_secs(8))).map_err(|e| format!("punch call to {remote}: {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(8))).ok();
    s.write_all(&crate::build_request(&remote.to_string(), method, path, Some(body))).map_err(|e| e.to_string())?;
    let mut buf = vec![];
    let _ = Read::by_ref(&mut s).take(64 * 1024).read_to_end(&mut buf);
    crate::parse_response(&buf)
}

/// Keep trying to connect from `port` to `remote` until it works or `window` has passed. The first
/// attempts usually fail (the other side's router has not seen its own outgoing packet yet).
pub fn punch_stream(port: u16, remote: SocketAddr, window: Duration) -> Option<TcpStream> {
    let end = Instant::now() + window;
    while Instant::now() < end {
        if let Ok(s) = connect_from(port, remote, Duration::from_millis(1200)) {
            return Some(s);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn same_port_can_be_reused_for_call_and_attempts() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = l.local_addr().unwrap();
        let echo = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = l.accept().unwrap();
                let mut b = [0u8; 1];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let port = free_port();
        assert!(port >= 20000);
        for _ in 0..2 {
            let mut s = connect_from(port, remote, Duration::from_secs(2)).unwrap();
            assert_eq!(s.local_addr().unwrap().port(), port);
            s.write_all(b"x").unwrap();
            let mut out = vec![];
            let _ = s.read_to_end(&mut out);
            assert!(out.starts_with(b"HTTP/1.1 200"));
        }
        echo.join().unwrap();
    }

    #[test]
    fn punch_gives_up_after_the_window() {
        // nothing listens on this port
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let t = Instant::now();
        assert!(punch_stream(free_port(), dead, Duration::from_millis(600)).is_none());
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn two_sides_meet_by_simultaneous_connect() {
        // both sides connect to each other from fixed ports at the same time: one TCP connection results
        let (pa, pb) = (free_port(), free_port());
        let (a, b) = (SocketAddr::from(([127, 0, 0, 1], pa)), SocketAddr::from(([127, 0, 0, 1], pb)));
        let ta = std::thread::spawn(move || punch_stream(pa, b, Duration::from_secs(5)));
        let tb = std::thread::spawn(move || punch_stream(pb, a, Duration::from_secs(5)));
        let (mut sa, mut sb) = (ta.join().unwrap().expect("a connected"), tb.join().unwrap().expect("b connected"));
        sa.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        sb.set_read_timeout(Some(Duration::from_secs(3))).ok();
        sb.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
    }
}
