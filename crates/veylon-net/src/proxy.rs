//! Optional SOCKS5 proxy (Tor, I2P's SOCKS tunnel) for every outgoing connection. Host names are
//! handed to the proxy unresolved, so `.onion` addresses work and no DNS query leaves this computer.
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::Duration;

static PROXY: OnceLock<String> = OnceLock::new();
/// SOCKS5 of a managed Tor: used for `.onion` hosts only, everything else stays direct.
static ONION: OnceLock<String> = OnceLock::new();

/// Route `.onion` hosts through this SOCKS5 proxy (the node's own managed Tor). Set once.
pub fn set_onion(proxy: &str) -> Result<(), String> {
    let p = proxy.trim().trim_start_matches("socks5h://").trim_start_matches("socks5://");
    if p.rsplit_once(':').and_then(|(h, port)| (!h.is_empty()).then(|| port.parse::<u16>().ok()).flatten()).is_none() {
        return Err(format!("onion proxy {proxy}: expected host:port"));
    }
    ONION.set(p.to_string()).map_err(|_| "onion proxy already set".to_string())
}

pub fn onion_ready() -> bool {
    ONION.get().is_some() || PROXY.get().is_some()
}

fn is_onion(host: &str) -> bool {
    host.len() > 6 && host.to_ascii_lowercase().ends_with(".onion")
}

/// "socks5://host:port" or "host:port". Set once, before the node opens any connection.
pub fn set(proxy: &str) -> Result<(), String> {
    let p = proxy.trim();
    let p = p.strip_prefix("socks5h://").or_else(|| p.strip_prefix("socks5://")).unwrap_or(p).trim_end_matches('/');
    if p.rsplit_once(':').and_then(|(h, port)| (!h.is_empty()).then(|| port.parse::<u16>().ok()).flatten()).is_none() {
        return Err(format!("proxy {proxy}: expected socks5://host:port"));
    }
    PROXY.set(p.to_string()).map_err(|_| "proxy already set".to_string())
}

pub fn enabled() -> bool {
    PROXY.get().is_some()
}

fn loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

fn direct(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = (host, port).to_socket_addrs().map_err(|e| format!("{host}:{port}: {e}"))?.next().ok_or_else(|| format!("{host}:{port}: no address"))?;
    TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("{host}:{port}: {e}"))
}

/// TCP connection to `host:port`, through the proxy if one is set (loopback stays direct).
pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match PROXY.get() {
        Some(p) if !loopback(host) => socks5(p, host, port, timeout),
        _ if is_onion(host) => match ONION.get() {
            Some(p) => socks5(p, host, port, timeout),
            None => Err(format!("{host}: an .onion address needs Tor; this node runs none (turn on the Tor option or use --proxy)")),
        },
        _ => direct(host, port, timeout),
    }
}

/// RFC 1928 CONNECT without authentication.
fn socks5(proxy: &str, host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let (ph, pp) = proxy.rsplit_once(':').ok_or("bad proxy")?;
    let mut s = direct(ph.trim_start_matches('[').trim_end_matches(']'), pp.parse().map_err(|_| "bad proxy port")?, timeout)?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let err = |e: std::io::Error| format!("proxy {proxy}: {e}");
    if host.len() > 255 {
        return Err("host name too long for SOCKS5".into());
    }
    s.write_all(&[5, 1, 0]).map_err(err)?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).map_err(err)?;
    if hello != [5, 0] {
        return Err(format!("proxy {proxy}: not a SOCKS5 proxy without password"));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(err)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(err)?;
    if head[1] != 0 {
        return Err(format!("proxy {proxy}: cannot reach {host}:{port} (SOCKS5 code {})", head[1]));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).map_err(err)?;
            n[0] as usize
        }
        _ => return Err(format!("proxy {proxy}: bad reply")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).map_err(err)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn onion_hosts_are_recognised() {
        assert!(is_onion("abcdefghijklmnop.onion"));
        assert!(is_onion("ABCDEFGHIJKLMNOP.ONION"));
        assert!(!is_onion("example.com"));
        assert!(!is_onion(".onion"));
    }
    #[test]
    fn onion_without_tor_is_an_honest_error() {
        // no proxy and no managed Tor in this test process: must not fall back to a DNS lookup
        if !onion_ready() {
            let e = connect("abcdefghijklmnop.onion", 80, Duration::from_millis(200)).unwrap_err();
            assert!(e.contains("needs Tor"), "{e}");
        }
    }
}
