//! Overload protection for the node's listener: connection caps, a per-source request rate and
//! bounded request reading. It protects the process; it cannot stop a flood that fills the
//! network link itself (that needs the hosting provider).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// Open inbound connections the node serves at once.
pub const MAX_CONNECTIONS: usize = 768;
/// Open connections from one public address.
pub const MAX_PER_SOURCE: usize = 64;
/// Requests one source may make per `RATE_WINDOW`.
pub const RATE_MAX: u32 = 1_500;
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
pub const MAX_HEADER_BYTES: u64 = 32 * 1024;
/// A request must arrive completely within this time, however slowly it trickles in.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static LIMITED: AtomicU64 = AtomicU64::new(0);

fn per_source() -> &'static Mutex<HashMap<IpAddr, usize>> {
    static M: OnceLock<Mutex<HashMap<IpAddr, usize>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

fn rates() -> &'static Mutex<HashMap<String, (Instant, u32)>> {
    static M: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

fn priority() -> &'static RwLock<HashSet<IpAddr>> {
    static M: OnceLock<RwLock<HashSet<IpAddr>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Addresses that keep a way in when the node is overloaded (proven and operator-chosen peers).
pub fn set_priority(ips: HashSet<IpAddr>) {
    *priority().write().unwrap() = ips;
}

/// A local client on this computer (wallet, desktop app, reverse proxy).
fn is_this_computer(ip: IpAddr) -> bool {
    ip == IpAddr::from([127, 0, 0, 1]) || ip == IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
}

/// An address that is a client of its own, not a shared reverse proxy or a LAN.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            // other loopback addresses count as public so drills can play separate sources
            let loop_drill = v.is_loopback() && !is_this_computer(ip);
            loop_drill || !(v.is_loopback() || v.is_private() || v.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        IpAddr::V6(v) => !(v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80),
    }
}

/// A slot for one open connection; released when dropped.
pub struct Slot(IpAddr);

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
        let mut m = per_source().lock().unwrap();
        if let Some(n) = m.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.0);
            }
        }
    }
}

/// Take a connection slot. The last quarter is kept for priority peers, so a flood from strangers
/// degrades service for strangers first.
pub fn admit(ip: IpAddr) -> Option<Slot> {
    let known = is_this_computer(ip) || priority().read().unwrap().contains(&ip);
    let active = ACTIVE.load(Ordering::SeqCst);
    let limit = if known { MAX_CONNECTIONS } else { MAX_CONNECTIONS * 3 / 4 };
    let mut m = per_source().lock().unwrap();
    let mine = m.get(&ip).copied().unwrap_or(0);
    if active >= limit || (is_public(ip) && !known && mine >= MAX_PER_SOURCE) {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    *m.entry(ip).or_insert(0) += 1;
    ACTIVE.fetch_add(1, Ordering::SeqCst);
    Some(Slot(ip))
}

/// Who a request is counted against. `peer` is the socket address; `forwarded` is the client a
/// reverse proxy names, believed only when the socket is not a public address. None = a local
/// client on this computer, which has no rate limit.
pub fn source(peer: IpAddr, forwarded: Option<&str>) -> Option<String> {
    match forwarded {
        Some(f) if !is_public(peer) => Some(f.to_string()),
        _ if is_this_computer(peer) => None,
        _ => Some(peer.to_string()),
    }
}

/// Count one request against its source.
pub fn allow(peer: IpAddr, forwarded: Option<&str>) -> bool {
    let Some(source) = source(peer, forwarded) else { return true };
    let mut m = rates().lock().unwrap();
    let now = Instant::now();
    if m.len() > 4096 {
        m.retain(|_, v| now.duration_since(v.0) < RATE_WINDOW);
    }
    let e = m.entry(source).or_insert((now, 0));
    if now.duration_since(e.0) >= RATE_WINDOW {
        *e = (now, 0);
    }
    e.1 = e.1.saturating_add(1);
    let ok = e.1 <= RATE_MAX;
    if !ok {
        LIMITED.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// (open connections, connections refused, requests rate limited)
pub fn stats() -> (usize, u64, u64) {
    (ACTIVE.load(Ordering::SeqCst), REFUSED.load(Ordering::Relaxed), LIMITED.load(Ordering::Relaxed))
}

/// Reads a request with an overall deadline, not only a per-read timeout.
pub struct Deadline<'a> {
    stream: &'a TcpStream,
    until: Instant,
}

impl<'a> Deadline<'a> {
    pub fn new(stream: &'a TcpStream) -> Deadline<'a> {
        Deadline { stream, until: Instant::now() + REQUEST_DEADLINE }
    }
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        (&mut &*self.stream).read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_public_source_cannot_hold_every_slot() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let held: Vec<Slot> = (0..MAX_PER_SOURCE).map(|_| admit(ip).unwrap()).collect();
        assert!(admit(ip).is_none());
        assert!(admit("203.0.113.8".parse().unwrap()).is_some());
        drop(held);
        assert!(admit(ip).is_some());
    }

    #[test]
    fn rate_applies_to_the_real_client_and_not_to_this_computer() {
        let proxy: IpAddr = "100.64.0.2".parse().unwrap();
        for _ in 0..RATE_MAX {
            assert!(allow(proxy, Some("198.51.100.1")));
        }
        assert!(!allow(proxy, Some("198.51.100.1")));
        assert!(allow(proxy, Some("198.51.100.2")));
        for _ in 0..RATE_MAX + 10 {
            assert!(allow("127.0.0.1".parse().unwrap(), None));
        }
    }
}
