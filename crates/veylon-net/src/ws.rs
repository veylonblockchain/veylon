//! WebSocket P2P transport (ws:// and wss://), multiplexed and bidirectional.
//!
//! * A node behind an HTTPS-only PaaS accepts peers on `wss://<its-domain>/p2p/ws` (the platform
//!   terminates TLS and forwards the upgrade to the node's PORT).
//! * Frames carry request/response pairs (`{"t":"q",..}` / `{"t":"r",..}`) in BOTH directions, so a node
//!   that can only dial out (home NAT, laptop, box without inbound) still receives gossip over the
//!   connection it opened. Inbound connections are registered under the peer's advertised address
//!   once its (ML-DSA-65 signed) hello has been verified by the node layer (`alias`).
//! * Transport security of wss is CLASSICAL TLS provided by the host; authenticity of protocol data
//!   relies on ML-DSA-65 signatures. See docs/SECURITY.md.
use crate::{Handler, Request};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tungstenite::protocol::Role;
use tungstenite::{Message, WebSocket};

#[derive(Serialize, Deserialize)]
struct Frame {
    t: String,
    i: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    m: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    p: String,
    #[serde(default)]
    s: u16,
    #[serde(default)]
    b: String,
}

/// A frame as one WebSocket message: text when the body is text (every node reads that), binary
/// otherwise: header length (u32 LE), header JSON, body. A binary body is only sent to a node that asked
/// for it or said it reads it (see `wire`).
fn message(mut f: Frame, body: &[u8]) -> Message {
    match std::str::from_utf8(body) {
        Ok(t) => {
            f.b = t.to_string();
            Message::text(serde_json::to_string(&f).unwrap_or_default())
        }
        Err(_) => {
            let head = serde_json::to_vec(&f).unwrap_or_default();
            let mut out = Vec::with_capacity(4 + head.len() + body.len());
            out.extend_from_slice(&(head.len() as u32).to_le_bytes());
            out.extend_from_slice(&head);
            out.extend_from_slice(body);
            Message::binary(out)
        }
    }
}

/// The frame and body of a received message.
fn unpack(m: &Message) -> Option<(Frame, Vec<u8>)> {
    match m {
        Message::Text(t) => {
            let mut f: Frame = serde_json::from_str(t.as_str()).ok()?;
            let body = std::mem::take(&mut f.b).into_bytes();
            Some((f, body))
        }
        Message::Binary(b) => {
            let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
            let head = b.get(4..4usize.checked_add(n)?)?;
            let f: Frame = serde_json::from_slice(head).ok()?;
            Some((f, b[4 + n..].to_vec()))
        }
        _ => None,
    }
}

/// Request id -> channel waiting for the (status, body) reply.
type PendingReplies = HashMap<u64, Sender<(u16, Vec<u8>)>>;

pub struct Conn {
    pub id: u64,
    pub remote: String,
    out: Mutex<Sender<Message>>,
    pending: Mutex<PendingReplies>,
    next: AtomicU64,
    alive: AtomicBool,
    /// true when WE opened the connection (a dial, or the dialing side of a punched connection)
    outbound: bool,
    /// true for a connection that came out of hole punching (see punch.rs)
    punched: bool,
}

impl Conn {
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    pub fn call(&self, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
        if !self.alive() {
            return Err("connection closed".into());
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = channel();
        self.pending.lock().unwrap().insert(i, tx);
        let f = Frame { t: "q".into(), i, m: method.into(), p: path.into(), s: 0, b: String::new() };
        if self.out.lock().unwrap().send(message(f, body.unwrap_or(&[]))).is_err() {
            self.pending.lock().unwrap().remove(&i);
            return Err("connection closed".into());
        }
        let r = rx.recv_timeout(timeout).map_err(|_| format!("ws {}: timeout/closed", self.remote));
        self.pending.lock().unwrap().remove(&i);
        r
    }
}

struct Registry {
    by_addr: HashMap<String, Arc<Conn>>,
    by_id: HashMap<u64, Arc<Conn>>,
    dialing: HashSet<String>,
}

fn reg() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Registry { by_addr: HashMap::new(), by_id: HashMap::new(), dialing: HashSet::new() }))
}
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static OUT_HANDLER: OnceLock<Handler> = OnceLock::new();

/// Handler for requests that arrive over connections WE dialed (bidirectional gossip).
pub fn set_outbound_handler(h: Handler) {
    let _ = OUT_HANDLER.set(h);
}

/// Bind an (inbound) connection to the peer's advertised address after its hello was verified.
pub fn alias(conn_id: u64, addr: &str) {
    let mut r = reg().lock().unwrap();
    if let Some(c) = r.by_id.get(&conn_id).cloned() {
        let replace = r.by_addr.get(addr).map(|old| !old.alive()).unwrap_or(true);
        if replace {
            r.by_addr.insert(addr.to_string(), c);
        }
    }
}

/// Live connection for an address, if any (inbound or outbound).
pub fn lookup(addr: &str) -> Option<Arc<Conn>> {
    let r = reg().lock().unwrap();
    r.by_addr.get(addr).filter(|c| c.alive()).cloned()
}

/// Did we open this connection (a dial) rather than accept it?
pub fn is_outbound(conn_id: u64) -> bool {
    reg().lock().unwrap().by_id.get(&conn_id).is_some_and(|c| c.outbound)
}

/// Did this connection come out of hole punching?
pub fn is_punched(conn_id: u64) -> bool {
    reg().lock().unwrap().by_id.get(&conn_id).is_some_and(|c| c.punched)
}

/// The address a connection was dialed to (inbound ones: `inbound:<ip:port>`).
pub fn remote_of(conn_id: u64) -> Option<String> {
    reg().lock().unwrap().by_id.get(&conn_id).map(|c| c.remote.clone())
}

/// Run the WebSocket protocol over a TCP connection that hole punching produced. Exactly one side
/// is the WebSocket client (the node with the smaller id), the other the server. Nothing is
/// registered under an address: the node layer binds it to the peer's id after the signed hello.
pub fn adopt(stream: TcpStream, peer: SocketAddr, client: bool) -> Result<Arc<Conn>, String> {
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_nodelay(true).ok();
    let handler = OUT_HANDLER.get().cloned().unwrap_or_else(|| Arc::new(|_r: Request| crate::Response::error(404, "no handler")));
    let remote = format!("punch:{peer}");
    if client {
        let target = format!("ws://{peer}/p2p/ws");
        let (ws, _) = tungstenite::client::client(target.as_str(), stream).map_err(|e| format!("punched ws handshake {peer}: {e}"))?;
        Ok(spawn_conn(ws, remote, handler, peer, HashMap::new(), true, true))
    } else {
        let ws = tungstenite::accept(stream).map_err(|e| format!("punched ws accept {peer}: {e}"))?;
        Ok(spawn_conn(ws, remote, handler, peer, HashMap::new(), false, true))
    }
}

/// True only while a WebSocket session to `addr` is still open.
pub fn is_alive(addr: &str) -> bool {
    lookup(addr).is_some()
}

pub fn connection_count() -> usize {
    reg().lock().unwrap().by_id.values().filter(|c| c.alive()).count()
}

trait Timeouts {
    fn set_rt(&self, d: Duration);
}
impl Timeouts for TcpStream {
    fn set_rt(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}
impl Timeouts for crate::tls::TlsStream {
    fn set_rt(&self, d: Duration) {
        let _ = self.sock.set_read_timeout(Some(d));
    }
}

/// Upgrade headers that say who is really on the other end (a tunnel or reverse proxy adds them,
/// a browser adds `origin`). Every request on the socket keeps them.
const CALLER_HEADERS: [&str; 5] = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for", "origin", "host"];

fn spawn_conn<S: Read + Write + Timeouts + Send + 'static>(mut ws: WebSocket<S>, remote: String, handler: Handler, peer: SocketAddr, caller: HashMap<String, String>, outbound: bool, punched: bool) -> Arc<Conn> {
    let (tx, rx): (Sender<Message>, Receiver<Message>) = channel();
    let conn = Arc::new(Conn {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        remote,
        out: Mutex::new(tx),
        pending: Mutex::new(HashMap::new()),
        next: AtomicU64::new(1),
        alive: AtomicBool::new(true),
        outbound,
        punched,
    });
    reg().lock().unwrap().by_id.insert(conn.id, conn.clone());
    let c = conn.clone();
    ws.get_ref().set_rt(Duration::from_millis(15));
    std::thread::spawn(move || {
        let mut last_ping = Instant::now();
        let mut last_rx = Instant::now();
        'outer: loop {
            let mut wrote = false;
            while let Ok(s) = rx.try_recv() {
                if ws.write(s).is_err() {
                    break 'outer;
                }
                wrote = true;
            }
            if last_ping.elapsed() > Duration::from_secs(5) {
                let _ = ws.write(Message::Ping(Vec::new().into()));
                last_ping = Instant::now();
                wrote = true;
            }
            if wrote && ws.flush().is_err() {
                break;
            }
            if last_rx.elapsed() > Duration::from_secs(30) {
                break; // dead peer (no pong / traffic)
            }
            match ws.read() {
                Ok(m @ (Message::Text(_) | Message::Binary(_))) => {
                    last_rx = Instant::now();
                    let Some((f, body)) = unpack(&m) else { continue };
                    if f.t == "r" {
                        if let Some(w) = c.pending.lock().unwrap().remove(&f.i) {
                            let _ = w.send((f.s, body));
                        }
                    } else if f.t == "q" {
                        let (h, c2, headers) = (handler.clone(), c.clone(), caller.clone());
                        std::thread::spawn(move || {
                            let (path, qs) = f.p.split_once('?').unwrap_or((&f.p, ""));
                            let query = qs
                                .split('&')
                                .filter(|x| !x.is_empty())
                                .map(|kv| {
                                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                                    (crate::url_decode(k), crate::url_decode(v))
                                })
                                .collect();
                            let req = Request { method: f.m, path: path.to_string(), query, headers, body, peer, conn_id: Some(c2.id) };
                            let resp = h(req);
                            let r = Frame { t: "r".into(), i: f.i, m: String::new(), p: String::new(), s: resp.status, b: String::new() };
                            let _ = c2.out.lock().unwrap().send(message(r, &resp.body));
                        });
                    }
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => last_rx = Instant::now(),
                Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
        c.alive.store(false, Ordering::Relaxed);
        c.pending.lock().unwrap().clear();
        let mut r = reg().lock().unwrap();
        r.by_id.remove(&c.id);
        r.by_addr.retain(|_, v| v.id != c.id);
    });
    conn
}

/// Server side: complete the upgrade on an accepted socket and run the connection.
pub fn accept(mut stream: TcpStream, key: &str, peer: SocketAddr, handler: Handler, upgrade: &HashMap<String, String>) {
    let accept = tungstenite::handshake::derive_accept_key(key.trim().as_bytes());
    let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    if stream.write_all(resp.as_bytes()).is_err() {
        return;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let ws = WebSocket::from_raw_socket(stream, Role::Server, None);
    let caller = CALLER_HEADERS.iter().filter_map(|k| upgrade.get(*k).map(|v| (k.to_string(), v.clone()))).collect();
    spawn_conn(ws, format!("inbound:{peer}"), handler, peer, caller, false, false);
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(format!("not a ws url: {url}"));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/p2p/ws".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().map_err(|_| format!("bad port in {url}"))?),
        None => (hostport.to_string(), if tls { 443 } else { 80 }),
    };
    Ok((tls, host, port, path))
}

fn dial(url: &str) -> Result<Arc<Conn>, String> {
    let (tls, host, port, path) = parse_url(url)?;
    let tcp = crate::proxy::connect(&host, port, Duration::from_secs(8)).map_err(|e| format!("{url}: {e}"))?;
    let addr = tcp.peer_addr().map_err(|e| format!("{url}: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
    tcp.set_nodelay(true).ok();
    let target = format!("{}://{}:{}{}", if tls { "wss" } else { "ws" }, host, port, path);
    let handler = OUT_HANDLER.get().cloned().unwrap_or_else(|| Arc::new(|_r: Request| crate::Response::error(404, "no handler")));
    let conn = if tls {
        let s = crate::tls::connect(&host, tcp)?;
        let (ws, _) = tungstenite::client::client(target.as_str(), s).map_err(|e| format!("ws handshake {url}: {e}"))?;
        spawn_conn(ws, url.to_string(), handler, addr, HashMap::new(), true, false)
    } else {
        let (ws, _) = tungstenite::client::client(target.as_str(), tcp).map_err(|e| format!("ws handshake {url}: {e}"))?;
        spawn_conn(ws, url.to_string(), handler, addr, HashMap::new(), true, false)
    };
    reg().lock().unwrap().by_addr.insert(url.to_string(), conn.clone());
    Ok(conn)
}

/// Request over an existing connection for `addr`, dialing ws/wss addresses when needed.
pub fn request(addr: &str, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    if let Some(c) = lookup(addr) {
        return c.call(method, path, body, timeout);
    }
    if !(addr.starts_with("ws://") || addr.starts_with("wss://")) {
        return Err(format!("{addr}: no live connection (peer is not directly dialable)"));
    }
    // one dial at a time per address
    for _ in 0..100 {
        {
            let mut r = reg().lock().unwrap();
            if let Some(c) = r.by_addr.get(addr).filter(|c| c.alive()).cloned() {
                drop(r);
                return c.call(method, path, body, timeout);
            }
            if !r.dialing.contains(addr) {
                r.dialing.insert(addr.to_string());
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let res = dial(addr);
    reg().lock().unwrap().dialing.remove(addr);
    res?.call(method, path, body, timeout)
}
