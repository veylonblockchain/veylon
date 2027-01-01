//! WebSocket P2P transport (ws:// and wss://), multiplexed and bidirectional.
//!
//! * A node behind an HTTPS-only PaaS accepts peers on `wss://<its-domain>/p2p/ws` (the platform
//!   terminates TLS and forwards the upgrade to the node's PORT).
//! * Frames carry request/response pairs (`{"t":"q",..}` / `{"t":"r",..}`) in BOTH directions, so a node
//!   that can only dial out (home NAT, laptop, box without inbound) still receives gossip over the
//!   connection it opened. Inbound connections are registered under the peer's advertised address
//!   once its (ML-DSA-65 signed) hello has been verified by the node layer (`alias`).
//! * Between two nodes that both offer it, every data message is sealed with post-quantum keys (see
//!   `pqws`), inside ws and wss alike. With an older peer the link is as before: ws is plain, wss is
//!   the TLS of the host. Authenticity of protocol data relies on ML-DSA-65 signatures either way.
use crate::pqws::{self, Link as Sealed};
use crate::{Handler, Request};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::protocol::{Role, WebSocketConfig};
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

/// Room each connection keeps for incoming bytes. The library zero-fills all of it on a read, so it
/// stays resident for as long as the connection lives: its default of 128 KiB costs a node with a few
/// hundred peers tens of megabytes. A larger message grows the buffer on its own.
const READ_BUFFER: usize = 16 * 1024;

fn socket_config() -> Option<WebSocketConfig> {
    Some(WebSocketConfig::default().read_buffer_size(READ_BUFFER))
}

/// An idle connection wakes this often; data from the peer wakes it at once.
const IDLE_WAKE: Duration = Duration::from_secs(2);
const PING_EVERY: Duration = Duration::from_secs(5);
/// A connection this node opened and had no request on for this long is closed (and dialed again
/// when needed), so that connections do not pile up towards every node ever asked anything.
const IDLE_CLOSE: Duration = Duration::from_secs(120);
/// `call` answers this only when nothing was sent, so the caller may safely dial again.
const NOT_SENT: &str = "connection closed";
/// A send on a plain socket that moved no byte for this long is given up.
const SEND_STALL: Duration = Duration::from_secs(10);

/// The TCP socket under a connection: the reader waits on it without holding the connection.
trait Raw {
    fn socket(&self) -> &TcpStream;
    /// Bytes the socket has taken so far, when the connection can be written without blocking.
    /// `None` (TLS): writes block, limited by the socket's write timeout.
    fn written(&self) -> Option<u64> {
        None
    }
}
/// A plain socket that counts what it has taken, so a slow send can be told from a stuck one.
struct Plain {
    sock: TcpStream,
    taken: u64,
}
impl Plain {
    fn new(sock: TcpStream) -> Plain {
        Plain { sock, taken: 0 }
    }
}
impl Read for Plain {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.sock.read(buf)
    }
}
impl Write for Plain {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.sock.write(buf)?;
        self.taken += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}
impl Raw for Plain {
    fn socket(&self) -> &TcpStream {
        &self.sock
    }
    fn written(&self) -> Option<u64> {
        Some(self.taken)
    }
}
impl Raw for crate::tls::TlsStream {
    fn socket(&self) -> &TcpStream {
        &self.sock
    }
}

/// The writing side of a connection.
trait Outbox: Send + Sync {
    fn send(&self, m: Message) -> bool;
}

/// What only one thread at a time may touch: the protocol state and the keys of an encrypted link.
struct Wire<S> {
    ws: WebSocket<S>,
    /// None on a plain link
    sealed: Option<Sealed>,
}

struct Link<S> {
    wire: Mutex<Wire<S>>,
    /// a second handle of the same socket, to wait on and to shut down
    sock: TcpStream,
}

fn would_block(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(e) if e.kind() == ErrorKind::WouldBlock)
}

impl<S: Read + Write + Raw + Send> Outbox for Link<S> {
    /// On a plain socket the connection is let go whenever the peer is not taking more, so this side
    /// keeps reading. Two sides sending large messages at once would otherwise wait on each other.
    fn send(&self, m: Message) -> bool {
        let mut message = Some(m);
        let mut moved = (0, Instant::now());
        loop {
            {
                let mut wire = self.wire.lock().unwrap();
                let Wire { ws, sealed } = &mut *wire;
                let plain = ws.get_ref().written().is_some();
                if plain && self.sock.set_nonblocking(true).is_err() {
                    break;
                }
                let r = match message.take() {
                    // sealed under the lock it is written under, so records leave in their order.
                    // What the socket does not take stays queued in `ws`.
                    Some(m) => match sealed {
                        Some(l) => match l.seal(&m) {
                            Some(s) => ws.send(s),
                            None => break,
                        },
                        None => ws.send(m),
                    },
                    None => ws.flush(),
                };
                if plain && self.sock.set_nonblocking(false).is_err() {
                    break;
                }
                match r {
                    Ok(()) => return true,
                    Err(e) if plain && would_block(&e) => {
                        let taken = ws.get_ref().written().unwrap_or(0);
                        if taken != moved.0 {
                            moved = (taken, Instant::now());
                        } else if moved.1.elapsed() > SEND_STALL {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
        false
    }
}

pub struct Conn {
    pub id: u64,
    pub remote: String,
    out: Arc<dyn Outbox>,
    pending: Mutex<PendingReplies>,
    /// last request in either direction
    used: Mutex<Instant>,
    next: AtomicU64,
    alive: AtomicBool,
    /// true when WE opened the connection (a dial, or the dialing side of a punched connection)
    outbound: bool,
    /// true for a connection that came out of hole punching (see punch.rs)
    punched: bool,
    /// node id of the key the peer proved in the post-quantum handshake; None on a plain link
    pq_peer: Option<String>,
}

impl Conn {
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    pub fn call(&self, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = channel();
        {
            // under the same lock as the idle close, so a request is never put on a closing connection
            let mut pending = self.pending.lock().unwrap();
            if !self.alive() {
                return Err(NOT_SENT.into());
            }
            pending.insert(i, tx);
        }
        *self.used.lock().unwrap() = Instant::now();
        let f = Frame { t: "q".into(), i, m: method.into(), p: path.into(), s: 0, b: String::new() };
        if !self.out.send(message(f, body.unwrap_or(&[]))) {
            self.pending.lock().unwrap().remove(&i);
            return Err(format!("ws {}: could not send", self.remote));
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

/// On an encrypted link, the node id of the key the peer proved it holds. None on a plain link.
pub fn pq_peer(conn_id: u64) -> Option<String> {
    reg().lock().unwrap().by_id.get(&conn_id).and_then(|c| c.pq_peer.clone())
}

/// Close a connection and forget its addresses. Its thread sees the flag and shuts the socket.
pub fn close(conn_id: u64) {
    let mut r = reg().lock().unwrap();
    if let Some(c) = r.by_id.remove(&conn_id) {
        c.alive.store(false, Ordering::Relaxed);
    }
    r.by_addr.retain(|_, v| v.id != conn_id);
}

/// Live connections: (encrypted, plain).
pub fn link_counts() -> (usize, usize) {
    let r = reg().lock().unwrap();
    let live = r.by_id.values().filter(|c| c.alive());
    live.fold((0, 0), |(e, p), c| if c.pq_peer.is_some() { (e + 1, p) } else { (e, p + 1) })
}

/// The address a connection was dialed to (inbound ones: `inbound:<ip:port>`).
pub fn remote_of(conn_id: u64) -> Option<String> {
    reg().lock().unwrap().by_id.get(&conn_id).map(|c| c.remote.clone())
}

// A request from a peer runs on its own thread, so without a limit a flood turns into thousands of
// threads. A bounded number run at once; the rest wait their turn on their connection, which keeps
// being read, so a reply to our own request is never stuck behind them.
const RUNNING_PER_CONN: usize = 32;
const RUNNING_TOTAL: usize = 256;
const WAITING_PER_CONN: usize = 4096;
const WAITING_BYTES_TOTAL: usize = 64 << 20;
/// The peer gives up on a request long before this, so an older one is not worth running.
const WAITING_MAX: Duration = Duration::from_secs(10);
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static WAITING_BYTES: AtomicUsize = AtomicUsize::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);

/// Peer requests running now, and how many were refused because there was no room.
pub fn load() -> (usize, u64) {
    (RUNNING.load(Ordering::Relaxed), BUSY.load(Ordering::Relaxed))
}

/// The right to run one request handler; given back on drop, also when the handler panics.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// Only the thread of a connection takes its slots, so the per-connection check cannot race.
    fn take(conn: &Arc<AtomicUsize>) -> Option<Slot> {
        if conn.load(Ordering::Acquire) >= RUNNING_PER_CONN {
            return None;
        }
        RUNNING.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < RUNNING_TOTAL).then_some(n + 1)).ok()?;
        conn.fetch_add(1, Ordering::AcqRel);
        Some(Slot(conn.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
        RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Requests of one connection that wait for a slot, oldest first.
#[derive(Default)]
struct Waiting {
    q: VecDeque<(Frame, Vec<u8>, Instant)>,
    bytes: usize,
}

impl Waiting {
    /// Err(request id) when there is no room. One request always fits, however large it is.
    fn push(&mut self, f: Frame, body: Vec<u8>) -> Result<(), u64> {
        if !self.q.is_empty() && (self.q.len() >= WAITING_PER_CONN || WAITING_BYTES.load(Ordering::Relaxed) + body.len() > WAITING_BYTES_TOTAL) {
            return Err(f.i);
        }
        self.bytes += body.len();
        WAITING_BYTES.fetch_add(body.len(), Ordering::Relaxed);
        self.q.push_back((f, body, Instant::now()));
        Ok(())
    }

    fn pop(&mut self) -> Option<(Frame, Vec<u8>, Instant)> {
        let next = self.q.pop_front()?;
        self.bytes -= next.1.len();
        WAITING_BYTES.fetch_sub(next.1.len(), Ordering::Relaxed);
        Some(next)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING_BYTES.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

fn reply(i: u64, status: u16, body: &[u8]) -> Message {
    message(Frame { t: "r".into(), i, m: String::new(), p: String::new(), s: status, b: String::new() }, body)
}

/// Run one request of a peer on its own thread.
fn run_request(slot: Slot, f: Frame, body: Vec<u8>, handler: Handler, c: Arc<Conn>, headers: HashMap<String, String>, peer: SocketAddr) {
    // if the system has no thread to give, the request is dropped and the connection lives on
    let _ = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        let (path, qs) = f.p.split_once('?').unwrap_or((&f.p, ""));
        let query = qs
            .split('&')
            .filter(|x| !x.is_empty())
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (crate::url_decode(k), crate::url_decode(v))
            })
            .collect();
        let req = Request { method: f.m, path: path.to_string(), query, headers, body, peer, conn_id: Some(c.id) };
        let resp = handler(req);
        c.out.send(reply(f.i, resp.status, &resp.body));
    });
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
        let (ws, sealed) = upgrade_to(&target, Plain::new(stream)).map_err(|e| format!("punched ws handshake {peer}: {e}"))?;
        spawn_conn(ws, sealed, remote, handler, peer, HashMap::new(), true, true)
    } else {
        let mut offered = false;
        // the callback type is tungstenite's
        #[allow(clippy::result_large_err)]
        let answer = |req: &tungstenite::handshake::server::Request, mut resp: tungstenite::handshake::server::Response| {
            offered = pqws::enabled() && req.headers().get(pqws::HEADER).is_some_and(|v| v == pqws::OFFER);
            if offered {
                resp.headers_mut().insert(pqws::HEADER, HeaderValue::from_static(pqws::OFFER));
            }
            Ok(resp)
        };
        let mut ws = tungstenite::accept_hdr_with_config(Plain::new(stream), answer, socket_config()).map_err(|e| format!("punched ws accept {peer}: {e}"))?;
        let sealed = if offered { Some(pqws::server(&mut ws)?) } else { None };
        spawn_conn(ws, sealed, remote, handler, peer, HashMap::new(), false, true)
    }
}

/// Client side of the upgrade: offer encryption and run its handshake when the server accepts.
fn upgrade_to<S: Read + Write>(target: &str, stream: S) -> Result<(WebSocket<S>, Option<Sealed>), String> {
    let mut req = target.into_client_request().map_err(|e| e.to_string())?;
    let offered = pqws::enabled();
    if offered {
        req.headers_mut().insert(pqws::HEADER, HeaderValue::from_static(pqws::OFFER));
    }
    let (mut ws, resp) = tungstenite::client::client_with_config(req, stream, socket_config()).map_err(|e| e.to_string())?;
    let accepted = offered && resp.headers().get(pqws::HEADER).is_some_and(|v| v == pqws::OFFER);
    let sealed = if accepted { Some(pqws::client(&mut ws)?) } else { None };
    Ok((ws, sealed))
}

/// True only while a WebSocket session to `addr` is still open.
pub fn is_alive(addr: &str) -> bool {
    lookup(addr).is_some()
}

pub fn connection_count() -> usize {
    reg().lock().unwrap().by_id.values().filter(|c| c.alive()).count()
}

/// Upgrade headers that say who is really on the other end (a tunnel or reverse proxy adds them,
/// a browser adds `origin`). Every request on the socket keeps them.
const CALLER_HEADERS: [&str; 5] = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for", "origin", "host"];

#[allow(clippy::too_many_arguments)]
fn spawn_conn<S: Read + Write + Raw + Send + 'static>(ws: WebSocket<S>, sealed: Option<Sealed>, remote: String, handler: Handler, peer: SocketAddr, caller: HashMap<String, String>, outbound: bool, punched: bool) -> Result<Arc<Conn>, String> {
    let sock = ws.get_ref().socket().try_clone().map_err(|e| format!("{remote}: {e}"))?;
    let _ = sock.set_read_timeout(Some(IDLE_WAKE));
    let pq_peer = sealed.as_ref().map(|l| l.peer_id().to_string());
    let link = Arc::new(Link { wire: Mutex::new(Wire { ws, sealed }), sock });
    let conn = Arc::new(Conn {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        remote,
        out: link.clone(),
        pending: Mutex::new(HashMap::new()),
        used: Mutex::new(Instant::now()),
        next: AtomicU64::new(1),
        alive: AtomicBool::new(true),
        outbound,
        punched,
        pq_peer,
    });
    reg().lock().unwrap().by_id.insert(conn.id, conn.clone());
    let c = conn.clone();
    std::thread::spawn(move || {
        let mut last_ping = Instant::now();
        let mut last_rx = Instant::now();
        // the handshake may already have read the first frames
        let mut buffered = true;
        let mut empty_wakes = 0u32;
        let running = Arc::new(AtomicUsize::new(0));
        let mut waiting = Waiting::default();
        // request ids to refuse, and whether the peer has not yet taken what was written to it
        let mut refused: Vec<u64> = vec![];
        let mut stuck = false;
        loop {
            if !c.alive() {
                break;
            }
            while !waiting.q.is_empty() {
                let Some(slot) = Slot::take(&running) else { break };
                let Some((f, body, since)) = waiting.pop() else { break };
                if since.elapsed() > WAITING_MAX {
                    BUSY.fetch_add(1, Ordering::Relaxed);
                    refused.push(f.i);
                } else {
                    run_request(slot, f, body, handler.clone(), c.clone(), caller.clone(), peer);
                }
            }
            if !waiting.q.is_empty() || !refused.is_empty() {
                // a slot frees soon: look again without sleeping on the socket
                std::thread::sleep(Duration::from_millis(2));
            } else if !buffered {
                // wait for the peer without holding the connection, so anyone can send meanwhile
                match link.sock.peek(&mut [0u8; 1]) {
                    Ok(0) => break,
                    Ok(_) => {
                        // never spin, whatever keeps the data from being taken
                        if empty_wakes > 64 {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                    Err(_) => break,
                }
            }
            let mut got = vec![];
            let mut broken = false;
            {
                let mut wire = link.wire.lock().unwrap();
                let Wire { ws, sealed } = &mut *wire;
                // non-blocking only while the connection is held, so writers never see it
                if link.sock.set_nonblocking(true).is_err() {
                    break;
                }
                while got.len() < 32 {
                    match ws.read() {
                        // on an encrypted link only the next sealed record is accepted
                        Ok(m @ (Message::Text(_) | Message::Binary(_))) => match sealed {
                            Some(l) => match l.open(&m) {
                                Some(plain) => got.push(plain),
                                None => {
                                    broken = true;
                                    break;
                                }
                            },
                            None => got.push(m),
                        },
                        Ok(m) => got.push(m),
                        Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                        Err(_) => {
                            broken = true;
                            break;
                        }
                    }
                }
                // a plain socket stays non-blocking for the writes below: what it does not take now
                // is sent later, and reading never waits for the peer to read
                let plain = ws.get_ref().written().is_some();
                if !plain {
                    broken |= link.sock.set_nonblocking(false).is_err();
                }
                let failed = |r: Result<(), tungstenite::Error>| r.is_err_and(|e| !(plain && would_block(&e)));
                // Refusals are only queued, never waited for. To a peer that is not taking what it was
                // already sent, none are added, so they cannot pile up.
                if !stuck {
                    for i in refused.drain(..) {
                        let m = reply(i, 503, b"busy");
                        let m = match sealed {
                            Some(l) => match l.seal(&m) {
                                Some(s) => s,
                                None => {
                                    broken = true;
                                    break;
                                }
                            },
                            None => m,
                        };
                        broken |= failed(ws.write(m));
                    }
                }
                refused.clear();
                if last_ping.elapsed() >= PING_EVERY {
                    broken |= failed(ws.write(Message::Ping(Vec::new().into())));
                    last_ping = Instant::now();
                }
                // pings, the answers to the peer's pings, and refusals
                let flushed = ws.flush();
                stuck = matches!(&flushed, Err(e) if would_block(e));
                broken |= failed(flushed);
                if plain {
                    broken |= link.sock.set_nonblocking(false).is_err();
                }
            }
            buffered = got.len() >= 32;
            empty_wakes = if got.is_empty() { empty_wakes.saturating_add(1) } else { 0 };
            for m in got {
                last_rx = Instant::now();
                if !matches!(m, Message::Text(_) | Message::Binary(_)) {
                    broken |= matches!(m, Message::Close(_));
                    continue;
                }
                let Some((f, body)) = unpack(&m) else { continue };
                if f.t == "r" {
                    *c.used.lock().unwrap() = Instant::now();
                    if let Some(w) = c.pending.lock().unwrap().remove(&f.i) {
                        let _ = w.send((f.s, body));
                    }
                } else if f.t == "q" {
                    *c.used.lock().unwrap() = Instant::now();
                    if let Err(i) = waiting.push(f, body) {
                        BUSY.fetch_add(1, Ordering::Relaxed);
                        refused.push(i);
                    }
                }
            }
            if broken || last_rx.elapsed() > Duration::from_secs(30) {
                break; // closed, or a dead peer (no pong / traffic)
            }
            if c.outbound && !c.punched && c.used.lock().unwrap().elapsed() > IDLE_CLOSE {
                let pending = c.pending.lock().unwrap();
                if pending.is_empty() {
                    c.alive.store(false, Ordering::Relaxed);
                    drop(pending);
                    let mut wire = link.wire.lock().unwrap();
                    let _ = wire.ws.close(None);
                    let _ = wire.ws.flush();
                    break;
                }
            }
        }
        c.alive.store(false, Ordering::Relaxed);
        let _ = link.sock.shutdown(std::net::Shutdown::Both);
        c.pending.lock().unwrap().clear();
        let mut r = reg().lock().unwrap();
        r.by_id.remove(&c.id);
        r.by_addr.retain(|_, v| v.id != c.id);
    });
    Ok(conn)
}

/// Server side: complete the upgrade on an accepted socket and run the connection.
pub fn accept(mut stream: TcpStream, key: &str, peer: SocketAddr, handler: Handler, upgrade: &HashMap<String, String>) {
    let accept = tungstenite::handshake::derive_accept_key(key.trim().as_bytes());
    let offered = pqws::enabled() && upgrade.get(pqws::HEADER).is_some_and(|v| v.trim() == pqws::OFFER);
    let extra = if offered { format!("X-Veylon-PQ: {}\r\n", pqws::OFFER) } else { String::new() };
    let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra}\r\n");
    if stream.write_all(resp.as_bytes()).is_err() {
        return;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut ws = WebSocket::from_raw_socket(Plain::new(stream), Role::Server, socket_config());
    let sealed = if offered {
        let _ = ws.get_ref().sock.set_read_timeout(Some(Duration::from_secs(10)));
        match pqws::server(&mut ws) {
            Ok(l) => Some(l),
            Err(_) => return,
        }
    } else {
        None
    };
    let caller = CALLER_HEADERS.iter().filter_map(|k| upgrade.get(*k).map(|v| (k.to_string(), v.clone()))).collect();
    let _ = spawn_conn(ws, sealed, format!("inbound:{peer}"), handler, peer, caller, false, false);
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
        let (ws, sealed) = upgrade_to(&target, s).map_err(|e| format!("ws handshake {url}: {e}"))?;
        spawn_conn(ws, sealed, url.to_string(), handler, addr, HashMap::new(), true, false)?
    } else {
        let (ws, sealed) = upgrade_to(&target, Plain::new(tcp)).map_err(|e| format!("ws handshake {url}: {e}"))?;
        spawn_conn(ws, sealed, url.to_string(), handler, addr, HashMap::new(), true, false)?
    };
    reg().lock().unwrap().by_addr.insert(url.to_string(), conn.clone());
    Ok(conn)
}

/// Request over an existing connection for `addr`, dialing ws/wss addresses when needed.
pub fn request(addr: &str, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let dialable = addr.starts_with("ws://") || addr.starts_with("wss://");
    if let Some(c) = lookup(addr) {
        match c.call(method, path, body, timeout) {
            Err(e) if dialable && e == NOT_SENT => {}
            r => return r,
        }
    }
    if !dialable {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{request, serve, Response};

    fn echo_server() -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let h: Handler = Arc::new(|r: Request| Response::bytes(200, "application/octet-stream", r.body));
        serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        format!("ws://127.0.0.1:{port}/p2p/ws")
    }

    /// Several large messages in both directions at once arrive whole, and small ones are not held up.
    #[test]
    fn large_and_small_messages_share_one_connection() {
        let url = echo_server();
        let big: Arc<Vec<u8>> = Arc::new((0..3_000_000u32).map(|i| (i % 251) as u8).collect());
        let hs: Vec<_> = (0..6)
            .map(|_| {
                let (u, b) = (url.clone(), big.clone());
                std::thread::spawn(move || {
                    let (st, got) = request(&u, "POST", "/e", Some(&b), Duration::from_secs(30)).unwrap();
                    assert_eq!((st, got.len()), (200, b.len()));
                    assert!(got == *b);
                })
            })
            .collect();
        for i in 0..50 {
            let body = format!("small {i}");
            let (_, got) = request(&url, "POST", "/e", Some(body.as_bytes()), Duration::from_secs(30)).unwrap();
            assert_eq!(got, body.as_bytes());
        }
        for t in hs {
            t.join().unwrap();
        }
        assert!(pq_peer(lookup(&url).unwrap().id).is_some(), "the large messages travelled sealed");
    }

    /// An idle connection answers at once, and one this node opened and left unused is closed and
    /// then dialed again.
    #[test]
    fn an_unused_dialed_connection_is_closed_and_dialed_again() {
        let url = echo_server();
        request(&url, "POST", "/e", Some(b"a"), Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        let t = Instant::now();
        request(&url, "POST", "/e", Some(b"b"), Duration::from_secs(5)).unwrap();
        assert!(t.elapsed() < Duration::from_millis(500), "a sleeping connection wakes for data: {:?}", t.elapsed());
        let first = lookup(&url).unwrap();
        *first.used.lock().unwrap() = Instant::now() - IDLE_CLOSE - Duration::from_secs(1);
        for _ in 0..100 {
            if !first.alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!first.alive(), "closed for lack of use");
        let (_, got) = request(&url, "POST", "/e", Some(b"c"), Duration::from_secs(5)).unwrap();
        assert_eq!(got, b"c");
        assert_ne!(lookup(&url).unwrap().id, first.id);
    }

    /// The encrypted (wss) path, against a public node named in QV_TEST_WSS. Reads only.
    #[test]
    #[ignore]
    fn a_sleeping_tls_connection_wakes_for_data() {
        let url = std::env::var("QV_TEST_WSS").expect("QV_TEST_WSS");
        let mut first = None;
        for i in 0..6 {
            let t = Instant::now();
            let (st, body) = request(&url, "GET", "/p2p/pow/headers?from=1&limit=500", None, Duration::from_secs(20)).unwrap();
            println!("request {i}: HTTP {st}, {} bytes in {:?}, sealed: {}", body.len(), t.elapsed(), lookup(&url).and_then(|c| pq_peer(c.id)).is_some());
            assert_eq!(st, 200);
            assert_eq!(*first.get_or_insert(body.len()), body.len());
            std::thread::sleep(Duration::from_secs(if i == 2 { 40 } else { 7 }));
        }
        assert!(lookup(&url).is_some(), "the connection stayed up through the pauses");
    }
}
