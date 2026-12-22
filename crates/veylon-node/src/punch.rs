//! NAT hole punching between two ordinary nodes behind home or office routers.
//!
//! A node behind a router is reached through a public node (a relay). When two such nodes keep
//! talking through the same relay, they try to replace it by a direct connection:
//!
//!  1. A calls the relay R from a fresh local port P_A: `POST /p2p/punch/ask {from, target: B, nonce}`.
//!     R sees A's outside address (ip:port) from the socket itself.
//!  2. R passes `/p2p/punch/offer {from: A, ext: A's outside address, nonce}` to B over B's open
//!     connection. B calls R from its own fresh port P_B (`/p2p/punch/answer {nonce}`); R sees B's
//!     outside address and gives it to A.
//!  3. Both connect to each other's outside address from P_A / P_B at the same time. The routers
//!     see an outgoing packet first, so each lets the other side's packet in.
//!  4. The node with the smaller id is the WebSocket client and sends the signed hello; the
//!     answer must be signed by the expected node. From then on requests for that node use the
//!     direct connection; if it breaks, they go through the relay again.
//!
//! Nothing here opens a port on the router, listens, or serves wallet, RPC or admin: it is outbound
//! connections to the address a peer was seen at, in one short window, and only `/p2p/*` is served.
//! A router that picks a new outside port for each destination defeats it; the relay stays.
//! Punching is on for nodes that said yes to being public (`public_door`), or `VEYLON_PUNCH=1`;
//! `VEYLON_PUNCH=0` turns it off. It is never used with a proxy or Tor (that would show the real address).
use crate::engine::log;
use crate::p2p::{self, Net};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use veylon_net::punch;
use veylon_net::{Request, Response};

/// How long both sides keep trying to connect to each other.
const WINDOW: Duration = Duration::from_secs(8);
/// Rendezvous calls one source may make per rate window (10 s).
const ASK_PER_WINDOW: u32 = 6;
/// Pending rendezvous at one relay.
const MAX_PENDING: usize = 256;
/// After a failed attempt for one node, wait this long before trying again.
const RETRY_AFTER: Duration = Duration::from_secs(120);

#[derive(Default)]
struct State {
    pending: HashMap<String, Sender<SocketAddr>>,
    busy: HashSet<String>,
    last: HashMap<String, Instant>,
    last_offer: Option<Instant>,
}

fn state() -> &'static Mutex<State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(State::default()))
}

/// asked here, punched ok, failed, offers answered, rendezvous served
static STATS: [AtomicU64; 5] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static ENABLED: AtomicBool = AtomicBool::new(false);

fn stat(i: usize) {
    STATS[i].fetch_add(1, Ordering::Relaxed);
}

/// Called once when the node starts. `public` = this node said yes to being a public node.
pub fn init(net: &Arc<Net>, public: bool) {
    let on = match std::env::var("VEYLON_PUNCH").ok().as_deref() {
        Some("0") => false,
        Some("1") => true,
        _ => public,
    } && !veylon_net::proxy::enabled();
    ENABLED.store(on, Ordering::Relaxed);
    if on {
        let n = net.clone();
        veylon_net::set_punch_hook(Arc::new(move |id, inner| try_start(&n, id, inner)));
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// An outside address we are willing to connect to: IPv4, a real port, and public (a private one only
/// where this node itself lives in a local network, e.g. a lab).
fn ext_ok(net: &Net, a: &SocketAddr) -> bool {
    a.is_ipv4() && a.port() >= 1024 && (net.private_ok() || !crate::seeds::is_private(&a.ip().to_string()))
}

/// `pq://<id>@host:port`, `ws://host:port/p2p/ws` or `host:port` of a relay -> its socket address (never wss).
fn rendezvous_addr(inner: &str) -> Option<SocketAddr> {
    let rest = inner.strip_prefix("pq://").or_else(|| inner.strip_prefix("ws://"))?;
    let hp = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let hp = hp.split('/').next()?;
    hp.to_socket_addrs().ok()?.find(|a| a.is_ipv4())
}

/// A request for a node that is only reachable through a relay went well: maybe connect directly.
fn try_start(net: &Arc<Net>, id: &str, inner: &str) {
    if id == net.node_id || !is_hex(id, 16) || !net.me().starts_with("nat://") || veylon_net::ws::lookup(&p2p::relay_key(id)).is_some() {
        return;
    }
    {
        let mut st = state().lock().unwrap();
        if st.busy.contains(id) || st.busy.len() >= 2 || st.last.get(id).is_some_and(|t| t.elapsed() < RETRY_AFTER) {
            return;
        }
        st.busy.insert(id.to_string());
        st.last.insert(id.to_string(), Instant::now());
        if st.last.len() > 512 {
            st.last.retain(|_, t| t.elapsed() < RETRY_AFTER);
        }
    }
    let (net, id, inner) = (net.clone(), id.to_string(), inner.to_string());
    std::thread::spawn(move || {
        stat(0);
        let r = initiate(&net, &id, &inner);
        state().lock().unwrap().busy.remove(&id);
        match r {
            Ok(()) => stat(1),
            Err(_) if veylon_net::ws::lookup(&p2p::relay_key(&id)).is_some() => {} // the other side's offer won
            Err(e) => {
                stat(2);
                log(&net.name, &format!("hole punch to node {id}: {e}; the relay stays"));
            }
        }
    });
}

fn initiate(net: &Arc<Net>, id: &str, inner: &str) -> Result<(), String> {
    let r = rendezvous_addr(inner).ok_or("relay address is not a plain ip:port")?;
    let port = punch::free_port();
    if port == 0 {
        return Err("no free local port".into());
    }
    let nonce = crate::config::rand_hex()[..32].to_string();
    let body = serde_json::to_vec(&json!({"from": net.node_id, "target": id, "nonce": nonce})).unwrap();
    let (st, rb) = punch::http_from(port, r, "POST", "/p2p/punch/ask", &body, Duration::from_secs(25))?;
    if st != 200 {
        return Err(format!("rendezvous answered HTTP {st}"));
    }
    #[derive(Deserialize)]
    struct A {
        peer_ext: String,
    }
    let a: A = serde_json::from_slice(&rb).map_err(|e| format!("bad rendezvous answer: {e}"))?;
    let ext: SocketAddr = a.peer_ext.parse().map_err(|_| "bad address from the rendezvous".to_string())?;
    if !ext_ok(net, &ext) {
        return Err("the other node's address is not usable".into());
    }
    let stream = punch::punch_stream(port, ext, WINDOW).ok_or("no direct path (router blocks or changes the port)")?;
    finish(net, stream, ext, id)
}

/// A TCP connection to the node exists: run the WebSocket protocol and prove who is on it.
fn finish(net: &Arc<Net>, stream: std::net::TcpStream, ext: SocketAddr, peer_id: &str) -> Result<(), String> {
    let client = net.node_id.as_str() < peer_id;
    let conn = veylon_net::ws::adopt(stream, ext, client)?;
    if client {
        p2p::hello_over(net, &conn, peer_id)?;
    } else {
        let end = Instant::now() + Duration::from_secs(12);
        while veylon_net::ws::lookup(&p2p::relay_key(peer_id)).is_none() {
            if Instant::now() > end || !conn.alive() {
                return Err("the other node did not say hello on the direct connection".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    log(&net.name, &format!("DIRECT connection to node {peer_id} by hole punching ({})", if client { "ws client" } else { "ws server" }));
    Ok(())
}

/// `/p2p/punch/*`
pub fn handle(net: &Arc<Net>, req: &Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/p2p/punch/ask") => ask(net, req),
        ("POST", "/p2p/punch/answer") => answer(net, req),
        ("POST", "/p2p/punch/offer") => offer(net, req),
        ("GET", "/p2p/punch/status") => {
            let n = |i: usize| STATS[i].load(Ordering::Relaxed);
            Response::json(&json!({"enabled": ENABLED.load(Ordering::Relaxed), "asked": n(0), "direct": n(1), "failed": n(2), "offers_answered": n(3), "rendezvous_served": n(4)}))
        }
        _ => Response::error(404, "not found"),
    }
}

fn limited(net: &Arc<Net>, req: &Request) -> bool {
    let who = req.peer.ip().to_string();
    !net.guard.lock().unwrap().allow_up_to(&format!("punch:{who}"), crate::genesis_builder::now_ms(), ASK_PER_WINDOW)
}

fn direct_v4(req: &Request) -> Option<SocketAddr> {
    // behind a reverse proxy or tunnel the socket address is not the node's own
    (req.forwarded().is_none() && req.peer.is_ipv4()).then_some(req.peer)
}

#[derive(Deserialize)]
struct Ask {
    from: String,
    target: String,
    nonce: String,
}

/// Rendezvous (a public node): pass the offer to the target and wait for its answer.
fn ask(net: &Arc<Net>, req: &Request) -> Response {
    let Some(a_ext) = direct_v4(req) else { return Response::error(400, "hole punching needs a direct connection") };
    if limited(net, req) {
        return Response::error(429, "too many punch requests; slow down");
    }
    let Ok(m) = serde_json::from_slice::<Ask>(&req.body) else { return Response::error(400, "bad punch request") };
    if !is_hex(&m.from, 16) || !is_hex(&m.target, 16) || !is_hex(&m.nonce, 32) || m.from == m.target || m.target == net.node_id {
        return Response::error(400, "bad punch request");
    }
    let Some(conn_b) = veylon_net::ws::lookup(&p2p::relay_key(&m.target)) else {
        return Response::error(404, "that node is not connected here");
    };
    let (tx, rx) = channel();
    {
        let mut st = state().lock().unwrap();
        if st.pending.len() >= MAX_PENDING {
            return Response::error(503, "too many punch requests; try later");
        }
        st.pending.insert(m.nonce.clone(), tx);
    }
    let body = serde_json::to_vec(&json!({"from": m.from, "ext": a_ext.to_string(), "nonce": m.nonce})).unwrap();
    let offered = conn_b.call("POST", "/p2p/punch/offer", Some(&body), Duration::from_secs(10));
    let res = match offered {
        Ok((200, _)) => match rx.recv_timeout(Duration::from_secs(12)) {
            Ok(ext) => {
                stat(4);
                Response::json(&json!({"peer_ext": ext.to_string()}))
            }
            Err(_) => Response::error(504, "the other node did not answer in time"),
        },
        Ok((st, _)) => Response::error(502, &format!("the other node refused (HTTP {st})")),
        Err(e) => Response::error(502, &format!("could not reach the other node: {e}")),
    };
    state().lock().unwrap().pending.remove(&m.nonce);
    res
}

#[derive(Deserialize)]
struct Answer {
    nonce: String,
}

/// Rendezvous: the target says "this is my outside address" (the socket it called from).
fn answer(net: &Arc<Net>, req: &Request) -> Response {
    let Some(b_ext) = direct_v4(req) else { return Response::error(400, "hole punching needs a direct connection") };
    if limited(net, req) {
        return Response::error(429, "too many punch requests; slow down");
    }
    let Ok(m) = serde_json::from_slice::<Answer>(&req.body) else { return Response::error(400, "bad punch answer") };
    match state().lock().unwrap().pending.remove(&m.nonce) {
        Some(tx) => {
            let _ = tx.send(b_ext);
            Response::json(&json!({"ok": true}))
        }
        None => Response::error(404, "unknown or expired punch request"),
    }
}

#[derive(Deserialize)]
struct Offer {
    from: String,
    ext: String,
    nonce: String,
}

/// The target side: a relay we are connected to says another node wants a direct connection.
fn offer(net: &Arc<Net>, req: &Request) -> Response {
    // only from a relay WE connected to (not from a peer that connected to us, nor a relayed request)
    let Some(cid) = req.conn_id.filter(|c| veylon_net::ws::is_outbound(*c) && req.q("relayed").is_none()) else {
        return Response::error(403, "punch offers are accepted only from the relay we connected to");
    };
    if !ENABLED.load(Ordering::Relaxed) {
        return Response::error(403, "this node does not use hole punching");
    }
    let Ok(m) = serde_json::from_slice::<Offer>(&req.body) else { return Response::error(400, "bad offer") };
    let Ok(ext) = m.ext.parse::<SocketAddr>() else { return Response::error(400, "bad offer") };
    let Some(relay) = veylon_net::ws::remote_of(cid).and_then(|r| rendezvous_addr(&r)) else {
        return Response::error(403, "the relay connection is not a plain ip:port");
    };
    if !is_hex(&m.from, 16) || !is_hex(&m.nonce, 32) || m.from == net.node_id || !ext_ok(net, &ext) {
        return Response::error(400, "bad offer");
    }
    {
        let mut st = state().lock().unwrap();
        // Both nodes may ask at the same moment. Then the node with the smaller id keeps its own attempt and the
        // other one answers the offer instead, so exactly one punch runs.
        let both_asking = st.busy.contains(&m.from);
        if (both_asking && net.node_id.as_str() < m.from.as_str())
            || (!both_asking && st.busy.len() >= 2)
            || st.last_offer.is_some_and(|t| t.elapsed() < Duration::from_secs(3))
        {
            return Response::error(429, "busy");
        }
        st.last_offer = Some(Instant::now());
        st.busy.insert(m.from.clone());
    }
    let net = net.clone();
    std::thread::spawn(move || {
        let r = respond(&net, relay, ext, &m);
        state().lock().unwrap().busy.remove(&m.from);
        match r {
            Ok(()) => stat(1),
            Err(e) => {
                stat(2);
                log(&net.name, &format!("hole punch from node {}: {e}; the relay stays", m.from));
            }
        }
    });
    Response::json(&json!({"ok": true}))
}

fn respond(net: &Arc<Net>, relay: SocketAddr, ext: SocketAddr, m: &Offer) -> Result<(), String> {
    let port = punch::free_port();
    if port == 0 {
        return Err("no free local port".into());
    }
    let body = serde_json::to_vec(&json!({"nonce": m.nonce})).unwrap();
    let (st, _) = punch::http_from(port, relay, "POST", "/p2p/punch/answer", &body, Duration::from_secs(10))?;
    if st != 200 {
        return Err(format!("rendezvous answered HTTP {st}"));
    }
    stat(3);
    let stream = punch::punch_stream(port, ext, WINDOW).ok_or("no direct path (router blocks or changes the port)")?;
    finish(net, stream, ext, &m.from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendezvous_address_forms() {
        assert_eq!(rendezvous_addr("pq://0123456789abcdef@198.51.100.2:9646"), Some("198.51.100.2:9646".parse().unwrap()));
        assert_eq!(rendezvous_addr("ws://198.51.100.2:9646/p2p/ws"), Some("198.51.100.2:9646".parse().unwrap()));
        assert_eq!(rendezvous_addr("wss://relay.example/p2p/ws"), None);
        assert_eq!(rendezvous_addr("relay://0123456789abcdef@pq://x@1.2.3.4:5"), None);
        assert_eq!(rendezvous_addr("nat://home"), None);
    }

    #[test]
    fn hex_checks() {
        assert!(is_hex("0123456789abcdef", 16));
        assert!(!is_hex("0123456789ABCDEF", 16));
        assert!(!is_hex("0123456789abcde", 16));
        assert!(!is_hex("0123456789abcdeg", 16));
    }

    #[test]
    fn refuses_what_it_must_refuse() {
        let net = Net::new("nat://a".into(), "a".into(), "00".into(), vec![], [7u8; 32]);
        let me = net.node_id.clone();
        let req = |m: &str, p: &str, body: &str, cid: Option<u64>| Request {
            method: m.into(),
            path: p.into(),
            query: Default::default(),
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
            peer: "198.51.100.9:40000".parse().unwrap(),
            conn_id: cid,
        };
        // an offer must come over a connection we dialed: none here
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/offer", "{}", None)).status, 403);
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/offer", "{}", Some(999_999))).status, 403);
        // ask: bad ids, itself as target, unknown target
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/ask", "{\"from\":\"x\",\"target\":\"y\",\"nonce\":\"z\"}", None)).status, 400);
        let to_me = format!("{{\"from\":\"0123456789abcdef\",\"target\":\"{me}\",\"nonce\":\"{}\"}}", "a".repeat(32));
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/ask", &to_me, None)).status, 400);
        let nobody = format!("{{\"from\":\"0123456789abcdef\",\"target\":\"fedcba9876543210\",\"nonce\":\"{}\"}}", "a".repeat(32));
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/ask", &nobody, None)).status, 404);
        // answer: unknown nonce
        assert_eq!(handle(&net, &req("POST", "/p2p/punch/answer", &format!("{{\"nonce\":\"{}\"}}", "b".repeat(32)), None)).status, 404);
        // only the three punch paths exist
        assert_eq!(handle(&net, &req("GET", "/p2p/punch/../../api/wallet", "", None)).status, 404);
        assert_eq!(handle(&net, &req("GET", "/p2p/punch/ask", "", None)).status, 404);
        // a request through a reverse proxy cannot be used (the socket address is not the node's)
        let mut proxied = req("POST", "/p2p/punch/ask", &nobody, None);
        proxied.headers.insert("x-forwarded-for".into(), "203.0.113.5".into());
        assert_eq!(handle(&net, &proxied).status, 400);
    }

    #[test]
    fn private_outside_addresses_are_not_used_by_public_nodes() {
        let net = Net::new("nat://a".into(), "a".into(), "00".into(), vec![], [7u8; 32]);
        assert!(ext_ok(&net, &"198.51.100.7:40000".parse().unwrap()));
        assert!(!ext_ok(&net, &"192.168.1.5:40000".parse().unwrap()));
        assert!(!ext_ok(&net, &"127.0.0.1:40000".parse().unwrap()));
        assert!(!ext_ok(&net, &"198.51.100.7:80".parse().unwrap()));
        assert!(!ext_ok(&net, &"[2001:db8::1]:40000".parse().unwrap()));
    }
}
