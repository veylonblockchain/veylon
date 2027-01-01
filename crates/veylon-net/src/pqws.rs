//! Post-quantum encryption of `ws://` and `wss://` node links.
//!
//! A module on top of the WebSocket transport, with an off switch (`QV_NO_PQWS=1`). The dialer offers
//! it with the upgrade header `X-Veylon-PQ: 2`. A node that knows it answers with the same header and
//! the two run the VEYPQ/2 handshake of `veylon-pq-mesh` in binary WebSocket messages: ephemeral
//! X25519 and ML-KEM-768 together, both sides signing the transcript with ML-DSA-65. After it, every
//! data message is one sealed binary message and the keys move forward on their own. A node that does
//! not know the header is served exactly as before. WebSocket pings stay plain. Because it runs inside
//! the WebSocket, it passes HTTP proxies and tunnels, which then see only ciphertext.
//!
//! Record: `epoch (u32 BE) | seq (u64 BE) | AEAD(kind | bytes)`, kind 0 = text, 1 = binary.
//!
//! Removing the offer on the way leaves the link as plain as it was before, so the node layer refuses
//! a plain link to a peer whose signed advertisement says it encrypts and that this process has
//! already reached encrypted (`QV_PQWS_STRICT=1`: on the advertisement alone). It also refuses a
//! channel whose key is not the key that signed the node's hello.
use crate::pq::node_id;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tungstenite::{Message, WebSocket};
use veylon_crypto::{kem, mldsa};
use veylon_pq_mesh::handshake::{ClientFinish, ClientHello, HandshakeOutcome, InitiatorHandshake, ResponderHandshake, ServerHello, MAGIC, PROTOCOL_VERSION, SUITE_HYBRID_PQ2};
use veylon_pq_mesh::ratchet::{EncryptedFrame, KeyRatchet, RatchetConfig};
use veylon_pq_mesh::{unix_now_secs, NodeIdentity};

/// Upgrade header of the offer and of the answer (lowercase: header maps are compared in lowercase).
pub const HEADER: &str = "x-veylon-pq";
pub const OFFER: &str = "2";

/// The chain is checked by the signed hello, as on every link; the channel itself is not tied to one.
const ANY_CHAIN: [u8; 32] = [0; 32];
const CH_LEN: usize = 8 + 1 + 1 + mldsa::PK_LEN + 32 + kem::EK_LEN + 32;
const SH_LEN: usize = mldsa::PK_LEN + 32 + kem::CT_LEN + 32 + mldsa::SIG_LEN;
const RECORD_HEAD: usize = 4 + 8;
/// What a sealed message adds to the plain one: epoch, sequence, AEAD tag, kind.
pub const OVERHEAD: usize = RECORD_HEAD + 16 + 1;

pub fn enabled() -> bool {
    !std::env::var("QV_NO_PQWS").is_ok_and(|v| v == "1")
}

pub fn strict() -> bool {
    std::env::var("QV_PQWS_STRICT").is_ok_and(|v| v == "1")
}

static IDENTITY: RwLock<Option<Arc<NodeIdentity>>> = RwLock::new(None);

pub(crate) fn set_identity_seed(seed: &[u8; 32]) {
    *IDENTITY.write().unwrap() = Some(Arc::new(NodeIdentity::from_seed(seed)));
}

fn identity() -> Arc<NodeIdentity> {
    if let Some(k) = IDENTITY.read().unwrap().clone() {
        return k;
    }
    IDENTITY.write().unwrap().get_or_insert_with(|| Arc::new(NodeIdentity::generate())).clone()
}

static HANDSHAKES_OK: AtomicU64 = AtomicU64::new(0);
static HANDSHAKES_FAILED: AtomicU64 = AtomicU64::new(0);
static HANDSHAKE_US: AtomicU64 = AtomicU64::new(0);
static REFUSED_PLAIN: AtomicU64 = AtomicU64::new(0);
static REFUSED_KEY: AtomicU64 = AtomicU64::new(0);
static REFUSED_RECORD: AtomicU64 = AtomicU64::new(0);

/// A plain link was refused although the peer encrypts (node layer).
pub fn note_refused_plain() {
    REFUSED_PLAIN.fetch_add(1, Ordering::Relaxed);
}

/// The channel key was not the key of the node's signed hello (node layer).
pub fn note_refused_key() {
    REFUSED_KEY.fetch_add(1, Ordering::Relaxed);
}

/// Counts only: no addresses, no identities.
pub fn stats() -> serde_json::Value {
    let ok = HANDSHAKES_OK.load(Ordering::Relaxed);
    let us = HANDSHAKE_US.load(Ordering::Relaxed);
    let (encrypted, plain) = crate::ws::link_counts();
    serde_json::json!({
        "enabled": enabled(),
        "suite": "X25519 + ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305",
        "links_encrypted": encrypted,
        "links_plain": plain,
        "handshakes_ok": ok,
        "handshakes_failed": HANDSHAKES_FAILED.load(Ordering::Relaxed),
        "handshake_avg_ms": if ok > 0 { us as f64 / ok as f64 / 1000.0 } else { 0.0 },
        "refused_plain": REFUSED_PLAIN.load(Ordering::Relaxed),
        "refused_wrong_key": REFUSED_KEY.load(Ordering::Relaxed),
        "refused_records": REFUSED_RECORD.load(Ordering::Relaxed),
    })
}

/// One encrypted link. Owned by the connection thread, which both reads and writes.
pub struct Link {
    keys: KeyRatchet,
    transcript: [u8; 32],
    peer_id: String,
}

impl Link {
    fn new(o: HandshakeOutcome) -> Link {
        Link { peer_id: node_id(&o.remote_mldsa_pk), transcript: o.transcript_hash, keys: o.ratchet }
    }

    /// Node id of the key the other side proved it holds.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// The wire form of a data message. None when it cannot be sealed: the link must then close.
    pub fn seal(&mut self, m: &Message) -> Option<Message> {
        let (kind, body): (u8, &[u8]) = match m {
            Message::Text(t) => (0, t.as_bytes()),
            Message::Binary(b) => (1, b),
            _ => return None,
        };
        let mut plain = Vec::with_capacity(1 + body.len());
        plain.push(kind);
        plain.extend_from_slice(body);
        let f = self.keys.seal(unix_now_secs(), &plain, &self.transcript).ok()?;
        let mut out = Vec::with_capacity(RECORD_HEAD + f.ciphertext.len());
        out.extend_from_slice(&f.epoch.to_be_bytes());
        out.extend_from_slice(&f.seq.to_be_bytes());
        out.extend_from_slice(&f.ciphertext);
        Some(Message::binary(out))
    }

    /// The data message inside a received one. None for anything that is not the next sealed record
    /// (plain text, a changed, repeated, reordered or forged record): the link must then close.
    pub fn open(&mut self, m: &Message) -> Option<Message> {
        let r = self.open_inner(m);
        if r.is_none() {
            REFUSED_RECORD.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    fn open_inner(&mut self, m: &Message) -> Option<Message> {
        let Message::Binary(record) = m else { return None };
        if record.len() < OVERHEAD {
            return None;
        }
        let f = EncryptedFrame {
            epoch: u32::from_be_bytes(record[..4].try_into().ok()?),
            seq: u64::from_be_bytes(record[4..RECORD_HEAD].try_into().ok()?),
            ciphertext: record[RECORD_HEAD..].to_vec(),
        };
        let mut plain = self.keys.open(unix_now_secs(), &f, &self.transcript).ok()?;
        let body = plain.split_off(1);
        match plain[0] {
            0 => Some(Message::text(String::from_utf8(body).ok()?)),
            1 => Some(Message::binary(body)),
            _ => None,
        }
    }
}

fn send<S: Read + Write>(ws: &mut WebSocket<S>, bytes: Vec<u8>) -> Result<(), String> {
    ws.send(Message::binary(bytes)).map_err(|e| format!("pq handshake: {e}"))
}

/// The next handshake message, which has exactly `len` bytes.
fn receive<S: Read + Write>(ws: &mut WebSocket<S>, len: usize) -> Result<Vec<u8>, String> {
    for _ in 0..8 {
        match ws.read().map_err(|e| format!("pq handshake: {e}"))? {
            Message::Binary(b) if b.len() == len => return Ok(b.to_vec()),
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return Err("pq handshake: unexpected message".into()),
        }
    }
    Err("pq handshake: no answer".into())
}

/// Cut `b` into the next `n` bytes.
fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = b.split_at(n);
    *b = tail;
    head
}

fn array(b: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(b);
    a
}

fn run(t0: Instant, r: Result<HandshakeOutcome, String>) -> Result<Link, String> {
    match r {
        Ok(o) => {
            HANDSHAKES_OK.fetch_add(1, Ordering::Relaxed);
            HANDSHAKE_US.fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
            Ok(Link::new(o))
        }
        Err(e) => {
            HANDSHAKES_FAILED.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}

/// Dialer side, right after the upgrade was answered with the header.
pub fn client<S: Read + Write>(ws: &mut WebSocket<S>) -> Result<Link, String> {
    client_as(ws, &identity())
}

pub(crate) fn client_as<S: Read + Write>(ws: &mut WebSocket<S>, id: &NodeIdentity) -> Result<Link, String> {
    let t0 = Instant::now();
    let r = (|| {
        let (hs, ch) = InitiatorHandshake::start(id, ANY_CHAIN, None).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(CH_LEN);
        out.extend_from_slice(&ch.magic);
        out.extend_from_slice(&[ch.version, ch.suite]);
        out.extend_from_slice(&ch.client_mldsa_pk);
        out.extend_from_slice(&ch.client_x25519_pk);
        out.extend_from_slice(&ch.client_mlkem_ek);
        out.extend_from_slice(&ch.client_nonce);
        send(ws, out)?;
        let answer = receive(ws, SH_LEN)?;
        let mut b = &answer[..];
        let sh = ServerHello {
            server_mldsa_pk: take(&mut b, mldsa::PK_LEN).to_vec(),
            server_x25519_pk: array(take(&mut b, 32)),
            mlkem_ct: take(&mut b, kem::CT_LEN).to_vec(),
            server_nonce: array(take(&mut b, 32)),
            server_sig: take(&mut b, mldsa::SIG_LEN).to_vec(),
        };
        let (finish, outcome) = hs.process_server_hello(&sh, RatchetConfig::default(), unix_now_secs()).map_err(|e| e.to_string())?;
        send(ws, finish.client_sig)?;
        Ok(outcome)
    })();
    run(t0, r)
}

/// Listener side, right after answering the upgrade with the header.
pub fn server<S: Read + Write>(ws: &mut WebSocket<S>) -> Result<Link, String> {
    server_as(ws, &identity())
}

pub(crate) fn server_as<S: Read + Write>(ws: &mut WebSocket<S>, id: &NodeIdentity) -> Result<Link, String> {
    let t0 = Instant::now();
    let r = (|| {
        let hello = receive(ws, CH_LEN)?;
        let mut b = &hello[..];
        if take(&mut b, 8) != MAGIC.as_slice() {
            return Err("pq handshake: unknown protocol".to_string());
        }
        let head = take(&mut b, 2);
        if head != [PROTOCOL_VERSION, SUITE_HYBRID_PQ2] {
            return Err("pq handshake: unknown version or suite".to_string());
        }
        let ch = ClientHello {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            suite: SUITE_HYBRID_PQ2,
            genesis_hash: ANY_CHAIN,
            cookie: [0; 32],
            client_mldsa_pk: take(&mut b, mldsa::PK_LEN).to_vec(),
            client_x25519_pk: array(take(&mut b, 32)),
            client_mlkem_ek: take(&mut b, kem::EK_LEN).to_vec(),
            client_nonce: array(take(&mut b, 32)),
        };
        let (hs, sh) = ResponderHandshake::accept_client_hello(id, &ANY_CHAIN, &ch).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(SH_LEN);
        out.extend_from_slice(&sh.server_mldsa_pk);
        out.extend_from_slice(&sh.server_x25519_pk);
        out.extend_from_slice(&sh.mlkem_ct);
        out.extend_from_slice(&sh.server_nonce);
        out.extend_from_slice(&sh.server_sig);
        send(ws, out)?;
        let finish = ClientFinish { client_sig: receive(ws, mldsa::SIG_LEN)? };
        hs.process_client_finish(&finish, RatchetConfig::default(), unix_now_secs()).map_err(|e| e.to_string())
    })();
    run(t0, r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ws, Handler, Response};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::time::Duration;

    const MARK: &str = "SECRET-MARKER-7f3a9c";
    const WAIT: Duration = Duration::from_secs(10);

    /// A node that answers with what it was sent and whether the link was encrypted.
    fn node() -> u16 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let h: Handler = Arc::new(|r: crate::Request| {
            let enc = r.conn_id.and_then(ws::pq_peer).is_some();
            let mut body = if enc { b"enc:".to_vec() } else { b"plain:".to_vec() };
            body.extend_from_slice(&r.body);
            Response { status: 200, content_type: "application/octet-stream".into(), body, headers: Vec::new() }
        });
        crate::serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        port
    }

    /// What passed a relay, client to server and back.
    type Seen = Arc<Mutex<(Vec<u8>, Vec<u8>)>>;

    /// A relay in the middle of one connection. `edit` may change each chunk (true: client to server).
    fn relay(to: u16, edit: impl Fn(bool, usize, &mut Vec<u8>) + Send + Sync + 'static) -> (u16, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Seen = Arc::default();
        let (s2, edit) = (seen.clone(), Arc::new(edit));
        std::thread::spawn(move || {
            let (client, _) = l.accept().unwrap();
            let server = TcpStream::connect(("127.0.0.1", to)).unwrap();
            for up in [true, false] {
                let (mut from, mut into) = if up {
                    (client.try_clone().unwrap(), server.try_clone().unwrap())
                } else {
                    (server.try_clone().unwrap(), client.try_clone().unwrap())
                };
                let (seen, edit) = (s2.clone(), edit.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 64 * 1024];
                    let mut at = 0usize;
                    loop {
                        let n = match from.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let mut chunk = buf[..n].to_vec();
                        edit(up, at, &mut chunk);
                        at += n;
                        {
                            let mut s = seen.lock().unwrap();
                            if up { s.0.extend_from_slice(&chunk) } else { s.1.extend_from_slice(&chunk) }
                        }
                        if into.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                    let _ = into.shutdown(std::net::Shutdown::Both);
                });
            }
        });
        (port, seen)
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// WebSocket masking hides client bytes from a plain search, so look at what the server sends back.
    #[test]
    fn two_new_nodes_encrypt_both_ways() {
        let (port, seen) = relay(node(), |_, _, _| {});
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        let (st, body) = ws::request(&url, "POST", "/p2p/x", Some(MARK.as_bytes()), WAIT).unwrap();
        assert_eq!((st, body), (200, format!("enc:{MARK}").into_bytes()));
        let c = ws::lookup(&url).unwrap();
        assert_eq!(ws::pq_peer(c.id).as_deref(), Some(node_id(identity().public_key()).as_str()));
        let s = seen.lock().unwrap();
        assert!(!contains(&s.1, MARK.as_bytes()), "the answer crossed the wire readable");
        assert!(!contains(&s.1, b"enc:"));
        ws::close(c.id);
        assert!(ws::lookup(&url).is_none());
    }

    #[test]
    fn a_relay_that_removes_the_offer_leaves_a_plain_link() {
        let (port, seen) = relay(node(), |up, at, chunk| {
            if up && at == 0 {
                let text = String::from_utf8_lossy(chunk).into_owned();
                let kept: Vec<&str> = text.split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("x-veylon-pq")).collect();
                *chunk = kept.join("\r\n").into_bytes();
            }
        });
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        let (_, body) = ws::request(&url, "POST", "/p2p/x", Some(MARK.as_bytes()), WAIT).unwrap();
        assert_eq!(body, format!("plain:{MARK}").into_bytes());
        assert!(ws::pq_peer(ws::lookup(&url).unwrap().id).is_none());
        assert!(contains(&seen.lock().unwrap().1, MARK.as_bytes()), "the check above can see plain text");
    }

    #[test]
    fn a_changed_byte_after_the_handshake_closes_the_link() {
        // the handshake from the server is the 101 answer and one message of about 6.3 KB
        let (port, _) = relay(node(), |up, at, chunk| {
            if !up && at > 6_400 {
                let i = chunk.len() - 1;
                chunk[i] ^= 1;
            }
        });
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        let r = ws::request(&url, "POST", "/p2p/x", Some(&vec![7u8; 4000]), Duration::from_secs(5));
        assert!(r.is_err(), "a changed record was accepted: {r:?}");
        assert!(ws::lookup(&url).is_none());
    }

    #[test]
    fn a_changed_byte_in_the_handshake_refuses_the_link() {
        for offset in [200usize, 2500, 5000] {
            let (port, _) = relay(node(), move |up, at, chunk| {
                if !up && at <= offset && offset < at + chunk.len() {
                    chunk[offset - at] ^= 1;
                }
            });
            let url = format!("ws://127.0.0.1:{port}/p2p/ws");
            assert!(ws::request(&url, "GET", "/p2p/x", None, Duration::from_secs(5)).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn an_older_server_is_still_reached_in_plain() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::accept(s).unwrap();
            while let Ok(m) = ws.read() {
                if let Message::Text(t) = m {
                    let id: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                    let answer = serde_json::json!({"t": "r", "i": id["i"], "s": 200, "b": "old node"});
                    ws.send(Message::text(answer.to_string())).unwrap();
                }
            }
        });
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        let (st, body) = ws::request(&url, "GET", "/p2p/x", None, WAIT).unwrap();
        assert_eq!((st, body), (200, b"old node".to_vec()));
        assert!(ws::pq_peer(ws::lookup(&url).unwrap().id).is_none());
    }

    #[test]
    fn an_older_client_is_still_served_in_plain() {
        let port = node();
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        let (mut old, resp) = tungstenite::client::client(format!("ws://127.0.0.1:{port}/p2p/ws"), s).unwrap();
        assert!(resp.headers().get(HEADER).is_none());
        old.send(Message::text(r#"{"t":"q","i":1,"m":"POST","p":"/p2p/x","b":"hi"}"#)).unwrap();
        loop {
            if let Message::Text(t) = old.read().unwrap() {
                assert!(t.as_str().contains("plain:hi"), "{t}");
                return;
            }
        }
    }

    /// Two ends of a handshake over a real socket, with their own identities.
    fn pair(a: &NodeIdentity, b: Arc<NodeIdentity>) -> (Link, Link) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::WebSocket::from_raw_socket(s, tungstenite::protocol::Role::Server, None);
            server_as(&mut ws, &b).unwrap()
        });
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut ws = tungstenite::WebSocket::from_raw_socket(s, tungstenite::protocol::Role::Client, None);
        let c = client_as(&mut ws, a).unwrap();
        (c, t.join().unwrap())
    }

    #[test]
    fn each_side_learns_the_key_the_other_holds() {
        let (a, b) = (NodeIdentity::from_seed(&[1; 32]), Arc::new(NodeIdentity::from_seed(&[2; 32])));
        let (c, s) = pair(&a, b.clone());
        assert_eq!(c.peer_id(), node_id(b.public_key()));
        assert_eq!(s.peer_id(), node_id(a.public_key()));
        // a man in the middle holds another key, so the node layer sees a different id than the hello's
        assert_ne!(c.peer_id(), node_id(a.public_key()));
    }

    #[test]
    fn only_the_next_genuine_record_opens() {
        let (a, b) = (NodeIdentity::from_seed(&[3; 32]), Arc::new(NodeIdentity::from_seed(&[4; 32])));
        let msg = Message::text(MARK);
        let fresh = || pair(&a, b.clone());

        let (mut c, mut s) = fresh();
        let one = c.seal(&msg).unwrap();
        let two = c.seal(&Message::binary(vec![9u8; 100])).unwrap();
        let Message::Binary(wire) = &one else { panic!("sealed records are binary") };
        assert_eq!(wire.len(), MARK.len() + OVERHEAD);
        assert!(!contains(wire, MARK.as_bytes()));
        assert_eq!(s.open(&one), Some(msg.clone()));
        assert!(s.open(&one).is_none(), "replay");

        let (mut c, mut s) = fresh();
        let _ = c.seal(&msg).unwrap();
        let second = c.seal(&msg).unwrap();
        assert!(s.open(&second).is_none(), "a skipped record");

        let (mut c, mut s) = fresh();
        let Message::Binary(good) = c.seal(&msg).unwrap() else { panic!() };
        for i in [0, 5, 11, 12, good.len() - 1] {
            let mut bad = good.to_vec();
            bad[i] ^= 1;
            let (mut c2, mut s2) = fresh();
            let _ = c2.seal(&msg);
            assert!(s2.open(&Message::binary(bad)).is_none(), "changed byte {i}");
        }
        assert!(s.open(&Message::binary(good[..OVERHEAD - 1].to_vec())).is_none(), "cut record");
        assert!(s.open(&msg).is_none(), "plain text on an encrypted link");
        assert!(s.open(&two).is_none(), "a record of another connection");
        // its own direction reflected back does not open either
        let (mut c, _s) = fresh();
        let mine = c.seal(&msg).unwrap();
        assert!(c.open(&mine).is_none(), "reflected record");
    }

    #[test]
    fn a_low_order_x25519_key_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::WebSocket::from_raw_socket(s, tungstenite::protocol::Role::Server, None);
            server_as(&mut ws, &NodeIdentity::from_seed(&[5; 32])).map(|_| ()).unwrap_err()
        });
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut ws = tungstenite::WebSocket::from_raw_socket(s, tungstenite::protocol::Role::Client, None);
        let kp = kem::KemKeypair::from_seed([6; 32], [7; 32]);
        let mut ch = Vec::new();
        ch.extend_from_slice(&MAGIC);
        ch.extend_from_slice(&[PROTOCOL_VERSION, SUITE_HYBRID_PQ2]);
        ch.extend_from_slice(NodeIdentity::from_seed(&[8; 32]).public_key());
        ch.extend_from_slice(&[0u8; 32]);
        ch.extend_from_slice(&kp.ek);
        ch.extend_from_slice(&[9u8; 32]);
        assert_eq!(ch.len(), CH_LEN);
        ws.send(Message::binary(ch)).unwrap();
        assert!(t.join().unwrap().contains("malformed"), "zero X25519 key accepted");
    }

    /// Numbers for the report: `cargo test --release -p veylon-net -- --ignored --nocapture pqws_numbers`
    #[test]
    #[ignore]
    fn pqws_numbers() {
        let (a, b) = (NodeIdentity::from_seed(&[1; 32]), Arc::new(NodeIdentity::from_seed(&[2; 32])));
        let t = Instant::now();
        for _ in 0..200 {
            let _ = pair(&a, b.clone());
        }
        println!("handshake (both sides, loopback): {:.2} ms", t.elapsed().as_secs_f64() * 1000.0 / 200.0);
        let (mut c, mut s) = pair(&a, b.clone());
        for size in [300usize, 65_536, 1 << 20] {
            let msg = Message::binary(vec![0x5au8; size]);
            let n = (256 << 20) / size.max(1024);
            let t = Instant::now();
            for _ in 0..n {
                let sealed = c.seal(&msg).unwrap();
                assert!(s.open(&sealed).is_some());
            }
            let secs = t.elapsed().as_secs_f64();
            println!("seal + open {size} bytes: {:.0} MB/s, {:.1} us each", (n * size) as f64 / secs / 1e6, secs / n as f64 * 1e6);
        }
        println!("bytes added per message: {OVERHEAD}");
        println!("handshake bytes: {CH_LEN} + {SH_LEN} + {}", mldsa::SIG_LEN);
    }
}
