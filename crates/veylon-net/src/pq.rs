//! T4a: post-quantum encrypted P2P transport, wire protocol "VEYPQ/1".
//!
//! Every primitive comes from a vetted crate already used by the workspace: ML-KEM-768 (FIPS 203,
//! `fips203`), ML-DSA-65 (FIPS 204, `fips204`), BLAKE3 (`blake3`) and ChaCha20-Poly1305 (RFC 8439,
//! `chacha20poly1305`). Nothing here is hand-rolled cryptography; this module only composes them.
//!
//! Handshake (3 fixed-length messages over a raw TCP stream):
//!
//! ```text
//! C -> S  ClientHello  = MAGIC(8) | version(1) | suite(1) | client_id_pk(1952) | eph_ek(1184) | nonce_c(32)
//! S -> C  ServerHello  = server_id_pk(1952) | kem_ct(1088) | nonce_s(32) | sig_s(3309)
//!         sig_s = ML-DSA-65(server identity, H("veylon.p2p.pq.server-auth.v1", CH, SH_body))
//! C -> S  ClientFinish = sig_c(3309)
//!         sig_c = ML-DSA-65(client identity, H("veylon.p2p.pq.client-auth.v1", CH, SH))
//! ```
//!
//! * `eph_ek` is a fresh ML-KEM-768 key per connection (forward secrecy: the long-term ML-DSA
//!   identity keys never encrypt anything, so their later compromise does not reveal past traffic).
//! * Both signatures cover the full transcript, so a tampered hello (swapped KEM key, ciphertext,
//!   nonce, version or identity) fails authentication.
//! * Session keys: `th = H(transcript)`, `k_c2s = BLAKE3-derive_key("veylon.p2p.pq.c2s.v1", ss | th)`,
//!   `k_s2c` likewise (independent key per direction).
//! * Records: `seq(u64 BE) | len(u32 BE) | ChaCha20-Poly1305(k_dir, nonce = dir | 0^3 | seq, aad = dir | seq | len)`.
//!   The receiver demands `seq == expected` (strictly monotonic from 0), so replayed, dropped or reordered
//!   records are rejected before decryption; any bit flip fails the Poly1305 tag.
//! * Peer pinning: `pq://<node_id>@host:port` makes the dialer reject any server whose ML-DSA-65 identity
//!   does not hash to `node_id` (same derivation as the signed P2P hello). Without a pin the link is
//!   still encrypted and the peer's identity is authenticated and reported (trust-on-first-use).
use crate::{Handler, Response};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use veylon_crypto::hash::{derive_key, hash, random32};
use veylon_crypto::{kem, mldsa};

pub const MAGIC: &[u8; 8] = b"VEYPQ/1\n";
pub const VERSION: u8 = 1;
/// Suite 1 = ML-KEM-768 + ML-DSA-65 + BLAKE3 + ChaCha20-Poly1305.
pub const SUITE: u8 = 1;
pub const CH_LEN: usize = 8 + 1 + 1 + mldsa::PK_LEN + kem::EK_LEN + 32;
pub const SH_BODY_LEN: usize = mldsa::PK_LEN + kem::CT_LEN + 32;
pub const SH_LEN: usize = SH_BODY_LEN + mldsa::SIG_LEN;
pub const CF_LEN: usize = mldsa::SIG_LEN;
pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
/// Largest plaintext in one record (one full HTTP message incl. an 8 MiB body).
pub const MAX_PLAINTEXT: usize = crate::MAX_BODY + 64 * 1024;
const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqError {
    Io(String),
    BadMagic,
    Version(u8),
    Suite(u8),
    BadKey,
    BadSignature,
    PeerMismatch { expected: String, got: String },
    Replay { expected: u64, got: u64 },
    TooLarge(usize),
    Decrypt,
}

impl std::fmt::Display for PqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PqError::Io(e) => write!(f, "pq transport i/o: {e}"),
            PqError::BadMagic => write!(f, "pq transport: not a VEYPQ/1 peer"),
            PqError::Version(v) => write!(f, "pq transport: unsupported protocol version {v}"),
            PqError::Suite(s) => write!(f, "pq transport: unsupported cipher suite {s}"),
            PqError::BadKey => write!(f, "pq transport: malformed ML-KEM-768 key or ciphertext"),
            PqError::BadSignature => write!(f, "pq transport: invalid ML-DSA-65 handshake signature"),
            PqError::PeerMismatch { expected, got } => write!(f, "pq transport: peer identity {got} does not match pinned {expected}"),
            PqError::Replay { expected, got } => write!(f, "pq transport: replayed or out-of-order record (expected seq {expected}, got {got})"),
            PqError::TooLarge(n) => write!(f, "pq transport: record of {n} bytes exceeds limit"),
            PqError::Decrypt => write!(f, "pq transport: record authentication failed (tampered ciphertext)"),
        }
    }
}

impl std::error::Error for PqError {}

fn io(e: std::io::Error) -> PqError {
    PqError::Io(e.to_string())
}

/// Node id of an ML-DSA-65 public key: same derivation as the signed P2P hello (16 hex chars).
pub fn node_id(pk: &[u8]) -> String {
    hex::encode(hash("veylon.nodeid.v0", &[pk]))[..16].to_string()
}

// ---------- process identity + counters ----------

static IDENTITY: RwLock<Option<Arc<mldsa::SigningKey>>> = RwLock::new(None);

/// Set this process's long-term ML-DSA-65 transport identity (the node identity seed).
pub fn set_identity_seed(seed: &[u8; 32]) {
    *IDENTITY.write().unwrap() = Some(Arc::new(mldsa::SigningKey::from_seed(seed)));
}

/// The transport identity; a random ephemeral one is created on first use if none was set
/// (wallets / CLI tools dialing a node).
pub fn identity() -> Arc<mldsa::SigningKey> {
    if let Some(k) = IDENTITY.read().unwrap().clone() {
        return k;
    }
    let mut w = IDENTITY.write().unwrap();
    w.get_or_insert_with(|| Arc::new(mldsa::SigningKey::generate())).clone()
}

static HS_OK: AtomicU64 = AtomicU64::new(0);
static HS_FAIL: AtomicU64 = AtomicU64::new(0);
static HS_US_TOTAL: AtomicU64 = AtomicU64::new(0);
static HS_US_LAST: AtomicU64 = AtomicU64::new(0);
static REC_SENT: AtomicU64 = AtomicU64::new(0);
static REC_RECV: AtomicU64 = AtomicU64::new(0);
static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
static BYTES_RECV: AtomicU64 = AtomicU64::new(0);
static REC_REJECTED: AtomicU64 = AtomicU64::new(0);

fn note_handshake(r: &Result<Session, PqError>, t0: Instant) {
    match r {
        Ok(_) => {
            let us = t0.elapsed().as_micros() as u64;
            HS_OK.fetch_add(1, Ordering::Relaxed);
            HS_US_TOTAL.fetch_add(us, Ordering::Relaxed);
            HS_US_LAST.store(us, Ordering::Relaxed);
        }
        Err(_) => {
            HS_FAIL.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Transport counters for /api/network and the explorer.
pub fn stats() -> serde_json::Value {
    let ok = HS_OK.load(Ordering::Relaxed);
    let total = HS_US_TOTAL.load(Ordering::Relaxed);
    serde_json::json!({
        "protocol": "VEYPQ/1",
        "suite": "ML-KEM-768 + ML-DSA-65 + BLAKE3 + ChaCha20-Poly1305",
        "handshakes_ok": ok,
        "handshakes_failed": HS_FAIL.load(Ordering::Relaxed),
        "handshake_avg_ms": if ok > 0 { (total as f64 / ok as f64) / 1000.0 } else { 0.0 },
        "handshake_last_ms": HS_US_LAST.load(Ordering::Relaxed) as f64 / 1000.0,
        "records_sent": REC_SENT.load(Ordering::Relaxed),
        "records_received": REC_RECV.load(Ordering::Relaxed),
        "records_rejected": REC_REJECTED.load(Ordering::Relaxed),
        "bytes_sent": BYTES_SENT.load(Ordering::Relaxed),
        "bytes_received": BYTES_RECV.load(Ordering::Relaxed),
        "identity": node_id(identity().public_key()),
    })
}

// ---------- session ----------

/// An established, authenticated, encrypted channel (one per TCP connection).
pub struct Session {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    send_dir: u8,
    recv_dir: u8,
    send_seq: u64,
    recv_seq: u64,
    /// Authenticated ML-DSA-65 public key of the remote side.
    pub peer_pk: Vec<u8>,
    /// `node_id(peer_pk)`.
    pub peer_id: String,
    /// Wall time of the handshake on this side, microseconds.
    pub handshake_us: u64,
}

fn nonce(dir: u8, seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

fn aad(dir: u8, seq: u64, len: u32) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[0] = dir;
    a[1..9].copy_from_slice(&seq.to_be_bytes());
    a[9..].copy_from_slice(&len.to_be_bytes());
    a
}

impl Session {
    fn new(ss: &[u8; 32], th: &[u8; 32], is_client: bool, peer_pk: Vec<u8>, handshake_us: u64) -> Session {
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(ss);
        ikm[32..].copy_from_slice(th);
        let c2s = derive_key("veylon.p2p.pq.c2s.v1", &ikm);
        let s2c = derive_key("veylon.p2p.pq.s2c.v1", &ikm);
        let (sk, rk, sd, rd) = if is_client { (c2s, s2c, DIR_C2S, DIR_S2C) } else { (s2c, c2s, DIR_S2C, DIR_C2S) };
        Session {
            send: ChaCha20Poly1305::new(Key::from_slice(&sk)),
            recv: ChaCha20Poly1305::new(Key::from_slice(&rk)),
            send_dir: sd,
            recv_dir: rd,
            send_seq: 0,
            recv_seq: 0,
            peer_id: node_id(&peer_pk),
            peer_pk,
            handshake_us,
        }
    }

    /// Encrypt one record (header + ciphertext). Sequence numbers never repeat for a key.
    pub fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>, PqError> {
        if pt.len() > MAX_PLAINTEXT {
            return Err(PqError::TooLarge(pt.len()));
        }
        let seq = self.send_seq;
        if seq == u64::MAX {
            return Err(PqError::Io("sequence space exhausted; reconnect".into()));
        }
        let len = (pt.len() + TAG_LEN) as u32;
        let ct = self
            .send
            .encrypt(Nonce::from_slice(&nonce(self.send_dir, seq)), Payload { msg: pt, aad: &aad(self.send_dir, seq, len) })
            .map_err(|_| PqError::Io("encryption failed".into()))?;
        self.send_seq += 1;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Authenticate and decrypt one record. Rejects replayed / reordered sequence numbers and any
    /// modification of header or ciphertext. After an error the session must be dropped.
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, PqError> {
        let r = self.open_inner(record);
        if r.is_err() {
            REC_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    fn open_inner(&mut self, record: &[u8]) -> Result<Vec<u8>, PqError> {
        if record.len() < HEADER_LEN + TAG_LEN {
            return Err(PqError::Decrypt);
        }
        let seq = u64::from_be_bytes(record[..8].try_into().unwrap());
        let len = u32::from_be_bytes(record[8..12].try_into().unwrap());
        if seq != self.recv_seq {
            return Err(PqError::Replay { expected: self.recv_seq, got: seq });
        }
        if len as usize != record.len() - HEADER_LEN {
            return Err(PqError::Decrypt);
        }
        let pt = self
            .recv
            .decrypt(Nonce::from_slice(&nonce(self.recv_dir, seq)), Payload { msg: &record[HEADER_LEN..], aad: &aad(self.recv_dir, seq, len) })
            .map_err(|_| PqError::Decrypt)?;
        self.recv_seq += 1;
        Ok(pt)
    }

    pub fn send<W: Write>(&mut self, w: &mut W, pt: &[u8]) -> Result<(), PqError> {
        let rec = self.seal(pt)?;
        w.write_all(&rec).map_err(io)?;
        w.flush().map_err(io)?;
        REC_SENT.fetch_add(1, Ordering::Relaxed);
        BYTES_SENT.fetch_add(rec.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    pub fn recv<R: Read>(&mut self, r: &mut R) -> Result<Vec<u8>, PqError> {
        let mut head = [0u8; HEADER_LEN];
        r.read_exact(&mut head).map_err(io)?;
        let len = u32::from_be_bytes(head[8..12].try_into().unwrap()) as usize;
        if len > MAX_PLAINTEXT + TAG_LEN {
            REC_REJECTED.fetch_add(1, Ordering::Relaxed);
            return Err(PqError::TooLarge(len));
        }
        let mut rec = vec![0u8; HEADER_LEN + len];
        rec[..HEADER_LEN].copy_from_slice(&head);
        r.read_exact(&mut rec[HEADER_LEN..]).map_err(io)?;
        let pt = self.open(&rec)?;
        REC_RECV.fetch_add(1, Ordering::Relaxed);
        BYTES_RECV.fetch_add(rec.len() as u64, Ordering::Relaxed);
        Ok(pt)
    }
}

// ---------- handshake ----------

fn server_auth_msg(ch: &[u8], sh_body: &[u8]) -> [u8; 32] {
    hash("veylon.p2p.pq.server-auth.v1", &[ch, sh_body])
}
fn client_auth_msg(ch: &[u8], sh: &[u8]) -> [u8; 32] {
    hash("veylon.p2p.pq.client-auth.v1", &[ch, sh])
}
fn transcript_hash(ch: &[u8], sh: &[u8], cf: &[u8]) -> [u8; 32] {
    hash("veylon.p2p.pq.transcript.v1", &[ch, sh, cf])
}

/// Dialer side. `expect`: optional pinned node id of the server.
pub fn client_handshake_with<S: Read + Write>(s: &mut S, id: &mldsa::SigningKey, expect: Option<&str>) -> Result<Session, PqError> {
    let t0 = Instant::now();
    let r = (|| {
        let eph = kem::KemKeypair::from_seed(random32(), random32());
        let mut ch = Vec::with_capacity(CH_LEN);
        ch.extend_from_slice(MAGIC);
        ch.push(VERSION);
        ch.push(SUITE);
        ch.extend_from_slice(id.public_key());
        ch.extend_from_slice(&eph.ek);
        ch.extend_from_slice(&random32());
        debug_assert_eq!(ch.len(), CH_LEN);
        s.write_all(&ch).map_err(io)?;
        s.flush().map_err(io)?;
        let mut sh = vec![0u8; SH_LEN];
        s.read_exact(&mut sh).map_err(io)?;
        let (body, sig_s) = sh.split_at(SH_BODY_LEN);
        let spk = &body[..mldsa::PK_LEN];
        let ct = &body[mldsa::PK_LEN..mldsa::PK_LEN + kem::CT_LEN];
        if !mldsa::verify(spk, &server_auth_msg(&ch, body), sig_s) {
            return Err(PqError::BadSignature);
        }
        if let Some(want) = expect {
            let got = node_id(spk);
            if !got.eq_ignore_ascii_case(want) {
                return Err(PqError::PeerMismatch { expected: want.to_string(), got });
            }
        }
        let ss = eph.decaps(ct).ok_or(PqError::BadKey)?;
        let cf = id.sign(&client_auth_msg(&ch, &sh));
        s.write_all(&cf).map_err(io)?;
        s.flush().map_err(io)?;
        let th = transcript_hash(&ch, &sh, &cf);
        Ok(Session::new(&ss, &th, true, spk.to_vec(), t0.elapsed().as_micros() as u64))
    })();
    note_handshake(&r, t0);
    r
}

/// Listener side.
pub fn server_handshake_with<S: Read + Write>(s: &mut S, id: &mldsa::SigningKey) -> Result<Session, PqError> {
    let t0 = Instant::now();
    let r = (|| {
        let mut ch = vec![0u8; CH_LEN];
        s.read_exact(&mut ch[..8]).map_err(io)?;
        if &ch[..8] != MAGIC {
            return Err(PqError::BadMagic);
        }
        s.read_exact(&mut ch[8..10]).map_err(io)?;
        if ch[8] != VERSION {
            return Err(PqError::Version(ch[8]));
        }
        if ch[9] != SUITE {
            return Err(PqError::Suite(ch[9]));
        }
        s.read_exact(&mut ch[10..]).map_err(io)?;
        let cpk = ch[10..10 + mldsa::PK_LEN].to_vec();
        let ek = &ch[10 + mldsa::PK_LEN..10 + mldsa::PK_LEN + kem::EK_LEN];
        let (ss, ct) = kem::encaps(ek).ok_or(PqError::BadKey)?;
        let mut sh = Vec::with_capacity(SH_LEN);
        sh.extend_from_slice(id.public_key());
        sh.extend_from_slice(&ct);
        sh.extend_from_slice(&random32());
        let sig = id.sign(&server_auth_msg(&ch, &sh));
        sh.extend_from_slice(&sig);
        debug_assert_eq!(sh.len(), SH_LEN);
        s.write_all(&sh).map_err(io)?;
        s.flush().map_err(io)?;
        let mut cf = vec![0u8; CF_LEN];
        s.read_exact(&mut cf).map_err(io)?;
        if !mldsa::verify(&cpk, &client_auth_msg(&ch, &sh), &cf) {
            return Err(PqError::BadSignature);
        }
        let th = transcript_hash(&ch, &sh, &cf);
        Ok(Session::new(&ss, &th, false, cpk, t0.elapsed().as_micros() as u64))
    })();
    note_handshake(&r, t0);
    r
}

pub fn client_handshake<S: Read + Write>(s: &mut S, expect: Option<&str>) -> Result<Session, PqError> {
    client_handshake_with(s, &identity(), expect)
}

pub fn server_handshake<S: Read + Write>(s: &mut S) -> Result<Session, PqError> {
    server_handshake_with(s, &identity())
}

// ---------- integration with the HTTP-style P2P API ----------

/// Parse `pq://[node_id@]host:port[/...]`.
pub fn parse_url(url: &str) -> Result<(Option<String>, String), String> {
    let rest = url.strip_prefix("pq://").ok_or("not a pq:// address")?;
    let rest = rest.split('/').next().unwrap_or(rest);
    let (pin, hostport) = match rest.split_once('@') {
        Some((p, h)) => {
            if p.len() != 16 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("{url}: node id pin must be 16 hex chars"));
            }
            (Some(p.to_ascii_lowercase()), h)
        }
        None => (None, rest),
    };
    if hostport.is_empty() || !hostport.contains(':') {
        return Err(format!("{url}: expected pq://host:port"));
    }
    Ok((pin, hostport.to_string()))
}

/// One request/response over a fresh PQ-encrypted connection.
pub fn request(url: &str, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let (pin, hostport) = parse_url(url)?;
    let (name, port) = hostport.rsplit_once(':').ok_or_else(|| format!("{hostport}: no port"))?;
    let mut s = crate::proxy::connect(name, port.parse().map_err(|_| format!("{hostport}: bad port"))?, timeout)?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    s.set_nodelay(true).ok();
    let mut sess = client_handshake(&mut s, pin.as_deref()).map_err(|e| format!("{hostport}: {e}"))?;
    sess.send(&mut s, &crate::build_request(&hostport, method, path, body)).map_err(|e| e.to_string())?;
    let resp = sess.recv(&mut s).map_err(|e| e.to_string())?;
    crate::parse_response(&resp)
}

/// Serve one inbound PQ connection (called by `serve` after it sees the VEYPQ/1 magic):
/// handshake, then answer encrypted HTTP requests until the peer closes or misbehaves.
pub(crate) fn serve_conn(mut s: TcpStream, peer: SocketAddr, h: Handler, cors: bool) {
    s.set_nodelay(true).ok();
    let mut sess = match server_handshake(&mut s) {
        Ok(x) => x,
        Err(_) => return,
    };
    loop {
        let Ok(pt) = sess.recv(&mut s) else { return };
        let Some(req) = crate::read_request(&pt[..], peer) else { return };
        let resp: Response = if req.method == "OPTIONS" { Response::bytes(204, "text/plain", vec![]) } else { h(req) };
        if sess.send(&mut s, &crate::render_response(&resp, cors)).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn keys(a: u8) -> mldsa::SigningKey {
        mldsa::SigningKey::from_seed(&[a; 32])
    }

    /// Run a handshake over loopback TCP; returns (client session, server session, client stream, server stream).
    fn pair() -> (Session, Session, TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let sess = server_handshake_with(&mut s, &keys(2)).unwrap();
            (sess, s)
        });
        let mut c = TcpStream::connect(a).unwrap();
        let cs = client_handshake_with(&mut c, &keys(1), Some(&node_id(keys(2).public_key()))).unwrap();
        let (ss, s) = srv.join().unwrap();
        (cs, ss, c, s)
    }

    #[test]
    fn pq_handshake_and_bidirectional_encrypted_exchange() {
        let (mut cs, mut ss, mut c, mut s) = pair();
        assert_eq!(cs.peer_id, node_id(keys(2).public_key()));
        assert_eq!(ss.peer_id, node_id(keys(1).public_key()));
        for i in 0..50u32 {
            let m = format!("block-{i}").repeat(1 + i as usize * 10);
            cs.send(&mut c, m.as_bytes()).unwrap();
            assert_eq!(ss.recv(&mut s).unwrap(), m.as_bytes());
            let r = format!("ack-{i}");
            ss.send(&mut s, r.as_bytes()).unwrap();
            assert_eq!(cs.recv(&mut c).unwrap(), r.as_bytes());
        }
        // 1 MiB record round trip
        let big = vec![0xABu8; 1 << 20];
        cs.send(&mut c, &big).unwrap();
        assert_eq!(ss.recv(&mut s).unwrap(), big);
        // ciphertext on the wire is not the plaintext
        let rec = cs.seal(b"secret-tx-payload").unwrap();
        assert!(!rec.windows(17).any(|w| w == b"secret-tx-payload"));
    }

    #[test]
    fn pq_rejects_tampered_ciphertext() {
        let (mut cs, mut ss, _c, _s) = pair();
        let rec = cs.seal(b"hello veylon").unwrap();
        for i in [HEADER_LEN, HEADER_LEN + 5, rec.len() - 1] {
            let mut bad = rec.clone();
            bad[i] ^= 0x01;
            assert_eq!(ss.open(&bad), Err(PqError::Decrypt), "flip at {i}");
        }
        // tampered length field
        let mut bad = rec.clone();
        bad[11] ^= 0x01;
        assert_eq!(ss.open(&bad), Err(PqError::Decrypt));
        // truncated
        assert_eq!(ss.open(&rec[..rec.len() - 1]), Err(PqError::Decrypt));
        // the untouched record still opens (failures did not advance state)
        assert_eq!(ss.open(&rec).unwrap(), b"hello veylon");
        // a record sealed for the other direction does not open
        let back = ss.seal(b"x").unwrap();
        assert_eq!(ss.open(&back), Err(PqError::Replay { expected: 1, got: 0 }));
        let mut cross = back.clone();
        cross[..8].copy_from_slice(&1u64.to_be_bytes());
        assert_eq!(ss.open(&cross), Err(PqError::Decrypt));
        let _ = &mut cs;
    }

    #[test]
    fn pq_rejects_replay_and_out_of_order() {
        let (mut cs, mut ss, _c, _s) = pair();
        let r0 = cs.seal(b"m0").unwrap();
        let r1 = cs.seal(b"m1").unwrap();
        let r2 = cs.seal(b"m2").unwrap();
        assert_eq!(ss.open(&r0).unwrap(), b"m0");
        assert_eq!(ss.open(&r0), Err(PqError::Replay { expected: 1, got: 0 }));
        assert_eq!(ss.open(&r2), Err(PqError::Replay { expected: 1, got: 2 }));
        // forging the sequence number of a later record to the expected one fails authentication
        let mut forged = r2.clone();
        forged[..8].copy_from_slice(&1u64.to_be_bytes());
        assert_eq!(ss.open(&forged), Err(PqError::Decrypt));
        assert_eq!(ss.open(&r1).unwrap(), b"m1");
        assert_eq!(ss.open(&r2).unwrap(), b"m2");
        assert_eq!(ss.open(&r1), Err(PqError::Replay { expected: 3, got: 1 }));
    }

    /// Server side that corrupts its ServerHello in a chosen way.
    fn evil_server(mode: u8) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut ch = vec![0u8; CH_LEN];
            s.read_exact(&mut ch).unwrap();
            let ek = &ch[10 + mldsa::PK_LEN..10 + mldsa::PK_LEN + kem::EK_LEN];
            let (_ss, ct) = kem::encaps(ek).unwrap();
            let real = keys(2);
            let forger = keys(9);
            let mut sh = vec![];
            sh.extend_from_slice(real.public_key());
            sh.extend_from_slice(&ct);
            sh.extend_from_slice(&[7u8; 32]);
            let sig = match mode {
                // signature by a different key while claiming the real identity
                0 => forger.sign(&server_auth_msg(&ch, &sh)),
                // valid signature, then the KEM ciphertext is swapped (MITM)
                1 => {
                    let sig = real.sign(&server_auth_msg(&ch, &sh));
                    let (_x, ct2) = kem::encaps(ek).unwrap();
                    sh[mldsa::PK_LEN..mldsa::PK_LEN + kem::CT_LEN].copy_from_slice(&ct2);
                    sig
                }
                // random garbage signature
                _ => vec![0x5Au8; mldsa::SIG_LEN],
            };
            sh.extend_from_slice(&sig);
            let _ = s.write_all(&sh);
            let mut sink = vec![];
            let _ = s.read_to_end(&mut sink);
        });
        (a, t)
    }

    #[test]
    fn pq_rejects_forged_server_signature() {
        for mode in 0..3u8 {
            let (a, t) = evil_server(mode);
            let mut c = TcpStream::connect(a).unwrap();
            let r = client_handshake_with(&mut c, &keys(1), None);
            assert!(matches!(r, Err(PqError::BadSignature)), "mode {mode}");
            drop(c);
            t.join().unwrap();
        }
    }

    #[test]
    fn pq_rejects_forged_client_signature_and_wrong_pin() {
        // client finishes with a signature by a key that does not match its advertised identity
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            server_handshake_with(&mut s, &keys(2)).err()
        });
        let mut c = TcpStream::connect(a).unwrap();
        let claimed = keys(1);
        let forger = keys(8);
        let eph = kem::KemKeypair::from_seed([3; 32], [4; 32]);
        let mut ch = vec![];
        ch.extend_from_slice(MAGIC);
        ch.push(VERSION);
        ch.push(SUITE);
        ch.extend_from_slice(claimed.public_key());
        ch.extend_from_slice(&eph.ek);
        ch.extend_from_slice(&[1u8; 32]);
        c.write_all(&ch).unwrap();
        let mut sh = vec![0u8; SH_LEN];
        c.read_exact(&mut sh).unwrap();
        c.write_all(&forger.sign(&client_auth_msg(&ch, &sh))).unwrap();
        assert_eq!(srv.join().unwrap(), Some(PqError::BadSignature));

        // pinned node id that does not match the server identity
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = server_handshake_with(&mut s, &keys(2));
        });
        let mut c = TcpStream::connect(a).unwrap();
        let r = client_handshake_with(&mut c, &keys(1), Some("0000000000000000"));
        assert!(matches!(r, Err(PqError::PeerMismatch { .. })));
        drop(c);
        srv.join().unwrap();

        // wrong magic / version are refused
        let mut v = std::io::Cursor::new(b"GET / HTTP/1.1\r\n\r\n".to_vec());
        assert_eq!(server_handshake_with(&mut v, &keys(2)).err(), Some(PqError::BadMagic));
        let mut bad = MAGIC.to_vec();
        bad.extend_from_slice(&[9, 1]);
        let mut v = std::io::Cursor::new(bad);
        assert_eq!(server_handshake_with(&mut v, &keys(2)).err(), Some(PqError::Version(9)));
    }

    #[test]
    fn pq_http_api_over_shared_port_and_latency() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let h: Handler = Arc::new(|r: crate::Request| Response::json(&serde_json::json!({"path": r.path, "len": r.body.len()})));
        crate::serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let url = format!("pq://127.0.0.1:{port}");
        let body = vec![b'x'; 200_000];
        let (st, b) = crate::request(&url, "POST", "/p2p/blocks?from=1", Some(&body), Duration::from_secs(10)).unwrap();
        assert_eq!(st, 200);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["path"], "/p2p/blocks");
        assert_eq!(v["len"], 200_000);
        // pinned to the server's real identity works; plain HTTP on the same port still works
        let pinned = format!("pq://{}@127.0.0.1:{port}", node_id(identity().public_key()));
        assert_eq!(crate::request(&pinned, "GET", "/x", None, Duration::from_secs(10)).unwrap().0, 200);
        assert_eq!(crate::request(&format!("127.0.0.1:{port}"), "GET", "/x", None, Duration::from_secs(10)).unwrap().0, 200);
        let bad_pin = format!("pq://0123456789abcdef@127.0.0.1:{port}");
        assert!(crate::request(&bad_pin, "GET", "/x", None, Duration::from_secs(10)).is_err());
        // latency: 20 full handshakes + request/response
        let n = 20;
        let t = Instant::now();
        for i in 0..n {
            let (st, _) = crate::request(&url, "GET", &format!("/p{i}"), None, Duration::from_secs(10)).unwrap();
            assert_eq!(st, 200);
        }
        let per = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
        let s = stats();
        println!("PQ_BENCH connect+handshake+request avg {per:.2} ms over {n}; handshake_avg_ms {:.2}; stats {s}", s["handshake_avg_ms"].as_f64().unwrap());
        assert!(per < 1000.0);
    }

    #[test]
    fn pq_url_parsing() {
        assert_eq!(parse_url("pq://1.2.3.4:9").unwrap(), (None, "1.2.3.4:9".into()));
        assert_eq!(parse_url("pq://ABCDEF0123456789@h:1/p2p").unwrap(), (Some("abcdef0123456789".into()), "h:1".into()));
        assert!(parse_url("pq://zz@h:1").is_err());
        assert!(parse_url("pq://host").is_err());
        assert!(parse_url("ws://h:1").is_err());
    }
}
