//! Minimal HTTP/1.1 server and client over std TCP (no async runtime).
//! Used for both the P2P port (node <-> node gossip/sync) and the RPC port (wallets,
//! explorer). PROTOTYPE: no TLS, no authentication, no persistent connections.
//! TODO(M2): replace P2P transport with libp2p (Noise/QUIC, peer scoring, Kademlia).
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub mod limits;
pub mod pq;
pub mod pqws;
pub mod proxy;
pub mod punch;
pub mod side;
mod tls;
pub mod wire;
pub mod ws;

pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// Larger HTTP body ceiling reserved strictly for encrypted VeilOS holographic blob uploads (25 MiB decoded + base64/JSON overhead).
pub const MAX_VEILOS_BLOB_BODY: usize = 36 * 1024 * 1024;
/// Upper bound on a response read from another node, so a hostile peer cannot exhaust memory.
pub const MAX_RESPONSE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub peer: SocketAddr,
    /// Set when the request arrived over a WebSocket P2P connection.
    pub conn_id: Option<u64>,
}

impl Request {
    /// Client IP, honouring a tunnel/proxy header when present.
    /// The client a reverse proxy names, if any. The last X-Forwarded-For entry is the one our own
    /// proxy added; earlier ones are only the client's claim.
    pub fn forwarded(&self) -> Option<&str> {
        let header = |k: &str| self.headers.get(k).map(|s| s.rsplit(',').next().unwrap_or("").trim());
        let tunnel = if self.peer.ip().is_loopback() { header("cf-connecting-ip") } else { None };
        tunnel.or_else(|| header("x-real-ip")).or_else(|| header("x-forwarded-for"))
    }
    /// Who is asking. Proxy headers count only when the socket itself is not a public address.
    pub fn client_ip(&self) -> String {
        limits::source(self.peer.ip(), self.forwarded()).unwrap_or_else(|| self.peer.ip().to_string())
    }
    pub fn q(&self, k: &str) -> Option<&str> {
        self.query.get(k).map(|s| s.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    /// extra header lines (name, value)
    pub headers: Vec<(&'static str, String)>,
}

impl Response {
    pub fn json<T: serde::Serialize>(v: &T) -> Response {
        Response { status: 200, content_type: "application/json".into(), body: serde_json::to_vec(v).unwrap_or_default(), headers: vec![] }
    }
    pub fn error(status: u16, msg: &str) -> Response {
        Response { status, content_type: "application/json".into(), body: serde_json::to_vec(&serde_json::json!({"error": msg})).unwrap(), headers: vec![] }
    }
    pub fn bytes(status: u16, ct: &str, body: Vec<u8>) -> Response {
        Response { status, content_type: ct.into(), body, headers: vec![] }
    }
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.push((name, value.into()));
        self
    }
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        204 => "No Content",
        402 => "Payment Required",
        301 => "Moved Permanently",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

pub(crate) fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub(crate) fn read_request<R: Read>(stream: R, peer: SocketAddr) -> Option<Request> {
    let mut r = BufReader::new(stream.take(limits::MAX_HEADER_BYTES));
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let max_body = if target.starts_with("/api/veilos/blob") { MAX_VEILOS_BLOB_BODY } else { MAX_BODY };
    if len > max_body {
        return None;
    }
    // the header budget is spent; allow exactly the body that was announced
    let buffered = r.buffer().len();
    r.get_mut().set_limit(len.saturating_sub(buffered) as u64);
    let mut body = Vec::with_capacity(len.min(64 * 1024));
    (&mut r).take(len as u64).read_to_end(&mut body).ok()?;
    if body.len() != len {
        return None;
    }
    // the target as sent; a header line can never make a name that starts with ':'
    headers.insert(":path".into(), target.clone());
    let (path, qs) = target.split_once('?').unwrap_or((&target, ""));
    let query = qs
        .split('&')
        .filter(|x| !x.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (url_decode(k), url_decode(v))
        })
        .collect();
    Some(Request { method, path: url_decode(path), query, headers, body, peer, conn_id: None })
}

pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// Peek at the first bytes of an inbound connection: VEYPQ/1 magic => PQ transport.
fn is_pq_conn(s: &TcpStream) -> bool {
    let mut m = [0u8; 8];
    for _ in 0..200 {
        match s.peek(&mut m) {
            Ok(0) | Err(_) => return false,
            Ok(n) if n >= 8 => return &m == pq::MAGIC,
            Ok(n) => {
                if m[..n] != pq::MAGIC[..n] {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    false
}

pub(crate) fn render_response(resp: &Response, cors: bool) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    if cors {
        head.push_str("Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\n");
    }
    for (name, value) in &resp.headers {
        // a value can never start a second header line
        let repeated = cors && name.eq_ignore_ascii_case("Access-Control-Allow-Origin");
        if !repeated && !value.contains(['\r', '\n']) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&resp.body);
    out
}

/// Serve forever on `addr` (spawns a thread per connection). `cors` adds permissive CORS.
/// Of a companion chain this listener passes the peer protocol only.
pub fn serve(addr: &str, cors: bool, handler: Handler) -> std::io::Result<std::thread::JoinHandle<()>> {
    listen(addr, cors, handler, false)
}

/// Like `serve`, for the node's full API port: a companion chain is reachable in full under `/testnet`.
pub fn serve_full(addr: &str, cors: bool, handler: Handler) -> std::io::Result<std::thread::JoinHandle<()>> {
    listen(addr, cors, handler, true)
}

fn listen(addr: &str, cors: bool, handler: Handler, full: bool) -> std::io::Result<std::thread::JoinHandle<()>> {
    let listener = TcpListener::bind(addr)?;
    // every transport (HTTP, WebSocket, PQ) passes its requests through one rate limit
    let inner = handler;
    let handler: Handler = Arc::new(move |req: Request| {
        if !limits::allow(req.peer.ip(), req.forwarded()) {
            return Response::error(429, "too many requests; slow down");
        }
        inner(req)
    });
    Ok(std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let Ok(from) = s.peer_addr() else { continue };
            // refused connections are closed at once and never get a thread
            let Some(slot) = limits::admit(from.ip()) else { continue };
            let h = handler.clone();
            let _ = std::thread::Builder::new()
                .name("veylon-conn".into())
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                let _slot = slot;
                let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
                let peer = match s.peer_addr() {
                    Ok(p) => p,
                    Err(_) => return,
                };
                if is_pq_conn(&s) {
                    pq::serve_conn(s, peer, h, cors);
                    return;
                }
                let Some(req) = read_request(limits::Deadline::new(&s), peer) else { return };
                if side::wanted(&req) && req.method != "OPTIONS" {
                    side::forward(s, &req, full, cors);
                    return;
                }
                if req.headers.get("upgrade").map(|u| u.eq_ignore_ascii_case("websocket")).unwrap_or(false) {
                    if let Some(key) = req.headers.get("sec-websocket-key") {
                        ws::accept(s, key, peer, h, &req.headers);
                        return;
                    }
                }
                let resp = if req.method == "OPTIONS" {
                    Response::bytes(204, "text/plain", vec![])
                } else {
                    h(req)
                };
                let mut s = s;
                let _ = s.write_all(&render_response(&resp, cors));
                let _ = s.flush();
            });
        }
    }))
}

/// Called with (node id, address of the relaying peer) after a request went through a relay, so the
/// node layer may try to replace the relay with a direct connection (hole punching).
pub type PunchHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
static PUNCH_HOOK: std::sync::OnceLock<PunchHook> = std::sync::OnceLock::new();
pub fn set_punch_hook(h: PunchHook) {
    let _ = PUNCH_HOOK.set(h);
}

/// Path prefix of a relayed request: `/p2p/relay/<node id>/p2p/...`.
pub const RELAY_PREFIX: &str = "/p2p/relay/";

/// Blocking request to a node. `host` may be `relay://<node id>@<peer>`, `ip:port`, `tcp://ip:port`, `http://host[:port]`,
/// `https://host[:port]`, `ws://…`/`wss://…` (P2P WebSocket) or any address with a live P2P connection.
pub fn request(host: &str, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    // relay://<node id>@<peer>: ask the peer to pass the request to the node behind NAT
    if let Some(rest) = host.strip_prefix("relay://") {
        let (id, inner) = rest.split_once('@').ok_or("relay address without '@'")?;
        if inner.starts_with("relay://") || id.len() != 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{host}: bad relay address"));
        }
        if !path.starts_with("/p2p/") || path.starts_with("/p2p/relay/") {
            return Err(format!("{host}: a relay carries only peer requests"));
        }
        // a direct connection to that node (it dialed us, or hole punching made one) beats the relay
        if let Some(c) = ws::lookup(&format!("relay-id:{}", id.to_ascii_lowercase())) {
            if let Ok(r) = c.call(method, path, body, timeout) {
                return Ok(r);
            }
        }
        let r = request(inner, method, &format!("{RELAY_PREFIX}{id}{path}"), body, timeout);
        if r.is_ok() {
            if let Some(h) = PUNCH_HOOK.get() {
                h(&id.to_ascii_lowercase(), inner);
            }
        }
        return r;
    }
    if host.starts_with("pq://") {
        return pq::request(host, method, path, body, timeout);
    }
    if ws::lookup(host).is_some() || host.starts_with("ws://") || host.starts_with("wss://") || host.starts_with("nat://") {
        return ws::request(host, method, path, body, timeout);
    }
    // a web address may carry a base path (a node's test network lives under /testnet)
    let (secure, h, prefix) = web_target(host);
    let path = &format!("{prefix}{path}");
    if secure {
        let (name, port) = match h.rsplit_once(':') {
            Some((n, p)) if p.parse::<u16>().is_ok() => (n.to_string(), p.parse().unwrap()),
            _ => (h.to_string(), 443u16),
        };
        let tcp = proxy::connect(&name, port, timeout)?;
        tcp.set_read_timeout(Some(timeout)).ok();
        tcp.set_write_timeout(Some(timeout)).ok();
        let mut s = tls::connect(&name, tcp)?;
        return http_exchange(&mut s, &name, method, path, body);
    }
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) if p.parse::<u16>().is_ok() => (n, p.parse().unwrap()),
        _ => (h, 80u16),
    };
    let mut s = proxy::connect(name, port, timeout)?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    http_exchange(&mut s, h, method, path, body)
}

/// (uses TLS, "host:port", "/base") of a web address; the scheme is optional.
fn web_target(address: &str) -> (bool, &str, &str) {
    let secure = address.strip_prefix("https://");
    let bare = secure.or_else(|| address.strip_prefix("http://")).or_else(|| address.strip_prefix("tcp://")).unwrap_or(address);
    let (host, base) = split_base(bare);
    (secure.is_some(), host, base)
}

/// "host:port/base/" -> ("host:port", "/base")
fn split_base(address: &str) -> (&str, &str) {
    let t = address.trim_end_matches('/');
    t.find('/').map_or((t, ""), |i| t.split_at(i))
}

pub(crate) fn build_request(host: &str, method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
    let b = body.unwrap_or(&[]);
    let accept_enc = if method == "GET" { "Accept-Encoding: gzip, deflate\r\n" } else { "" };
    let mut out = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: veylon/0.1\r\n{accept_enc}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        b.len()
    )
    .into_bytes();
    out.extend_from_slice(b);
    out
}

pub(crate) fn parse_response(buf: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad http response")?;
    let head = String::from_utf8_lossy(&buf[..sep]).to_string();
    let status: u16 = head.split_whitespace().nth(1).and_then(|x| x.parse().ok()).ok_or("bad status")?;
    let mut body = buf[sep + 4..].to_vec();
    let head_lower = head.to_ascii_lowercase();
    if head_lower.contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    if head_lower.contains("content-encoding: gzip") {
        let dec = flate2::read::GzDecoder::new(&body[..]);
        let mut out = Vec::new();
        dec.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut out).map_err(|e| format!("gzip decode failed: {e}"))?;
        if out.len() > MAX_RESPONSE {
            return Err("decompressed response too large".into());
        }
        body = out;
    } else if head_lower.contains("content-encoding: deflate") {
        let dec = flate2::read::ZlibDecoder::new(&body[..]);
        let mut out = Vec::new();
        dec.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut out).map_err(|e| format!("deflate decode failed: {e}"))?;
        if out.len() > MAX_RESPONSE {
            return Err("decompressed response too large".into());
        }
        body = out;
    }
    Ok((status, body))
}

fn http_exchange<S: Read + Write>(s: &mut S, host: &str, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
    s.write_all(&build_request(host, method, path, body)).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut buf = vec![];
    let read = Read::by_ref(s).take(MAX_RESPONSE as u64 + 1).read_to_end(&mut buf);
    if buf.len() > MAX_RESPONSE {
        return Err("response too large".into());
    }
    if let Err(e) = read {
        if buf.is_empty() || e.kind() != std::io::ErrorKind::UnexpectedEof {
            return Err(e.to_string());
        }
    }
    parse_response(&buf)
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&b[..i]).split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
        if n == 0 || b.len() < i + 2 + n {
            break;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[(i + 4 + n).min(b.len())..];
    }
    out
}

/// A relay forwards the body as text, so only plain JSON may pass through one.
pub fn carries_bytes(host: &str) -> bool {
    !host.starts_with("relay://")
}

/// `path?wire=1`: ask for (or announce) the binary encoding.
pub fn wire_path(path: &str) -> String {
    format!("{path}{}wire=1", if path.contains('?') { '&' } else { '?' })
}

/// GET that asks for the binary encoding and returns the JSON text either way: a node that does not know
/// it ignores the question and answers JSON.
pub fn get_bytes(host: &str, path: &str, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let ask = if carries_bytes(host) { wire_path(path) } else { path.to_string() };
    let (st, body) = request(host, "GET", &ask, None, timeout)?;
    if wire::is_wire(&body) {
        let (json, _) = wire::decode(&body, MAX_RESPONSE, None).map_err(|e| e.to_string())?;
        return Ok((st, json));
    }
    Ok((st, body))
}

pub fn get_json<T: serde::de::DeserializeOwned>(host: &str, path: &str) -> Result<T, String> {
    let (st, body) = request(host, "GET", path, None, Duration::from_secs(10))?;
    if st != 200 {
        return Err(format!("HTTP {st}: {}", String::from_utf8_lossy(&body)));
    }
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

pub fn post_json<T: serde::de::DeserializeOwned>(host: &str, path: &str, body: &impl serde::Serialize) -> Result<T, String> {
    let b = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    // a node that checks a payment proof while it also mines can take longer than 10 s to answer
    let (st, rb) = request(host, "POST", path, Some(&b), Duration::from_secs(30))?;
    if st != 200 {
        let msg = serde_json::from_slice::<serde_json::Value>(&rb)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| String::from_utf8_lossy(&rb).to_string());
        return Err(format!("HTTP {st}: {msg}"));
    }
    serde_json::from_slice(&rb).map_err(|e| e.to_string())
}

#[cfg(test)]
mod base_tests {
    #[test]
    fn a_web_address_may_carry_a_base_path() {
        assert_eq!(super::split_base("host:8545"), ("host:8545", ""));
        assert_eq!(super::split_base("host/"), ("host", ""));
        assert_eq!(super::split_base("host/testnet/"), ("host", "/testnet"));
        assert_eq!(super::web_target("https://node.example"), (true, "node.example", ""));
        assert_eq!(super::web_target("https://node.example/testnet"), (true, "node.example", "/testnet"));
        assert_eq!(super::web_target("http://127.0.0.1:8545/"), (false, "127.0.0.1:8545", ""));
        assert_eq!(super::web_target("127.0.0.1:9545"), (false, "127.0.0.1:9545", ""));
    }

    #[test]
    fn wire_gzip_compression_and_plain_fallback() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        use std::sync::Arc;

        let payload = serde_json::json!({
            "chain": "veylon-mainnet",
            "blocks": (0..64u64).map(|i| serde_json::json!({
                "height": i,
                "hash": format!("{:064x}", i),
                "prev": format!("{:064x}", i.saturating_sub(1)),
                "notes": vec!["0000000000000000000000000000000000000000000000000000000000000000"; 4]
            })).collect::<Vec<_>>()
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw).unwrap();
        let gz = enc.finish().unwrap();
        println!("METRICS wire_gzip: raw={}B gz={}B savings={:.1}%", raw.len(), gz.len(), 100.0 * (1.0 - gz.len() as f64 / raw.len() as f64));
        assert!(gz.len() * 4 < raw.len(), "gzip should compress repetitive block JSON >75% (raw={} gz={})", raw.len(), gz.len());

        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let raw_c = raw.clone();
        let gz_c = gz.clone();
        let h: super::Handler = Arc::new(move |req: super::Request| {
            let ae = req.headers.get("accept-encoding").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if ae.contains("gzip") {
                super::Response::bytes(200, "application/json", gz_c.clone())
                    .with_header("Content-Encoding", "gzip")
                    .with_header("Vary", "Accept-Encoding")
            } else {
                super::Response::bytes(200, "application/json", raw_c.clone())
            }
        });
        super::serve(&format!("127.0.0.1:{port}"), false, h).unwrap();

        // v3 client sends Accept-Encoding: gzip and transparently decompresses
        let got: serde_json::Value = super::get_json(&format!("http://127.0.0.1:{port}"), "/p2p/pow/blocks").unwrap();
        assert_eq!(got, payload);

        // Legacy v2.8.6 client sends NO Accept-Encoding and gets plain JSON
        let mut tcp = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        tcp.write_all(b"GET /p2p/pow/blocks HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp_buf = Vec::new();
        std::io::Read::read_to_end(&mut tcp, &mut resp_buf).unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(!resp_str.to_ascii_lowercase().contains("content-encoding: gzip"));
        let (st, plain_body) = super::parse_response(&resp_buf).unwrap();
        assert_eq!(st, 200);
        assert_eq!(plain_body, raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn websocket_request_response_and_reverse_channel() {
        let port = free_port();
        let h: Handler = Arc::new(|r: Request| {
            if r.path == "/hello" {
                if let Some(cid) = r.conn_id {
                    ws::alias(cid, "nat://client-under-test");
                }
            }
            Response::json(&serde_json::json!({"path": r.path, "q": r.q("x"), "body": String::from_utf8_lossy(&r.body), "ws": r.conn_id.is_some()}))
        });
        serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        // the dialing side also answers requests that arrive over its outbound connection
        ws::set_outbound_handler(Arc::new(|r: Request| Response::json(&serde_json::json!({"reverse": r.path}))));
        std::thread::sleep(Duration::from_millis(100));
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        let (st, b) = request(&url, "POST", "/hello?x=1", Some(b"{\"a\":1}"), Duration::from_secs(5)).unwrap();
        assert_eq!(st, 200);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["path"], "/hello");
        assert_eq!(v["q"], "1");
        assert_eq!(v["ws"], true);
        assert_eq!(v["body"], "{\"a\":1}");
        // many concurrent requests multiplexed over one connection
        let hs: Vec<_> = (0..16)
            .map(|i| {
                let u = url.clone();
                std::thread::spawn(move || request(&u, "GET", &format!("/p{i}"), None, Duration::from_secs(5)).unwrap())
            })
            .collect();
        for (i, t) in hs.into_iter().enumerate() {
            let (_, b) = t.join().unwrap();
            assert!(String::from_utf8_lossy(&b).contains(&format!("/p{i}")));
        }
        // server -> client over the client's own connection (outbound-only / NAT peer)
        let (st, b) = request("nat://client-under-test", "GET", "/ping", None, Duration::from_secs(5)).unwrap();
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&b).contains("/ping"));
        // plain HTTP on the same port still works
        let (st, _) = request(&format!("127.0.0.1:{port}"), "GET", "/x", None, Duration::from_secs(5)).unwrap();
        assert_eq!(st, 200);
    }

    /// Hostile case: many requests on one link. A bounded number of handlers run at once, the rest
    /// wait their turn and are all answered.
    #[test]
    fn a_flood_on_one_link_runs_a_bounded_number_of_handlers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let port = free_port();
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (n2, p2) = (now.clone(), peak.clone());
        let h: Handler = Arc::new(move |_r: Request| {
            p2.fetch_max(n2.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            n2.fetch_sub(1, Ordering::SeqCst);
            Response::json(&serde_json::json!({}))
        });
        serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let url = format!("ws://127.0.0.1:{port}/p2p/ws");
        assert_eq!(request(&url, "GET", "/one", None, Duration::from_secs(5)).unwrap().0, 200);
        let calls: Vec<_> = (0..200)
            .map(|_| {
                let u = url.clone();
                std::thread::spawn(move || request(&u, "GET", "/slow", None, Duration::from_secs(20)).unwrap().0)
            })
            .collect();
        for t in calls {
            assert_eq!(t.join().unwrap(), 200);
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak > 1 && peak <= 32, "handlers at once: {peak}");
    }

    /// Hostile case: a stranger comes through a tunnel on this computer and speaks over WebSocket.
    /// Every frame must still say who they are, or the node takes them for its owner.
    #[test]
    fn websocket_frames_keep_the_tunnel_headers() {
        use tungstenite::client::IntoClientRequest;
        let port = free_port();
        let h: Handler = Arc::new(|r: Request| Response::json(&serde_json::json!({"ws": r.conn_id.is_some(), "cf": r.headers.get("cf-connecting-ip"), "host": r.headers.get("host")})));
        serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut up = format!("ws://127.0.0.1:{port}/p2p/ws").into_client_request().unwrap();
        up.headers_mut().insert("cf-connecting-ip", "203.0.113.7".parse().unwrap());
        let (mut ws, _) = tungstenite::client(up, std::net::TcpStream::connect(("127.0.0.1", port)).unwrap()).unwrap();
        ws.send(tungstenite::Message::text(r#"{"t":"q","i":1,"m":"POST","p":"/api/mining","s":0,"b":"{}"}"#)).unwrap();
        let reply = loop {
            if let tungstenite::Message::Text(t) = ws.read().unwrap() {
                break t;
            }
        };
        let frame: serde_json::Value = serde_json::from_str(reply.as_str()).unwrap();
        let v: serde_json::Value = serde_json::from_str(frame["b"].as_str().unwrap()).unwrap();
        assert_eq!(v["ws"], true);
        assert_eq!(v["cf"], "203.0.113.7");
        assert_eq!(v["host"], format!("127.0.0.1:{port}"));
    }

    /// Hostile case: a stranger reaches the companion chain through the node's own port. It must
    /// arrive named, over HTTP and on every WebSocket frame, or it would count as the owner.
    #[test]
    fn testnet_paths_reach_the_companion_and_stay_strangers() {
        let (front, peers, back) = (free_port(), free_port(), free_port());
        let echo: Handler = Arc::new(|r: Request| Response::json(&serde_json::json!({"path": r.path, "q": r.q("x"), "xff": r.headers.get("x-forwarded-for"), "cf": r.headers.get("cf-connecting-ip"), "ws": r.conn_id.is_some()})));
        let own: Handler = Arc::new(|_r: Request| Response::json(&serde_json::json!({"main": true})));
        serve(&format!("127.0.0.1:{back}"), false, echo).unwrap();
        serve_full(&format!("127.0.0.1:{front}"), false, own.clone()).unwrap();
        serve(&format!("127.0.0.1:{peers}"), false, own).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let json = |port: u16, path: &str| {
            let (st, b) = request(&format!("127.0.0.1:{port}"), "POST", path, Some(b"{}"), Duration::from_secs(5)).unwrap();
            (st, serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default())
        };
        // no companion: the path does not exist, and it never falls through to the main chain
        side::set_target(None);
        assert_eq!(json(front, "/testnet/api/status").0, 404);
        side::set_target(Some(format!("127.0.0.1:{back}").parse().unwrap()));
        let (st, v) = json(front, "/testnet/api/peers/add?x=1");
        assert_eq!((st, v["path"].as_str(), v["q"].as_str()), (200, Some("/api/peers/add"), Some("1")));
        assert_eq!(v["xff"], "127.0.0.1");
        assert_eq!(json(peers, "/testnet/api/peers/add").0, 404);
        assert_eq!(json(peers, "/testnet/p2p/status").1["path"], "/p2p/status");
        assert_eq!(json(front, "/api/status").1["main"], true);
        // WebSocket through the node's port, asked for by path as a peer does
        let url = format!("ws://127.0.0.1:{peers}/testnet/p2p/ws");
        let (st, b) = request(&url, "GET", "/p2p/hello", None, Duration::from_secs(5)).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((st, v["ws"].as_bool(), v["xff"].as_str()), (200, Some(true), Some("127.0.0.1")));
        side::set_target(None);
    }
}
