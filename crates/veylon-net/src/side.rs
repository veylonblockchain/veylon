//! A second chain behind the same port: `/testnet/...` is passed to the companion node on this
//! computer, so one address of a node serves both public chains. The companion never sees such a
//! caller as its owner: the request always arrives with `x-forwarded-for` set by this node.
use crate::{limits, render_response, Request, Response};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::RwLock;
use std::time::Duration;

pub const PREFIX: &str = "/testnet";

static TARGET: RwLock<Option<SocketAddr>> = RwLock::new(None);

/// Where the companion listens (loopback only), or None when there is no companion.
pub fn set_target(target: Option<SocketAddr>) {
    *TARGET.write().unwrap() = target.filter(|t| t.ip().is_loopback());
}

pub(crate) fn wanted(req: &Request) -> bool {
    req.path.starts_with("/testnet/")
}

/// Headers that name the caller. The caller's own claims are dropped and replaced.
const DROPPED: [&str; 7] = [":path", "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "content-length", "connection", "transfer-encoding"];

/// The request as the companion gets it. None when the path may not pass through this listener.
fn rewrite(req: &Request, full: bool, upgrade: bool) -> Option<Vec<u8>> {
    let rest = req.headers.get(":path")?.strip_prefix(PREFIX)?;
    // the public peer port carries the peer protocol only, for both chains
    if !rest.starts_with('/') || !(full || rest.starts_with("/p2p/")) {
        return None;
    }
    let mut head = format!("{} {rest} HTTP/1.1\r\n", req.method);
    for (k, v) in req.headers.iter().filter(|(k, _)| !DROPPED.contains(&k.as_str())) {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "x-forwarded-for: {}\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n",
        req.client_ip(),
        req.body.len(),
        if upgrade { "Upgrade" } else { "close" }
    ));
    let mut out = head.into_bytes();
    out.extend_from_slice(&req.body);
    Some(out)
}

/// Pass one request (or one WebSocket, both ways) to the companion.
pub(crate) fn forward(mut client: TcpStream, req: &Request, full: bool, cors: bool) {
    let refuse = |mut c: TcpStream, status, why| {
        let _ = c.write_all(&render_response(&Response::error(status, why), cors));
    };
    if !limits::allow(req.peer.ip(), req.forwarded()) {
        return refuse(client, 429, "too many requests; slow down");
    }
    let upgrade = req.headers.get("upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    let target = *TARGET.read().unwrap();
    let (Some(target), Some(bytes)) = (target, rewrite(req, full, upgrade)) else {
        return refuse(client, 404, "no test network on this address");
    };
    let Ok(mut node) = TcpStream::connect_timeout(&target, Duration::from_secs(3)) else {
        return refuse(client, 503, "the test network node is starting");
    };
    // both sides of a live peer socket ping every few seconds, so silence this long means it is gone
    for s in [&client, &node] {
        let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
        let _ = s.set_nodelay(true);
    }
    if node.write_all(&bytes).is_err() {
        return refuse(client, 503, "the test network node is starting");
    }
    if !upgrade {
        let _ = std::io::copy(&mut (&mut node).take(crate::MAX_RESPONSE as u64), &mut client);
        return;
    }
    let (Ok(mut from_client), Ok(mut to_node)) = (client.try_clone(), node.try_clone()) else { return };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_node);
        let _ = to_node.shutdown(Shutdown::Both);
    });
    let _ = std::io::copy(&mut node, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, headers: &[(&str, &str)]) -> Request {
        let mut h: std::collections::HashMap<String, String> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        h.insert(":path".into(), path.into());
        Request { method: "GET".into(), path: path.into(), query: Default::default(), headers: h, body: vec![], peer: "127.0.0.1:5000".parse().unwrap(), conn_id: None }
    }

    #[test]
    fn a_forwarded_caller_is_always_named_and_cannot_pick_the_name() {
        // a caller on this computer is still named, so the companion does not treat it as its owner
        let out = String::from_utf8(rewrite(&req("/testnet/api/status?x=1", &[]), true, false).unwrap()).unwrap();
        assert!(out.starts_with("GET /api/status?x=1 HTTP/1.1\r\n"));
        assert!(out.contains("x-forwarded-for: 127.0.0.1\r\n"));
        let forged = [("cf-connecting-ip", "203.0.113.9"), ("x-forwarded-for", "10.0.0.1"), ("x-real-ip", "10.0.0.2")];
        let out = String::from_utf8(rewrite(&req("/testnet/p2p/ws", &forged), false, true).unwrap()).unwrap();
        assert_eq!(out.matches("x-forwarded-for").count(), 1);
        assert!(!out.contains("x-real-ip") && !out.contains("cf-connecting-ip") && !out.contains("10.0.0.1"));
    }

    #[test]
    fn the_peer_port_passes_only_the_peer_protocol() {
        for p in ["/testnet/api/status", "/testnet/rpc", "/testnet/"] {
            assert!(rewrite(&req(p, &[]), false, false).is_none(), "{p}");
        }
        assert!(rewrite(&req("/testnet/p2p/status", &[]), false, false).is_some());
        assert!(rewrite(&req("/testnetx/p2p/status", &[]), true, false).is_none());
    }
}
