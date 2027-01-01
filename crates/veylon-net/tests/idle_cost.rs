//! How much processor time idle WebSocket connections cost. Run with --ignored --nocapture and
//! sample this process from outside while it sleeps.
use std::sync::Arc;
use std::time::Duration;
use veylon_net::{Handler, Request, Response};

#[test]
#[ignore]
fn idle_connections_cost() {
    let n: usize = std::env::var("IDLE_CONNS").ok().and_then(|x| x.parse().ok()).unwrap_or(400);
    let h: Handler = Arc::new(|r: Request| Response::json(&serde_json::json!({"path": r.path})));
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    veylon_net::serve(&format!("127.0.0.1:{port}"), false, h).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    for i in 0..n {
        let url = format!("ws://127.0.0.1:{port}/p2p/ws?c={i}");
        let (st, _) = veylon_net::request(&url, "GET", "/x", None, Duration::from_secs(10)).unwrap();
        assert_eq!(st, 200);
    }
    println!("IDLE pid={} connections={n}", std::process::id());
    std::thread::sleep(Duration::from_secs(40));
}
