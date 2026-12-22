//! TLS client (rustls + Mozilla roots) for `https://` RPC and `wss://` P2P peers.
//! NOTE: transport TLS is CLASSICAL (ECDHE / RSA / ECDSA certificates provided by hosting platforms).
//! Veylon's own authentication on top (ML-DSA-65 node identity in the P2P hello, ML-DSA-65 on
//! every block/vote/tx) is post-quantum; confidentiality of the transport is not.
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};

pub type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

pub fn connect(host: &str, tcp: TcpStream) -> Result<TlsStream, String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| format!("tls name {host}: {e}"))?;
    let conn = rustls::ClientConnection::new(config(), name).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).map_err(|e| format!("tls handshake {host}: {e}"))?;
    }
    Ok(s)
}
