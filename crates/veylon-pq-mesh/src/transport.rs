//! Async bidirectional encrypted VEYPQ/2 framed transport over Tokio streams.

use crate::handshake::{
    ClientFinish, ClientHello, CookieManager, HandshakeOutcome, InitiatorHandshake,
    ResponderHandshake, ServerHello, ServerHelloRetry,
};
use crate::ratchet::{EncryptedFrame, KeyRatchet, RatchetConfig};
use crate::{unix_now_secs, MeshError, NodeIdentity, PeerId};
use serde::{de::DeserializeOwned, Serialize};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Maximum single wire frame length (16 MiB).
pub const MAX_WIRE_FRAME: usize = 16 * 1024 * 1024;

const TAG_CLIENT_HELLO: u8 = 0x01;
const TAG_HELLO_RETRY: u8 = 0x02;
const TAG_SERVER_HELLO: u8 = 0x03;
const TAG_CLIENT_FINISH: u8 = 0x04;
const TAG_APP_DATA: u8 = 0x05;

/// Authenticated, forward-secure bidirectional VEYPQ/2 session over any async stream.
pub struct PqSession<S> {
    stream: S,
    remote_peer_id: PeerId,
    transcript_hash: [u8; 32],
    ratchet: KeyRatchet,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PqSession<S> {
    /// Remote peer's authenticated 256-bit PeerID.
    pub fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// Handshake transcript hash binding both identities and ephemeral keys.
    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }

    /// Current outbound ratchet epoch.
    pub fn send_epoch(&self) -> u32 {
        self.ratchet.send_epoch()
    }

    /// Current inbound ratchet epoch.
    pub fn recv_epoch(&self) -> u32 {
        self.ratchet.recv_epoch()
    }

    /// Explicitly force an outbound key ratchet rotation.
    pub fn force_rotate_send(&mut self) {
        self.ratchet.force_rotate_send(unix_now_secs());
    }

    /// Encrypt and transmit an application payload frame.
    pub async fn send_frame(&mut self, plaintext: &[u8]) -> Result<(), MeshError> {
        if plaintext.len() > MAX_WIRE_FRAME {
            return Err(MeshError::FrameTooLarge(plaintext.len()));
        }
        let frame = self
            .ratchet
            .seal(unix_now_secs(), plaintext, &self.transcript_hash)?;
        write_msg(&mut self.stream, TAG_APP_DATA, &frame).await
    }

    /// Receive, authenticate, and decrypt an application payload frame.
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, MeshError> {
        let (tag, payload) = read_raw(&mut self.stream).await?;
        if tag != TAG_APP_DATA {
            return Err(MeshError::UnexpectedTag(tag));
        }
        let frame: EncryptedFrame = serde_json::from_slice(&payload)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        self.ratchet
            .open(unix_now_secs(), &frame, &self.transcript_hash)
    }

    fn from_outcome(stream: S, outcome: HandshakeOutcome) -> Self {
        Self {
            stream,
            remote_peer_id: outcome.remote_peer_id,
            transcript_hash: outcome.transcript_hash,
            ratchet: outcome.ratchet,
        }
    }
}

/// Async VEYPQ/2 server listener enforcing stateless anti-DoS retry cookies.
pub struct PqListener {
    listener: TcpListener,
    identity: NodeIdentity,
    genesis_hash: [u8; 32],
    cookies: CookieManager,
    ratchet_cfg: RatchetConfig,
    require_cookie: bool,
}

impl PqListener {
    /// Bind a new VEYPQ/2 listener on `addr`.
    pub async fn bind(
        addr: SocketAddr,
        identity: NodeIdentity,
        genesis_hash: [u8; 32],
        ratchet_cfg: RatchetConfig,
    ) -> Result<Self, MeshError> {
        let listener = TcpListener::bind(addr).await?;
        let cookies = CookieManager::generate(30)?;
        Ok(Self {
            listener,
            identity,
            genesis_hash,
            cookies,
            ratchet_cfg,
            require_cookie: true,
        })
    }

    /// Local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one incoming connection and run the full VEYPQ/2 server handshake.
    pub async fn accept(&self) -> Result<PqSession<TcpStream>, MeshError> {
        let (stream, peer_addr) = self.listener.accept().await?;
        let peer_tag = peer_addr.to_string();
        handshake_server_on_stream(
            stream,
            &self.identity,
            &self.genesis_hash,
            if self.require_cookie {
                Some(&self.cookies)
            } else {
                None
            },
            peer_tag.as_bytes(),
            self.ratchet_cfg,
        )
        .await
    }
}

/// Async VEYPQ/2 client dialer.
pub struct PqClient;

impl PqClient {
    /// Connect to a VEYPQ/2 listener, handling stateless retry cookies transparently.
    pub async fn connect(
        addr: SocketAddr,
        identity: &NodeIdentity,
        genesis_hash: [u8; 32],
        expected_peer: Option<PeerId>,
        ratchet_cfg: RatchetConfig,
    ) -> Result<PqSession<TcpStream>, MeshError> {
        let stream = TcpStream::connect(addr).await?;
        handshake_client_on_stream(stream, identity, genesis_hash, expected_peer, ratchet_cfg).await
    }
}

/// Run the VEYPQ/2 client handshake over any async bidirectional stream.
pub async fn handshake_client_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    identity: &NodeIdentity,
    genesis_hash: [u8; 32],
    expected_peer: Option<PeerId>,
    ratchet_cfg: RatchetConfig,
) -> Result<PqSession<S>, MeshError> {
    let (mut initiator, ch) = InitiatorHandshake::start(identity, genesis_hash, expected_peer)?;
    write_msg(&mut stream, TAG_CLIENT_HELLO, &ch).await?;

    let (tag, payload) = read_raw(&mut stream).await?;
    let sh: ServerHello = match tag {
        TAG_HELLO_RETRY => {
            let retry: ServerHelloRetry = serde_json::from_slice(&payload)
                .map_err(|e| MeshError::Serialization(e.to_string()))?;
            let ch_retry = initiator.apply_retry(&retry)?;
            write_msg(&mut stream, TAG_CLIENT_HELLO, &ch_retry).await?;
            let (tag2, payload2) = read_raw(&mut stream).await?;
            if tag2 != TAG_SERVER_HELLO {
                return Err(MeshError::UnexpectedTag(tag2));
            }
            serde_json::from_slice(&payload2)
                .map_err(|e| MeshError::Serialization(e.to_string()))?
        }
        TAG_SERVER_HELLO => {
            serde_json::from_slice(&payload).map_err(|e| MeshError::Serialization(e.to_string()))?
        }
        other => return Err(MeshError::UnexpectedTag(other)),
    };

    let (cf, outcome) = initiator.process_server_hello(&sh, ratchet_cfg, unix_now_secs())?;
    write_msg(&mut stream, TAG_CLIENT_FINISH, &cf).await?;
    Ok(PqSession::from_outcome(stream, outcome))
}

/// Run the VEYPQ/2 server handshake over any async bidirectional stream.
pub async fn handshake_server_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    identity: &NodeIdentity,
    expected_genesis: &[u8; 32],
    cookies: Option<&CookieManager>,
    peer_tag: &[u8],
    ratchet_cfg: RatchetConfig,
) -> Result<PqSession<S>, MeshError> {
    let mut ch: ClientHello = read_typed(&mut stream, TAG_CLIENT_HELLO).await?;

    if let Some(cookie_mgr) = cookies {
        if let Err(retry) =
            ResponderHandshake::check_cookie(cookie_mgr, peer_tag, &ch, unix_now_secs())
        {
            write_msg(&mut stream, TAG_HELLO_RETRY, &retry).await?;
            ch = read_typed(&mut stream, TAG_CLIENT_HELLO).await?;
            if ResponderHandshake::check_cookie(cookie_mgr, peer_tag, &ch, unix_now_secs()).is_err()
            {
                return Err(MeshError::InvalidCookie);
            }
        }
    }

    let (responder, sh) = ResponderHandshake::accept_client_hello(identity, expected_genesis, &ch)?;
    write_msg(&mut stream, TAG_SERVER_HELLO, &sh).await?;

    let cf: ClientFinish = read_typed(&mut stream, TAG_CLIENT_FINISH).await?;
    let outcome = responder.process_client_finish(&cf, ratchet_cfg, unix_now_secs())?;
    Ok(PqSession::from_outcome(stream, outcome))
}

async fn write_msg<S: AsyncWrite + Unpin, T: Serialize>(
    stream: &mut S,
    tag: u8,
    msg: &T,
) -> Result<(), MeshError> {
    let bytes = serde_json::to_vec(msg).map_err(|e| MeshError::Serialization(e.to_string()))?;
    if bytes.len() > MAX_WIRE_FRAME {
        return Err(MeshError::FrameTooLarge(bytes.len()));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| MeshError::FrameTooLarge(bytes.len()))?;
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_raw<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), MeshError> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_WIRE_FRAME {
        return Err(MeshError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok((tag, buf))
}

async fn read_typed<S: AsyncRead + Unpin, T: DeserializeOwned>(
    stream: &mut S,
    expected_tag: u8,
) -> Result<T, MeshError> {
    let (tag, payload) = read_raw(stream).await?;
    if tag != expected_tag {
        return Err(MeshError::UnexpectedTag(tag));
    }
    serde_json::from_slice(&payload).map_err(|e| MeshError::Serialization(e.to_string()))
}
