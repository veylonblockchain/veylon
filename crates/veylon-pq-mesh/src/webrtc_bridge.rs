//! Layer 4: Pure-Rust, WASM-compatible WebRTC-Direct signaling descriptor and inner
//! VEYPQ/2 DataChannel codec for direct browser/mobile-to-node post-quantum sessions.

use crate::handshake::{
    ClientFinish, ClientHello, InitiatorHandshake, ResponderHandshake, ServerHello,
};
use crate::ratchet::{EncryptedFrame, KeyRatchet, RatchetConfig};
use crate::{MeshError, NodeIdentity, PeerId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

/// An ICE UDP candidate advertised in a WebRTC-Direct descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceCandidate {
    pub foundation: String,
    pub component: u8,
    pub priority: u32,
    pub ip: IpAddr,
    pub port: u16,
    pub candidate_type: String,
}

/// Decentralized WebRTC-Direct connection descriptor (no CA, no domain, no Cloudflare).
///
/// Advertised in QV-Kademlia DHT records, peer gossip, or QR codes so phones/browsers can
/// connect directly to community nodes and verify the self-signed DTLS cert via `certhash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcDirectDescriptor {
    pub peer_id: PeerId,
    pub ip: IpAddr,
    pub udp_port: u16,
    pub certhash_sha256: [u8; 32],
    pub ice_ufrag: String,
    pub ice_pwd: String,
    pub candidates: Vec<IceCandidate>,
}

impl WebRtcDirectDescriptor {
    /// Compute the SHA-256 DTLS certificate fingerprint (`certhash`).
    pub fn compute_certhash(cert_der: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(cert_der);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Verify a peer's DTLS certificate bytes against this descriptor's `certhash_sha256`.
    pub fn verify_certhash(&self, cert_der: &[u8]) -> bool {
        Self::compute_certhash(cert_der) == self.certhash_sha256
    }

    /// Format as a compact SDP-lite signaling block suitable for browser `RTCPeerConnection`.
    pub fn to_sdp_lite(&self) -> String {
        let fp_hex = self
            .certhash_sha256
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");

        let mut lines = vec![
            "v=0".to_string(),
            format!("o=veylon-pq-mesh 0 0 IN {} {}", ip_ver(self.ip), self.ip),
            format!("s=veylon-peer:{}", self.peer_id.to_hex()),
            format!("c=IN {} {}", ip_ver(self.ip), self.ip),
            format!(
                "m=application {} UDP/DTLS/SCTP webrtc-datachannel",
                self.udp_port
            ),
            format!("a=ice-ufrag:{}", self.ice_ufrag),
            format!("a=ice-pwd:{}", self.ice_pwd),
            format!("a=fingerprint:sha-256 {fp_hex}"),
            "a=setup:passive".to_string(),
        ];

        for c in &self.candidates {
            lines.push(format!(
                "a=candidate:{} {} udp {} {} {} typ {}",
                c.foundation, c.component, c.priority, c.ip, c.port, c.candidate_type
            ));
        }
        lines.join("\r\n")
    }

    /// Parse a compact SDP-lite block back into a `WebRtcDirectDescriptor`.
    pub fn from_sdp_lite(sdp: &str) -> Result<Self, MeshError> {
        let mut peer_id = None;
        let mut ip = None;
        let mut udp_port = None;
        let mut certhash_sha256 = None;
        let mut ice_ufrag = None;
        let mut ice_pwd = None;
        let mut candidates = Vec::new();

        for raw_line in sdp.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("s=veylon-peer:") {
                peer_id = Some(PeerId::from_hex(rest)?);
            } else if let Some(rest) = line.strip_prefix("c=IN ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() == 2 {
                    ip = Some(
                        parts[1]
                            .parse::<IpAddr>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                    );
                }
            } else if let Some(rest) = line.strip_prefix("m=application ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(p) = parts.first() {
                    udp_port = Some(
                        p.parse::<u16>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                    );
                }
            } else if let Some(rest) = line.strip_prefix("a=ice-ufrag:") {
                ice_ufrag = Some(rest.to_string());
            } else if let Some(rest) = line.strip_prefix("a=ice-pwd:") {
                ice_pwd = Some(rest.to_string());
            } else if let Some(rest) = line.strip_prefix("a=fingerprint:sha-256 ") {
                let clean: String = rest.chars().filter(|&c| c != ':').collect();
                let bytes = hex::decode(&clean).map_err(|e| MeshError::WebRtc(e.to_string()))?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    MeshError::WebRtc("invalid sha-256 fingerprint length".to_string())
                })?;
                certhash_sha256 = Some(arr);
            } else if let Some(rest) = line.strip_prefix("a=candidate:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 8 && parts[6] == "typ" {
                    let candidate = IceCandidate {
                        foundation: parts[0].to_string(),
                        component: parts[1]
                            .parse::<u8>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                        priority: parts[3]
                            .parse::<u32>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                        ip: parts[4]
                            .parse::<IpAddr>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                        port: parts[5]
                            .parse::<u16>()
                            .map_err(|e| MeshError::WebRtc(e.to_string()))?,
                        candidate_type: parts[7].to_string(),
                    };
                    candidates.push(candidate);
                }
            }
        }

        Ok(Self {
            peer_id: peer_id
                .ok_or_else(|| MeshError::WebRtc("missing s=veylon-peer".to_string()))?,
            ip: ip.ok_or_else(|| MeshError::WebRtc("missing c=IN ip".to_string()))?,
            udp_port: udp_port
                .ok_or_else(|| MeshError::WebRtc("missing m=application port".to_string()))?,
            certhash_sha256: certhash_sha256
                .ok_or_else(|| MeshError::WebRtc("missing a=fingerprint:sha-256".to_string()))?,
            ice_ufrag: ice_ufrag
                .ok_or_else(|| MeshError::WebRtc("missing a=ice-ufrag".to_string()))?,
            ice_pwd: ice_pwd.ok_or_else(|| MeshError::WebRtc("missing a=ice-pwd".to_string()))?,
            candidates,
        })
    }
}

fn ip_ver(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IP4",
        IpAddr::V6(_) => "IP6",
    }
}

/// Binary message envelope carried inside a WebRTC DataChannel for inner VEYPQ/2 E2E encryption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DataChannelFrame {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    ClientFinish(ClientFinish),
    EncryptedData(EncryptedFrame),
}

impl DataChannelFrame {
    /// Encode a DataChannel frame to bytes.
    pub fn encode(&self) -> Result<Vec<u8>, MeshError> {
        serde_json::to_vec(self).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Decode a DataChannel frame from bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, MeshError> {
        serde_json::from_slice(bytes).map_err(|e| MeshError::Serialization(e.to_string()))
    }
}

/// Established inner VEYPQ/2 codec for WebRTC DataChannel messages (WASM-compatible).
pub struct WebRtcPqChannel {
    remote_peer_id: PeerId,
    transcript_hash: [u8; 32],
    ratchet: KeyRatchet,
}

impl WebRtcPqChannel {
    /// Start a browser/mobile initiator handshake and return the encoded `ClientHello` bytes.
    pub fn start_client<'a>(
        identity: &'a NodeIdentity,
        genesis_hash: [u8; 32],
        expected_node_peer: Option<PeerId>,
    ) -> Result<(InitiatorHandshake<'a>, Vec<u8>), MeshError> {
        let (init, ch) = InitiatorHandshake::start(identity, genesis_hash, expected_node_peer)?;
        let bytes = DataChannelFrame::ClientHello(ch).encode()?;
        Ok((init, bytes))
    }

    /// Node side: accept an encoded `ClientHello` from a WebRTC DataChannel and return
    /// the encoded `ServerHello` bytes.
    pub fn accept_on_node(
        identity: &NodeIdentity,
        genesis_hash: &[u8; 32],
        client_hello_bytes: &[u8],
    ) -> Result<(ResponderHandshake, Vec<u8>), MeshError> {
        let DataChannelFrame::ClientHello(ch) = DataChannelFrame::decode(client_hello_bytes)?
        else {
            return Err(MeshError::WebRtc(
                "expected ClientHello DataChannelFrame".to_string(),
            ));
        };
        let (resp, sh) = ResponderHandshake::accept_client_hello(identity, genesis_hash, &ch)?;
        let bytes = DataChannelFrame::ServerHello(sh).encode()?;
        Ok((resp, bytes))
    }

    /// Browser/mobile side: finish the inner VEYPQ/2 handshake from `ServerHello` bytes.
    pub fn finish_client(
        init: InitiatorHandshake<'_>,
        server_hello_bytes: &[u8],
        ratchet_cfg: RatchetConfig,
        now_secs: u64,
    ) -> Result<(Self, Vec<u8>), MeshError> {
        let DataChannelFrame::ServerHello(sh) = DataChannelFrame::decode(server_hello_bytes)?
        else {
            return Err(MeshError::WebRtc(
                "expected ServerHello DataChannelFrame".to_string(),
            ));
        };
        let (cf, outcome) = init.process_server_hello(&sh, ratchet_cfg, now_secs)?;
        let cf_bytes = DataChannelFrame::ClientFinish(cf).encode()?;
        Ok((
            Self {
                remote_peer_id: outcome.remote_peer_id,
                transcript_hash: outcome.transcript_hash,
                ratchet: outcome.ratchet,
            },
            cf_bytes,
        ))
    }

    /// Node side: verify `ClientFinish` bytes and establish the inner VEYPQ/2 channel.
    pub fn finish_node(
        resp: ResponderHandshake,
        client_finish_bytes: &[u8],
        ratchet_cfg: RatchetConfig,
        now_secs: u64,
    ) -> Result<Self, MeshError> {
        let DataChannelFrame::ClientFinish(cf) = DataChannelFrame::decode(client_finish_bytes)?
        else {
            return Err(MeshError::WebRtc(
                "expected ClientFinish DataChannelFrame".to_string(),
            ));
        };
        let outcome = resp.process_client_finish(&cf, ratchet_cfg, now_secs)?;
        Ok(Self {
            remote_peer_id: outcome.remote_peer_id,
            transcript_hash: outcome.transcript_hash,
            ratchet: outcome.ratchet,
        })
    }

    /// Remote authenticated 256-bit PeerID.
    pub fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// Encrypt an application payload into a binary DataChannel message.
    pub fn seal_message(&mut self, now_secs: u64, plaintext: &[u8]) -> Result<Vec<u8>, MeshError> {
        let frame = self
            .ratchet
            .seal(now_secs, plaintext, &self.transcript_hash)?;
        DataChannelFrame::EncryptedData(frame).encode()
    }

    /// Decrypt and authenticate a binary DataChannel message.
    pub fn open_message(&mut self, now_secs: u64, raw: &[u8]) -> Result<Vec<u8>, MeshError> {
        let DataChannelFrame::EncryptedData(frame) = DataChannelFrame::decode(raw)? else {
            return Err(MeshError::WebRtc(
                "expected EncryptedData DataChannelFrame".to_string(),
            ));
        };
        self.ratchet.open(now_secs, &frame, &self.transcript_hash)
    }
}
