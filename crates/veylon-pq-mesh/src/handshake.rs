//! VEYPQ/2 hybrid post-quantum handshake state machine.
//!
//! Combines ephemeral X25519 + ML-KEM-768 (FIPS 203) key encapsulation with mutual
//! ML-DSA-65 (FIPS 204) peer authentication bound to the full transcript hash and chain
//! genesis hash, fronted by a stateless BLAKE3 anti-DoS retry cookie.

use crate::ratchet::{KeyRatchet, RatchetConfig};
use crate::{random_bytes, MeshError, NodeIdentity, PeerId};
use serde::{Deserialize, Serialize};
use veylon_crypto::{kem, mldsa};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wire magic for VEYPQ/2 handshakes.
pub const MAGIC: [u8; 8] = *b"VEYPQ/2\n";
/// Protocol version 2.
pub const PROTOCOL_VERSION: u8 = 2;
/// Cipher suite 2: Hybrid X25519 + ML-KEM-768 + ML-DSA-65 + BLAKE3 + ChaCha20-Poly1305.
pub const SUITE_HYBRID_PQ2: u8 = 2;

const COOKIE_DOMAIN: &str = "veylon.p2p.pq2.cookie.v1";
const SERVER_SIG_DOMAIN: &[u8] = b"veylon.p2p.pq2.server_sig.v1";
const CLIENT_SIG_DOMAIN: &[u8] = b"veylon.p2p.pq2.client_sig.v1";
const KEY_C2S_DOMAIN: &str = "veylon.p2p.pq2.c2s.v1";
const KEY_S2C_DOMAIN: &str = "veylon.p2p.pq2.s2c.v1";

/// Stateless BLAKE3-keyed anti-DoS retry cookie issuer and verifier.
///
/// Checked before any expensive ML-DSA-65 verification or ML-KEM-768 encapsulation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CookieManager {
    secret: [u8; 32],
    bucket_secs: u64,
}

impl CookieManager {
    /// Create a new CookieManager with a fresh random server secret and bucket duration.
    pub fn generate(bucket_secs: u64) -> Result<Self, MeshError> {
        Ok(Self {
            secret: random_bytes::<32>()?,
            bucket_secs: bucket_secs.max(1),
        })
    }

    /// Create a CookieManager from a caller-provided 32-byte secret (deterministic tests).
    pub fn from_secret(secret: [u8; 32], bucket_secs: u64) -> Self {
        Self {
            secret,
            bucket_secs: bucket_secs.max(1),
        }
    }

    /// Issue a stateless cookie bound to `peer_tag` (e.g. IP:port) and the current time bucket.
    pub fn issue(&self, peer_tag: &[u8], now_secs: u64) -> [u8; 32] {
        let bucket = now_secs / self.bucket_secs;
        self.compute(peer_tag, bucket)
    }

    /// Verify a cookie against the current or immediately preceding time bucket.
    pub fn verify(&self, peer_tag: &[u8], cookie: &[u8; 32], now_secs: u64) -> bool {
        let bucket = now_secs / self.bucket_secs;
        let current = self.compute(peer_tag, bucket);
        if constant_time_eq(&current, cookie) {
            return true;
        }
        if bucket > 0 {
            let prev = self.compute(peer_tag, bucket - 1);
            if constant_time_eq(&prev, cookie) {
                return true;
            }
        }
        false
    }

    fn compute(&self, peer_tag: &[u8], bucket: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.secret);
        h.update(COOKIE_DOMAIN.as_bytes());
        h.update(&bucket.to_be_bytes());
        h.update(peer_tag);
        *h.finalize().as_bytes()
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Client's initial VEYPQ/2 handshake message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub magic: [u8; 8],
    pub version: u8,
    pub suite: u8,
    pub genesis_hash: [u8; 32],
    pub cookie: [u8; 32],
    pub client_mldsa_pk: Vec<u8>,
    pub client_x25519_pk: [u8; 32],
    pub client_mlkem_ek: Vec<u8>,
    pub client_nonce: [u8; 32],
}

/// Server's stateless anti-DoS retry challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHelloRetry {
    pub magic: [u8; 8],
    pub version: u8,
    pub cookie: [u8; 32],
}

/// Server's hybrid encapsulation + ML-DSA-65 signed response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    pub server_mldsa_pk: Vec<u8>,
    pub server_x25519_pk: [u8; 32],
    pub mlkem_ct: Vec<u8>,
    pub server_nonce: [u8; 32],
    pub server_sig: Vec<u8>,
}

/// Client's ML-DSA-65 mutual authentication finish message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientFinish {
    pub client_sig: Vec<u8>,
}

/// Completed VEYPQ/2 handshake result.
pub struct HandshakeOutcome {
    pub remote_peer_id: PeerId,
    pub remote_mldsa_pk: Vec<u8>,
    pub transcript_hash: [u8; 32],
    pub ratchet: KeyRatchet,
}

/// Client-side VEYPQ/2 handshake state machine.
pub struct InitiatorHandshake<'a> {
    identity: &'a NodeIdentity,
    expected_peer: Option<PeerId>,
    x25519_sk: X25519Secret,
    mlkem_kp: kem::KemKeypair,
    client_hello: ClientHello,
}

impl<'a> InitiatorHandshake<'a> {
    /// Start a new client handshake and produce the initial `ClientHello`.
    pub fn start(
        identity: &'a NodeIdentity,
        genesis_hash: [u8; 32],
        expected_peer: Option<PeerId>,
    ) -> Result<(Self, ClientHello), MeshError> {
        let mut x_seed = random_bytes::<32>()?;
        let x25519_sk = X25519Secret::from(x_seed);
        x_seed.zeroize();
        let client_x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();

        let mut d = random_bytes::<32>()?;
        let mut z = random_bytes::<32>()?;
        let mlkem_kp = kem::KemKeypair::from_seed(d, z);
        d.zeroize();
        z.zeroize();

        let client_nonce = random_bytes::<32>()?;
        let client_hello = ClientHello {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            suite: SUITE_HYBRID_PQ2,
            genesis_hash,
            cookie: [0u8; 32],
            client_mldsa_pk: identity.public_key().to_vec(),
            client_x25519_pk,
            client_mlkem_ek: mlkem_kp.ek.clone(),
            client_nonce,
        };

        let ch_clone = client_hello.clone();
        Ok((
            Self {
                identity,
                expected_peer,
                x25519_sk,
                mlkem_kp,
                client_hello,
            },
            ch_clone,
        ))
    }

    /// Update the `ClientHello` with a server-issued stateless retry cookie.
    pub fn apply_retry(&mut self, retry: &ServerHelloRetry) -> Result<ClientHello, MeshError> {
        if retry.magic != MAGIC {
            return Err(MeshError::BadMagic);
        }
        if retry.version != PROTOCOL_VERSION {
            return Err(MeshError::UnsupportedVersion(retry.version));
        }
        self.client_hello.cookie = retry.cookie;
        Ok(self.client_hello.clone())
    }

    /// Process the server's `ServerHello`, verify its ML-DSA-65 signature and optional pinned
    /// PeerID, decapsulate hybrid X25519 + ML-KEM-768 secrets, and return `ClientFinish` + session.
    pub fn process_server_hello(
        self,
        sh: &ServerHello,
        ratchet_cfg: RatchetConfig,
        now_secs: u64,
    ) -> Result<(ClientFinish, HandshakeOutcome), MeshError> {
        if sh.server_mldsa_pk.len() != mldsa::PK_LEN || sh.mlkem_ct.len() != kem::CT_LEN {
            return Err(MeshError::BadCryptoMaterial);
        }

        let remote_peer_id = PeerId::from_mldsa_pk(&sh.server_mldsa_pk);
        if let Some(expected) = self.expected_peer {
            if remote_peer_id != expected {
                return Err(MeshError::PeerMismatch {
                    expected,
                    got: remote_peer_id,
                });
            }
        }

        let transcript_hash = hash_transcript(&self.client_hello, sh);
        let server_sign_input = server_sig_message(&transcript_hash);
        if !mldsa::verify(&sh.server_mldsa_pk, &server_sign_input, &sh.server_sig) {
            return Err(MeshError::InvalidSignature);
        }

        let server_x_pk = X25519PublicKey::from(sh.server_x25519_pk);
        let mut ss_x25519 = self.x25519_sk.diffie_hellman(&server_x_pk).to_bytes();
        let mut ss_mlkem = self
            .mlkem_kp
            .decaps(&sh.mlkem_ct)
            .ok_or(MeshError::BadCryptoMaterial)?;

        let (k_c2s, k_s2c) = derive_session_keys(&ss_x25519, &ss_mlkem, &transcript_hash);
        ss_x25519.zeroize();
        ss_mlkem.zeroize();

        let client_sign_input = client_sig_message(&transcript_hash, &sh.server_sig);
        let client_sig = self.identity.sign(&client_sign_input);

        let ratchet = KeyRatchet::new(k_c2s, k_s2c, ratchet_cfg, now_secs);
        Ok((
            ClientFinish { client_sig },
            HandshakeOutcome {
                remote_peer_id,
                remote_mldsa_pk: sh.server_mldsa_pk.clone(),
                transcript_hash,
                ratchet,
            },
        ))
    }
}

/// Server-side VEYPQ/2 handshake state machine.
pub struct ResponderHandshake {
    remote_peer_id: PeerId,
    remote_mldsa_pk: Vec<u8>,
    transcript_hash: [u8; 32],
    server_sig: Vec<u8>,
    k_c2s: [u8; 32],
    k_s2c: [u8; 32],
}

impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        self.k_c2s.zeroize();
        self.k_s2c.zeroize();
    }
}

impl ResponderHandshake {
    /// Validate header and stateless anti-DoS cookie BEFORE doing any PQ crypto work.
    pub fn check_cookie(
        cookies: &CookieManager,
        peer_tag: &[u8],
        ch: &ClientHello,
        now_secs: u64,
    ) -> Result<(), ServerHelloRetry> {
        if cookies.verify(peer_tag, &ch.cookie, now_secs) {
            Ok(())
        } else {
            Err(ServerHelloRetry {
                magic: MAGIC,
                version: PROTOCOL_VERSION,
                cookie: cookies.issue(peer_tag, now_secs),
            })
        }
    }

    /// Process a validated `ClientHello`, perform hybrid X25519 + ML-KEM-768 encapsulation,
    /// sign the transcript with ML-DSA-65, and return `ServerHello`.
    pub fn accept_client_hello(
        identity: &NodeIdentity,
        expected_genesis: &[u8; 32],
        ch: &ClientHello,
    ) -> Result<(Self, ServerHello), MeshError> {
        if ch.magic != MAGIC {
            return Err(MeshError::BadMagic);
        }
        if ch.version != PROTOCOL_VERSION {
            return Err(MeshError::UnsupportedVersion(ch.version));
        }
        if ch.suite != SUITE_HYBRID_PQ2 {
            return Err(MeshError::UnsupportedSuite(ch.suite));
        }
        if &ch.genesis_hash != expected_genesis {
            return Err(MeshError::GenesisMismatch);
        }
        if ch.client_mldsa_pk.len() != mldsa::PK_LEN || ch.client_mlkem_ek.len() != kem::EK_LEN {
            return Err(MeshError::BadCryptoMaterial);
        }

        let mut x_seed = random_bytes::<32>()?;
        let server_x_sk = X25519Secret::from(x_seed);
        x_seed.zeroize();
        let server_x25519_pk = X25519PublicKey::from(&server_x_sk).to_bytes();

        let client_x_pk = X25519PublicKey::from(ch.client_x25519_pk);
        let mut ss_x25519 = server_x_sk.diffie_hellman(&client_x_pk).to_bytes();

        let (mut ss_mlkem, mlkem_ct) =
            kem::encaps(&ch.client_mlkem_ek).ok_or(MeshError::BadCryptoMaterial)?;

        let server_nonce = random_bytes::<32>()?;
        let mut sh = ServerHello {
            server_mldsa_pk: identity.public_key().to_vec(),
            server_x25519_pk,
            mlkem_ct,
            server_nonce,
            server_sig: Vec::new(),
        };

        let transcript_hash = hash_transcript(ch, &sh);
        let server_sign_input = server_sig_message(&transcript_hash);
        let server_sig = identity.sign(&server_sign_input);
        sh.server_sig = server_sig.clone();

        let (k_c2s, k_s2c) = derive_session_keys(&ss_x25519, &ss_mlkem, &transcript_hash);
        ss_x25519.zeroize();
        ss_mlkem.zeroize();

        let remote_peer_id = PeerId::from_mldsa_pk(&ch.client_mldsa_pk);
        Ok((
            Self {
                remote_peer_id,
                remote_mldsa_pk: ch.client_mldsa_pk.clone(),
                transcript_hash,
                server_sig,
                k_c2s,
                k_s2c,
            },
            sh,
        ))
    }

    /// Verify the client's `ClientFinish` ML-DSA-65 signature and complete the session.
    pub fn process_client_finish(
        self,
        cf: &ClientFinish,
        ratchet_cfg: RatchetConfig,
        now_secs: u64,
    ) -> Result<HandshakeOutcome, MeshError> {
        let client_sign_input = client_sig_message(&self.transcript_hash, &self.server_sig);
        if !mldsa::verify(&self.remote_mldsa_pk, &client_sign_input, &cf.client_sig) {
            return Err(MeshError::InvalidSignature);
        }

        let ratchet = KeyRatchet::new(self.k_s2c, self.k_c2s, ratchet_cfg, now_secs);
        Ok(HandshakeOutcome {
            remote_peer_id: self.remote_peer_id,
            remote_mldsa_pk: self.remote_mldsa_pk.clone(),
            transcript_hash: self.transcript_hash,
            ratchet,
        })
    }
}

fn hash_transcript(ch: &ClientHello, sh: &ServerHello) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&ch.magic);
    h.update(&[ch.version, ch.suite]);
    h.update(&ch.genesis_hash);
    h.update(&ch.cookie);
    h.update(&ch.client_mldsa_pk);
    h.update(&ch.client_x25519_pk);
    h.update(&ch.client_mlkem_ek);
    h.update(&ch.client_nonce);
    h.update(&sh.server_mldsa_pk);
    h.update(&sh.server_x25519_pk);
    h.update(&sh.mlkem_ct);
    h.update(&sh.server_nonce);
    *h.finalize().as_bytes()
}

fn server_sig_message(transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SERVER_SIG_DOMAIN.len() + 32);
    out.extend_from_slice(SERVER_SIG_DOMAIN);
    out.extend_from_slice(transcript_hash);
    out
}

fn client_sig_message(transcript_hash: &[u8; 32], server_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLIENT_SIG_DOMAIN.len() + 32 + server_sig.len());
    out.extend_from_slice(CLIENT_SIG_DOMAIN);
    out.extend_from_slice(transcript_hash);
    out.extend_from_slice(server_sig);
    out
}

fn derive_session_keys(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(ss_x25519);
    ikm[32..64].copy_from_slice(ss_mlkem);
    ikm[64..96].copy_from_slice(transcript_hash);
    let k_c2s = blake3::derive_key(KEY_C2S_DOMAIN, &ikm);
    let k_s2c = blake3::derive_key(KEY_S2C_DOMAIN, &ikm);
    ikm.zeroize();
    (k_c2s, k_s2c)
}
