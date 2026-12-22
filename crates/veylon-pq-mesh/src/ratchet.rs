//! Forward-secure BLAKE3 symmetric key ratchet for VEYPQ/2 AEAD sessions.

use crate::MeshError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain string for forward-secure BLAKE3 key ratcheting.
const RATCHET_DOMAIN: &str = "veylon.p2p.pq2.ratchet.v1";

/// Maximum forward epoch jump accepted on receive to prevent CPU-exhaustion DoS.
const MAX_EPOCH_JUMP: u32 = 16;

/// Configuration for automatic session key ratcheting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetConfig {
    /// Rotate the directional key after this many frames (default: 65,536).
    pub max_frames: u64,
    /// Rotate the directional key after this many seconds (default: 300).
    pub max_age_secs: u64,
}

impl Default for RatchetConfig {
    fn default() -> Self {
        Self {
            max_frames: 65_536,
            max_age_secs: 300,
        }
    }
}

/// An AEAD-encrypted application frame carrying its ratchet epoch and monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedFrame {
    pub epoch: u32,
    pub seq: u64,
    pub ciphertext: Vec<u8>,
}

/// Single-direction session key state, zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DirectionalKey {
    key: [u8; 32],
    epoch: u32,
    seq: u64,
    frames_in_epoch: u64,
    epoch_started_at_secs: u64,
}

impl DirectionalKey {
    fn new(key: [u8; 32], now_secs: u64) -> Self {
        Self {
            key,
            epoch: 0,
            seq: 0,
            frames_in_epoch: 0,
            epoch_started_at_secs: now_secs,
        }
    }

    fn rotate(&mut self, now_secs: u64) {
        let next_epoch = self.epoch.wrapping_add(1);
        let mut input = [0u8; 36];
        input[..32].copy_from_slice(&self.key);
        input[32..36].copy_from_slice(&next_epoch.to_be_bytes());
        let next_key = blake3::derive_key(RATCHET_DOMAIN, &input);
        input.zeroize();
        self.key.zeroize();
        self.key = next_key;
        self.epoch = next_epoch;
        self.seq = 0;
        self.frames_in_epoch = 0;
        self.epoch_started_at_secs = now_secs;
    }

    fn should_rotate(&self, cfg: &RatchetConfig, now_secs: u64) -> bool {
        (cfg.max_frames > 0 && self.frames_in_epoch >= cfg.max_frames)
            || (cfg.max_age_secs > 0
                && now_secs.saturating_sub(self.epoch_started_at_secs) >= cfg.max_age_secs)
    }
}

/// Bidirectional forward-secure ChaCha20-Poly1305 session ratchet.
pub struct KeyRatchet {
    send: DirectionalKey,
    recv: DirectionalKey,
    config: RatchetConfig,
}

impl KeyRatchet {
    /// Create a new bidirectional ratchet from initial send/receive keys.
    pub fn new(
        send_key: [u8; 32],
        recv_key: [u8; 32],
        config: RatchetConfig,
        now_secs: u64,
    ) -> Self {
        Self {
            send: DirectionalKey::new(send_key, now_secs),
            recv: DirectionalKey::new(recv_key, now_secs),
            config,
        }
    }

    /// Current outbound ratchet epoch.
    pub fn send_epoch(&self) -> u32 {
        self.send.epoch
    }

    /// Current inbound ratchet epoch.
    pub fn recv_epoch(&self) -> u32 {
        self.recv.epoch
    }

    /// Explicitly advance the outbound key ratchet (zeroizing the old key).
    pub fn force_rotate_send(&mut self, now_secs: u64) {
        self.send.rotate(now_secs);
    }

    /// Encrypt a plaintext frame with ChaCha20-Poly1305, rotating keys automatically if due.
    pub fn seal(
        &mut self,
        now_secs: u64,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<EncryptedFrame, MeshError> {
        if self.send.should_rotate(&self.config, now_secs) {
            self.send.rotate(now_secs);
        }

        let epoch = self.send.epoch;
        let seq = self.send.seq;
        let nonce_bytes = build_nonce(epoch, seq);
        let full_aad = build_aad(aad, epoch, seq);

        let cipher = ChaCha20Poly1305::new((&self.send.key).into());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &full_aad,
                },
            )
            .map_err(|_| MeshError::AeadFailed)?;

        self.send.seq = self.send.seq.saturating_add(1);
        self.send.frames_in_epoch = self.send.frames_in_epoch.saturating_add(1);

        Ok(EncryptedFrame {
            epoch,
            seq,
            ciphertext,
        })
    }

    /// Decrypt and authenticate an inbound frame, advancing the receive ratchet on epoch rollover.
    pub fn open(
        &mut self,
        now_secs: u64,
        frame: &EncryptedFrame,
        aad: &[u8],
    ) -> Result<Vec<u8>, MeshError> {
        if frame.epoch < self.recv.epoch {
            return Err(MeshError::Replay {
                expected_epoch: self.recv.epoch,
                expected_seq: self.recv.seq,
                got_epoch: frame.epoch,
                got_seq: frame.seq,
            });
        }

        if frame.epoch > self.recv.epoch {
            let jump = frame.epoch - self.recv.epoch;
            if jump > MAX_EPOCH_JUMP {
                return Err(MeshError::EpochJumpTooLarge {
                    current: self.recv.epoch,
                    got: frame.epoch,
                });
            }
            for _ in 0..jump {
                self.recv.rotate(now_secs);
            }
        }

        if frame.seq != self.recv.seq {
            return Err(MeshError::Replay {
                expected_epoch: self.recv.epoch,
                expected_seq: self.recv.seq,
                got_epoch: frame.epoch,
                got_seq: frame.seq,
            });
        }

        let nonce_bytes = build_nonce(frame.epoch, frame.seq);
        let full_aad = build_aad(aad, frame.epoch, frame.seq);
        let cipher = ChaCha20Poly1305::new((&self.recv.key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &frame.ciphertext,
                    aad: &full_aad,
                },
            )
            .map_err(|_| MeshError::AeadFailed)?;

        self.recv.seq = self.recv.seq.saturating_add(1);
        self.recv.frames_in_epoch = self.recv.frames_in_epoch.saturating_add(1);
        Ok(plaintext)
    }
}

fn build_nonce(epoch: u32, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&epoch.to_be_bytes());
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn build_aad(aad: &[u8], epoch: u32, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + 12);
    out.extend_from_slice(aad);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out
}
