//! Layer 3 (Privacy): Dandelion++ stem/fluff transaction propagation router with
//! epoch-rotated outbound stem peers, embargo timer fallback, and zero-delay block bypass.

use crate::{random_bytes, MeshError, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// 32-byte transaction identifier.
pub type TxId = [u8; 32];

/// Dandelion++ routing parameters.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DandelionConfig {
    /// Stem-peer rotation epoch duration in seconds (default: 600s = 10 min).
    pub epoch_secs: u64,
    /// Number of dedicated outbound stem peers per epoch (default: 2).
    pub stem_peers_count: usize,
    /// Probability of transitioning from stem to fluff at each hop (default: 0.25).
    pub fluff_probability: f64,
    /// Minimum embargo timeout in seconds before fail-safe fluffing (default: 3s).
    pub embargo_min_secs: u64,
    /// Maximum embargo timeout in seconds before fail-safe fluffing (default: 8s).
    pub embargo_max_secs: u64,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            epoch_secs: 600,
            stem_peers_count: 2,
            fluff_probability: 0.25,
            embargo_min_secs: 3,
            embargo_max_secs: 8,
        }
    }
}

/// Routing decision returned by `DandelionRouter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    /// Forward transaction privately to a single outbound stem peer.
    StemTo(PeerId),
    /// Broadcast transaction to the full mesh (fluff phase).
    FluffBroadcast,
    /// Broadcast block/header immediately with 0 ms jitter, bypassing Dandelion++.
    BroadcastBlockImmediate,
}

/// Stateful Dandelion++ transaction propagation router.
pub struct DandelionRouter {
    config: DandelionConfig,
    current_epoch: u64,
    stem_peers: Vec<PeerId>,
    embargoes: HashMap<TxId, u64>,
}

impl DandelionRouter {
    pub fn new(config: DandelionConfig) -> Self {
        Self {
            config,
            current_epoch: 0,
            stem_peers: Vec::new(),
            embargoes: HashMap::new(),
        }
    }

    /// Currently active outbound stem peers for the current epoch.
    pub fn stem_peers(&self) -> &[PeerId] {
        &self.stem_peers
    }

    /// Number of transactions currently awaiting fluff confirmation before embargo expiry.
    pub fn pending_embargoes(&self) -> usize {
        self.embargoes.len()
    }

    /// Rotate outbound stem peers if the Dandelion epoch has advanced (or if none selected).
    pub fn rotate_epoch_if_needed(&mut self, outbound_peers: &[PeerId], now_secs: u64) {
        let epoch = now_secs / self.config.epoch_secs.max(1);
        if epoch == self.current_epoch && !self.stem_peers.is_empty() {
            return;
        }
        self.current_epoch = epoch;
        self.stem_peers.clear();
        if outbound_peers.is_empty() || self.config.stem_peers_count == 0 {
            return;
        }

        // Deterministically rank candidates for this epoch using BLAKE3(epoch || peer_id)
        // so stem selection rotates cleanly each epoch without bias.
        let mut ranked: Vec<([u8; 32], PeerId)> = outbound_peers
            .iter()
            .map(|&peer| {
                let mut h = blake3::Hasher::new();
                h.update(b"veylon.dandelion.epoch.v1");
                h.update(&epoch.to_be_bytes());
                h.update(peer.as_bytes());
                (*h.finalize().as_bytes(), peer)
            })
            .collect();
        ranked.sort_by_key(|(k, _)| *k);

        for (_, peer) in ranked.into_iter().take(self.config.stem_peers_count) {
            self.stem_peers.push(peer);
        }
    }

    /// Route a locally originated transaction (always enters stem phase if a stem peer exists).
    pub fn submit_local_tx(
        &mut self,
        tx_id: TxId,
        now_secs: u64,
    ) -> Result<RouteAction, MeshError> {
        if let Some(&stem_peer) = self.stem_peers.first() {
            let embargo_at = now_secs.saturating_add(self.sample_embargo_secs()?);
            self.embargoes.insert(tx_id, embargo_at);
            Ok(RouteAction::StemTo(stem_peer))
        } else {
            Ok(RouteAction::FluffBroadcast)
        }
    }

    /// Route an inbound stem transaction using a caller-supplied uniform sample in `[0.0, 1.0)`.
    pub fn on_receive_stem_tx(
        &mut self,
        tx_id: TxId,
        coin_sample: f64,
        now_secs: u64,
    ) -> Result<RouteAction, MeshError> {
        if coin_sample < self.config.fluff_probability || self.stem_peers.is_empty() {
            self.embargoes.remove(&tx_id);
            return Ok(RouteAction::FluffBroadcast);
        }
        let idx = (tx_id[0] as usize) % self.stem_peers.len();
        let next_stem = self.stem_peers[idx];
        let embargo_at = now_secs.saturating_add(self.sample_embargo_secs()?);
        self.embargoes.insert(tx_id, embargo_at);
        Ok(RouteAction::StemTo(next_stem))
    }

    /// Route an inbound stem transaction using OS cryptographic randomness.
    pub fn on_receive_stem_tx_random(
        &mut self,
        tx_id: TxId,
        now_secs: u64,
    ) -> Result<RouteAction, MeshError> {
        let bytes = random_bytes::<8>()?;
        let sample = (u64::from_be_bytes(bytes) as f64) / (u64::MAX as f64);
        self.on_receive_stem_tx(tx_id, sample, now_secs)
    }

    /// Clear a pending embargo when the transaction is observed in the fluff phase.
    pub fn on_receive_fluff_tx(&mut self, tx_id: &TxId) {
        self.embargoes.remove(tx_id);
    }

    /// Poll and remove all transactions whose embargo timer has expired at `now_secs`.
    /// The caller must immediately fluff-broadcast every returned `TxId`.
    pub fn poll_expired_embargoes(&mut self, now_secs: u64) -> Vec<TxId> {
        let expired: Vec<TxId> = self
            .embargoes
            .iter()
            .filter_map(|(&tx_id, &deadline)| (now_secs >= deadline).then_some(tx_id))
            .collect();
        for tx_id in &expired {
            self.embargoes.remove(tx_id);
        }
        expired
    }

    /// Blocks and headers always bypass Dandelion++ for zero propagation penalty.
    pub fn route_block(&self) -> RouteAction {
        RouteAction::BroadcastBlockImmediate
    }

    fn sample_embargo_secs(&self) -> Result<u64, MeshError> {
        let min_s = self.config.embargo_min_secs;
        let max_s = self.config.embargo_max_secs.max(min_s);
        let span = max_s - min_s + 1;
        let bytes = random_bytes::<8>()?;
        let offset = u64::from_be_bytes(bytes) % span;
        Ok(min_s + offset)
    }
}
