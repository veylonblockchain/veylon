//! Sliding-window deterministic telemetry tracker for Veylon Sentinel.
//!
//! All collections are strictly memory-bounded so an adversary flooding random
//! subnets or peer IDs cannot exhaust node memory.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Canonical 256-bit peer identifier.
pub type PeerId = [u8; 32];

/// Network subnet key combining a coarse IP prefix (/16 for IPv4 or /48 for IPv6)
/// with its Autonomous System Number (ASN).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubnetKey {
    /// Coarse prefix bytes: [a, b, 0, 0, 0, 0] for IPv4 /16, or 6 bytes for IPv6 /48.
    pub prefix: [u8; 6],
    /// Autonomous System Number (0 if unknown/local).
    pub asn: u32,
}

impl SubnetKey {
    /// Construct a subnet key for an IPv4 /16 prefix and ASN.
    pub const fn ipv4_slash16(a: u8, b: u8, asn: u32) -> Self {
        Self {
            prefix: [a, b, 0, 0, 0, 0],
            asn,
        }
    }

    /// Construct a subnet key for an IPv6 /48 prefix and ASN.
    pub const fn ipv6_slash48(prefix: [u8; 6], asn: u32) -> Self {
        Self { prefix, asn }
    }
}

/// Classification of an invalid cryptographic proof observed from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofKind {
    Stark,
    MlDsa,
    BlockHeader,
}

/// Telemetry events fed into the local Sentinel engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetryEvent {
    /// A remote peer initiated a P2P handshake or DHT join.
    PeerJoin {
        peer_id: PeerId,
        subnet: SubnetKey,
        timestamp_secs: u64,
    },
    /// A peer submitted a cryptographically invalid proof or signature.
    InvalidProof {
        peer_id: PeerId,
        subnet: SubnetKey,
        kind: ProofKind,
        timestamp_secs: u64,
    },
    /// Consensus observed a chain reorganization of `depth` blocks.
    ReorgObserved { depth: u32, timestamp_secs: u64 },
    /// A peer exceeded relay bandwidth or slot-rate limits.
    RelayAbuse {
        peer_id: PeerId,
        subnet: SubnetKey,
        excess_bytes: u64,
        timestamp_secs: u64,
    },
    /// A valid canonical block arrived on the normal fast path (zero overhead).
    NormalBlock { height: u64, timestamp_secs: u64 },
}

#[derive(Clone, Debug)]
struct TimedEntry<T> {
    timestamp_secs: u64,
    value: T,
}

/// Bounded sliding-window telemetry store.
#[derive(Clone, Debug)]
pub struct SentinelTelemetry {
    window_secs: u64,
    max_events_per_queue: usize,
    peer_joins: VecDeque<TimedEntry<SubnetKey>>,
    invalid_proofs: VecDeque<TimedEntry<(PeerId, SubnetKey, ProofKind)>>,
    reorgs: VecDeque<TimedEntry<u32>>,
    relay_abuses: VecDeque<TimedEntry<(PeerId, SubnetKey, u64)>>,
    normal_blocks_seen: u64,
    last_timestamp_secs: u64,
}

/// Aggregated deterministic metrics over the active sliding window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowMetrics {
    pub joins_by_subnet: BTreeMap<SubnetKey, u32>,
    pub total_joins: u32,
    pub invalid_proofs_by_subnet: BTreeMap<SubnetKey, u32>,
    pub invalid_proofs_by_peer: BTreeMap<PeerId, u32>,
    pub total_invalid_proofs: u32,
    pub relay_abuse_by_subnet: BTreeMap<SubnetKey, u32>,
    pub total_relay_abuses: u32,
    pub max_reorg_depth: u32,
}

impl SentinelTelemetry {
    /// Create a new bounded sliding-window telemetry tracker.
    pub fn new(window_secs: u64, max_events_per_queue: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_events_per_queue: max_events_per_queue.max(64),
            peer_joins: VecDeque::new(),
            invalid_proofs: VecDeque::new(),
            reorgs: VecDeque::new(),
            relay_abuses: VecDeque::new(),
            normal_blocks_seen: 0,
            last_timestamp_secs: 0,
        }
    }

    /// Record a telemetry event and prune expired entries.
    pub fn record(&mut self, event: TelemetryEvent) {
        match event {
            TelemetryEvent::NormalBlock { timestamp_secs, .. } => {
                self.normal_blocks_seen = self.normal_blocks_seen.saturating_add(1);
                self.advance_clock(timestamp_secs);
            }
            TelemetryEvent::PeerJoin {
                subnet,
                timestamp_secs,
                ..
            } => {
                self.advance_clock(timestamp_secs);
                Self::push_bounded(
                    &mut self.peer_joins,
                    TimedEntry {
                        timestamp_secs,
                        value: subnet,
                    },
                    self.max_events_per_queue,
                );
            }
            TelemetryEvent::InvalidProof {
                peer_id,
                subnet,
                kind,
                timestamp_secs,
            } => {
                self.advance_clock(timestamp_secs);
                Self::push_bounded(
                    &mut self.invalid_proofs,
                    TimedEntry {
                        timestamp_secs,
                        value: (peer_id, subnet, kind),
                    },
                    self.max_events_per_queue,
                );
            }
            TelemetryEvent::ReorgObserved {
                depth,
                timestamp_secs,
            } => {
                self.advance_clock(timestamp_secs);
                Self::push_bounded(
                    &mut self.reorgs,
                    TimedEntry {
                        timestamp_secs,
                        value: depth,
                    },
                    self.max_events_per_queue,
                );
            }
            TelemetryEvent::RelayAbuse {
                peer_id,
                subnet,
                excess_bytes,
                timestamp_secs,
            } => {
                self.advance_clock(timestamp_secs);
                Self::push_bounded(
                    &mut self.relay_abuses,
                    TimedEntry {
                        timestamp_secs,
                        value: (peer_id, subnet, excess_bytes),
                    },
                    self.max_events_per_queue,
                );
            }
        }
    }

    /// Advance the logical clock and evict all events outside the sliding window.
    pub fn advance_clock(&mut self, now_secs: u64) {
        if now_secs > self.last_timestamp_secs {
            self.last_timestamp_secs = now_secs;
        }
        let cutoff = self.last_timestamp_secs.saturating_sub(self.window_secs);
        Self::prune(&mut self.peer_joins, cutoff);
        Self::prune(&mut self.invalid_proofs, cutoff);
        Self::prune(&mut self.reorgs, cutoff);
        Self::prune(&mut self.relay_abuses, cutoff);
    }

    /// Compute deterministic window metrics at `now_secs`.
    pub fn metrics(&mut self, now_secs: u64) -> WindowMetrics {
        self.advance_clock(now_secs);

        let mut joins_by_subnet: BTreeMap<SubnetKey, u32> = BTreeMap::new();
        for entry in &self.peer_joins {
            *joins_by_subnet.entry(entry.value).or_insert(0) += 1;
        }

        let mut invalid_proofs_by_subnet: BTreeMap<SubnetKey, u32> = BTreeMap::new();
        let mut invalid_proofs_by_peer: BTreeMap<PeerId, u32> = BTreeMap::new();
        for entry in &self.invalid_proofs {
            let (peer, subnet, _) = entry.value;
            *invalid_proofs_by_subnet.entry(subnet).or_insert(0) += 1;
            *invalid_proofs_by_peer.entry(peer).or_insert(0) += 1;
        }

        let mut relay_abuse_by_subnet: BTreeMap<SubnetKey, u32> = BTreeMap::new();
        for entry in &self.relay_abuses {
            let (_, subnet, _) = entry.value;
            *relay_abuse_by_subnet.entry(subnet).or_insert(0) += 1;
        }

        let max_reorg_depth = self.reorgs.iter().map(|e| e.value).max().unwrap_or(0);

        WindowMetrics {
            total_joins: self.peer_joins.len() as u32,
            joins_by_subnet,
            total_invalid_proofs: self.invalid_proofs.len() as u32,
            invalid_proofs_by_subnet,
            invalid_proofs_by_peer,
            total_relay_abuses: self.relay_abuses.len() as u32,
            relay_abuse_by_subnet,
            max_reorg_depth,
        }
    }

    /// Total normal canonical blocks observed.
    pub fn normal_blocks_seen(&self) -> u64 {
        self.normal_blocks_seen
    }

    fn push_bounded<T>(queue: &mut VecDeque<TimedEntry<T>>, item: TimedEntry<T>, cap: usize) {
        if queue.len() >= cap {
            queue.pop_front();
        }
        queue.push_back(item);
    }

    fn prune<T>(queue: &mut VecDeque<TimedEntry<T>>, cutoff: u64) {
        while let Some(front) = queue.front() {
            if front.timestamp_secs < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
    }
}
