//! Deterministic defense state machine, quarantine table, and action outputs.

use crate::telemetry::SubnetKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Ordered defense posture levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DefenseLevel {
    Normal = 0,
    Elevated = 1,
    UnderAttack = 2,
    Lockdown = 3,
}

impl DefenseLevel {
    /// Step down exactly one defense level for hysteresis-protected cooldown.
    pub const fn step_down(self) -> Self {
        match self {
            Self::Normal => Self::Normal,
            Self::Elevated => Self::Normal,
            Self::UnderAttack => Self::Elevated,
            Self::Lockdown => Self::UnderAttack,
        }
    }
}

/// Outbound anchor pinning mode protecting `anchors.json` peers during Eclipse or reorg storms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnchorPinMode {
    Disabled,
    SoftPrefer,
    HardLock,
}

/// Reason a subnet was temporarily quarantined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuarantineReason {
    SybilJoinBurst,
    InvalidProofFlood,
    RelayAbuseSpike,
}

/// Reason a Dandelion++ stem rotation was triggered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationReason {
    SybilAttackDetected,
    RelayAbuseDetected,
    LockdownActivated,
}

/// Active subnet quarantine entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub subnet: SubnetKey,
    pub expires_at_secs: u64,
    pub reason: QuarantineReason,
}

/// Deterministic action emitted by Sentinel for the node networking/consensus layers to enforce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefenseAction {
    TransitionLevel {
        from: DefenseLevel,
        to: DefenseLevel,
    },
    SetPowDifficulty {
        bits: u8,
    },
    QuarantineSubnet {
        subnet: SubnetKey,
        duration_secs: u64,
        reason: QuarantineReason,
    },
    RotateDandelionStem {
        reason: RotationReason,
    },
    SetAnchorPinMode {
        mode: AnchorPinMode,
    },
}

/// Immutable snapshot of the Sentinel defense state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenseSnapshot {
    pub level: DefenseLevel,
    pub pow_difficulty_bits: u8,
    pub anchor_pin_mode: AnchorPinMode,
    pub active_quarantines: usize,
    pub stem_epoch: u64,
    pub last_escalation_secs: u64,
}

/// Bounded subnet quarantine table protecting against memory-exhaustion DoS.
#[derive(Clone, Debug)]
pub struct QuarantineTable {
    max_entries: usize,
    entries: BTreeMap<SubnetKey, QuarantineEntry>,
}

impl QuarantineTable {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: BTreeMap::new(),
        }
    }

    /// Evict expired quarantines as of `now_secs`.
    pub fn prune_expired(&mut self, now_secs: u64) {
        self.entries
            .retain(|_, entry| entry.expires_at_secs > now_secs);
    }

    /// Insert or extend a quarantine entry, enforcing the hard table cap.
    /// Returns `true` if this is a new quarantine or an extension.
    pub fn quarantine(
        &mut self,
        subnet: SubnetKey,
        now_secs: u64,
        duration_secs: u64,
        reason: QuarantineReason,
    ) -> bool {
        self.prune_expired(now_secs);
        let expires_at_secs = now_secs.saturating_add(duration_secs);

        if let Some(existing) = self.entries.get_mut(&subnet) {
            if expires_at_secs > existing.expires_at_secs {
                existing.expires_at_secs = expires_at_secs;
                existing.reason = reason;
                return true;
            }
            return false;
        }

        if self.entries.len() >= self.max_entries {
            // Deterministically evict the earliest-expiring entry (tie-broken by SubnetKey order).
            if let Some((&evict_key, _)) = self
                .entries
                .iter()
                .min_by_key(|(k, v)| (v.expires_at_secs, **k))
            {
                self.entries.remove(&evict_key);
            }
        }

        self.entries.insert(
            subnet,
            QuarantineEntry {
                subnet,
                expires_at_secs,
                reason,
            },
        );
        true
    }

    /// Check whether a subnet is currently quarantined at `now_secs`.
    pub fn is_quarantined(&self, subnet: &SubnetKey, now_secs: u64) -> bool {
        self.entries
            .get(subnet)
            .is_some_and(|e| e.expires_at_secs > now_secs)
    }

    /// Number of currently stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the quarantine table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Active entries snapshot.
    pub fn active_entries(&self, now_secs: u64) -> Vec<QuarantineEntry> {
        self.entries
            .values()
            .filter(|e| e.expires_at_secs > now_secs)
            .copied()
            .collect()
    }
}
