#![forbid(unsafe_code)]
//! Veylon Sentinel — Autonomous Deterministic Anti-AI Protocol Immune Engine.
//!
//! Purely local, deterministic, zero-central-authority anomaly detector and
//! defense controller:
//! - Zero LLM or non-deterministic heuristics in consensus or P2P.
//! - Zero latency added to normal canonical blocks.
//! - Cooldown hysteresis prevents adversaries from flapping defense levels.
//! - Memory-bounded telemetry and quarantine tables resist OOM DoS.

pub mod defense;
pub mod telemetry;

pub use defense::{
    AnchorPinMode, DefenseAction, DefenseLevel, DefenseSnapshot, QuarantineEntry, QuarantineReason,
    QuarantineTable, RotationReason,
};
pub use telemetry::{
    PeerId, ProofKind, SentinelTelemetry, SubnetKey, TelemetryEvent, WindowMetrics,
};

use serde::{Deserialize, Serialize};

/// Deterministic configuration thresholds for Veylon Sentinel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelConfig {
    /// Sliding telemetry window in seconds.
    pub window_secs: u64,
    /// Maximum stored events per telemetry queue.
    pub max_events_per_queue: usize,
    /// Baseline local peer-admission PoW difficulty bits during `Normal` posture.
    pub base_pow_bits: u8,
    /// PoW difficulty bits during `Elevated`.
    pub elevated_pow_bits: u8,
    /// PoW difficulty bits during `UnderAttack`.
    pub under_attack_pow_bits: u8,
    /// PoW difficulty bits during `Lockdown`.
    pub lockdown_pow_bits: u8,
    /// Per-subnet peer join threshold that triggers `Elevated`.
    pub subnet_join_elevated_threshold: u32,
    /// Per-subnet peer join threshold that triggers `UnderAttack` + quarantine.
    pub subnet_join_attack_threshold: u32,
    /// Per-subnet invalid proof threshold that triggers quarantine + escalation.
    pub invalid_proof_quarantine_threshold: u32,
    /// Global invalid proof threshold across all subnets triggering `Lockdown`.
    pub global_invalid_proof_lockdown_threshold: u32,
    /// Per-subnet relay abuse events triggering quarantine + stem rotation.
    pub relay_abuse_quarantine_threshold: u32,
    /// Reorg depth triggering `Elevated` + `SoftPrefer` anchor mode.
    pub reorg_elevated_depth: u32,
    /// Deep reorg depth triggering `UnderAttack` + `HardLock` anchor pinning.
    pub reorg_hard_lock_depth: u32,
    /// Quarantine duration in seconds for offending subnets.
    pub quarantine_duration_secs: u64,
    /// Hard cap on simultaneously quarantined subnets (anti-OOM DoS).
    pub max_quarantine_entries: usize,
    /// Minimum clean seconds required per step-down level (hysteresis cooldown).
    pub cooldown_secs: u64,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            window_secs: 60,
            max_events_per_queue: 4096,
            base_pow_bits: 16,
            elevated_pow_bits: 18,
            under_attack_pow_bits: 21,
            lockdown_pow_bits: 24,
            subnet_join_elevated_threshold: 8,
            subnet_join_attack_threshold: 16,
            invalid_proof_quarantine_threshold: 5,
            global_invalid_proof_lockdown_threshold: 40,
            relay_abuse_quarantine_threshold: 6,
            reorg_elevated_depth: 4,
            reorg_hard_lock_depth: 10,
            quarantine_duration_secs: 600,
            max_quarantine_entries: 2048,
            cooldown_secs: 120,
        }
    }
}

/// Autonomous deterministic Sentinel engine instance (one per node).
#[derive(Clone, Debug)]
pub struct SentinelEngine {
    config: SentinelConfig,
    telemetry: SentinelTelemetry,
    quarantines: QuarantineTable,
    level: DefenseLevel,
    pow_difficulty_bits: u8,
    anchor_pin_mode: AnchorPinMode,
    stem_epoch: u64,
    last_escalation_secs: u64,
    last_step_down_secs: u64,
}

impl SentinelEngine {
    /// Create a new Sentinel engine with the given deterministic configuration.
    pub fn new(config: SentinelConfig) -> Self {
        let base_pow = config.base_pow_bits;
        let telemetry = SentinelTelemetry::new(config.window_secs, config.max_events_per_queue);
        let quarantines = QuarantineTable::new(config.max_quarantine_entries);
        Self {
            config,
            telemetry,
            quarantines,
            level: DefenseLevel::Normal,
            pow_difficulty_bits: base_pow,
            anchor_pin_mode: AnchorPinMode::Disabled,
            stem_epoch: 0,
            last_escalation_secs: 0,
            last_step_down_secs: 0,
        }
    }

    /// Observe a telemetry event and return all deterministic `DefenseAction`s to apply.
    ///
    /// Normal canonical blocks follow the zero-overhead fast path when the engine
    /// is already `Normal`.
    pub fn observe(&mut self, event: TelemetryEvent) -> Vec<DefenseAction> {
        let now_secs = match &event {
            TelemetryEvent::NormalBlock { timestamp_secs, .. } => {
                let ts = *timestamp_secs;
                self.telemetry.record(event);
                if self.level == DefenseLevel::Normal && self.quarantines.is_empty() {
                    return Vec::new();
                }
                ts
            }
            TelemetryEvent::PeerJoin { timestamp_secs, .. }
            | TelemetryEvent::InvalidProof { timestamp_secs, .. }
            | TelemetryEvent::ReorgObserved { timestamp_secs, .. }
            | TelemetryEvent::RelayAbuse { timestamp_secs, .. } => {
                let ts = *timestamp_secs;
                self.telemetry.record(event);
                ts
            }
        };

        self.evaluate(now_secs)
    }

    /// Periodic tick to expire quarantines and step down defense levels after cooldown.
    pub fn tick(&mut self, now_secs: u64) -> Vec<DefenseAction> {
        self.evaluate(now_secs)
    }

    /// Check whether a peer from `subnet` is currently allowed to connect.
    /// Honest peers on unquarantined subnets remain allowed even during `UnderAttack`.
    pub fn is_subnet_allowed(&self, subnet: &SubnetKey, now_secs: u64) -> bool {
        !self.quarantines.is_quarantined(subnet, now_secs)
    }

    /// Immutable snapshot of current Sentinel state.
    pub fn snapshot(&self, now_secs: u64) -> DefenseSnapshot {
        DefenseSnapshot {
            level: self.level,
            pow_difficulty_bits: self.pow_difficulty_bits,
            anchor_pin_mode: self.anchor_pin_mode,
            active_quarantines: self.quarantines.active_entries(now_secs).len(),
            stem_epoch: self.stem_epoch,
            last_escalation_secs: self.last_escalation_secs,
        }
    }

    /// Current defense posture level.
    pub fn level(&self) -> DefenseLevel {
        self.level
    }

    /// Current local PoW difficulty bits for peer admission.
    pub fn pow_difficulty_bits(&self) -> u8 {
        self.pow_difficulty_bits
    }

    /// Current anchor pin mode.
    pub fn anchor_pin_mode(&self) -> AnchorPinMode {
        self.anchor_pin_mode
    }

    /// Current Dandelion++ stem rotation epoch.
    pub fn stem_epoch(&self) -> u64 {
        self.stem_epoch
    }

    /// Active quarantine table size (for bounded-memory verification).
    pub fn quarantine_table_len(&self) -> usize {
        self.quarantines.len()
    }

    /// Deterministic BLAKE3 state commitment of current Sentinel posture (for audit logs).
    pub fn posture_hash(&self, now_secs: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.sentinel.posture.v1");
        h.update(&[
            self.level as u8,
            self.pow_difficulty_bits,
            self.anchor_pin_mode as u8,
        ]);
        h.update(&self.stem_epoch.to_le_bytes());
        for entry in self.quarantines.active_entries(now_secs) {
            h.update(&entry.subnet.prefix);
            h.update(&entry.subnet.asn.to_le_bytes());
            h.update(&entry.expires_at_secs.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    fn evaluate(&mut self, now_secs: u64) -> Vec<DefenseAction> {
        let mut actions = Vec::new();
        self.quarantines.prune_expired(now_secs);
        let metrics = self.telemetry.metrics(now_secs);

        let mut target_level = DefenseLevel::Normal;
        let mut desired_anchor_mode = AnchorPinMode::Disabled;
        let mut rotate_reason: Option<RotationReason> = None;

        // 1. Evaluate Sybil join bursts per /16 + ASN subnet.
        for (&subnet, &count) in &metrics.joins_by_subnet {
            if count >= self.config.subnet_join_attack_threshold {
                target_level = target_level.max(DefenseLevel::UnderAttack);
                if self.quarantines.quarantine(
                    subnet,
                    now_secs,
                    self.config.quarantine_duration_secs,
                    QuarantineReason::SybilJoinBurst,
                ) {
                    actions.push(DefenseAction::QuarantineSubnet {
                        subnet,
                        duration_secs: self.config.quarantine_duration_secs,
                        reason: QuarantineReason::SybilJoinBurst,
                    });
                    rotate_reason.get_or_insert(RotationReason::SybilAttackDetected);
                }
            } else if count >= self.config.subnet_join_elevated_threshold {
                target_level = target_level.max(DefenseLevel::Elevated);
            }
        }

        // 2. Evaluate invalid STARK / ML-DSA proof floods.
        for (&subnet, &count) in &metrics.invalid_proofs_by_subnet {
            if count >= self.config.invalid_proof_quarantine_threshold {
                target_level = target_level.max(DefenseLevel::UnderAttack);
                if self.quarantines.quarantine(
                    subnet,
                    now_secs,
                    self.config.quarantine_duration_secs,
                    QuarantineReason::InvalidProofFlood,
                ) {
                    actions.push(DefenseAction::QuarantineSubnet {
                        subnet,
                        duration_secs: self.config.quarantine_duration_secs,
                        reason: QuarantineReason::InvalidProofFlood,
                    });
                }
            }
        }
        if metrics.total_invalid_proofs >= self.config.global_invalid_proof_lockdown_threshold {
            target_level = DefenseLevel::Lockdown;
            rotate_reason = Some(RotationReason::LockdownActivated);
        }

        // 3. Evaluate relay abuse spikes.
        for (&subnet, &count) in &metrics.relay_abuse_by_subnet {
            if count >= self.config.relay_abuse_quarantine_threshold {
                target_level = target_level.max(DefenseLevel::Elevated);
                if self.quarantines.quarantine(
                    subnet,
                    now_secs,
                    self.config.quarantine_duration_secs,
                    QuarantineReason::RelayAbuseSpike,
                ) {
                    actions.push(DefenseAction::QuarantineSubnet {
                        subnet,
                        duration_secs: self.config.quarantine_duration_secs,
                        reason: QuarantineReason::RelayAbuseSpike,
                    });
                    rotate_reason.get_or_insert(RotationReason::RelayAbuseDetected);
                }
            }
        }

        // 4. Evaluate chain reorganization storms.
        if metrics.max_reorg_depth >= self.config.reorg_hard_lock_depth {
            target_level = target_level.max(DefenseLevel::UnderAttack);
            desired_anchor_mode = AnchorPinMode::HardLock;
        } else if metrics.max_reorg_depth >= self.config.reorg_elevated_depth {
            target_level = target_level.max(DefenseLevel::Elevated);
            desired_anchor_mode = AnchorPinMode::SoftPrefer;
        }

        // 5. Apply hysteresis-protected level transitions.
        if target_level > self.level {
            let from = self.level;
            self.level = target_level;
            self.last_escalation_secs = now_secs;
            self.last_step_down_secs = now_secs;
            actions.push(DefenseAction::TransitionLevel {
                from,
                to: target_level,
            });
        } else if target_level == self.level && target_level > DefenseLevel::Normal {
            // Active threat still present: refresh escalation timestamp so cooldown cannot start early.
            self.last_escalation_secs = now_secs;
        } else if target_level < self.level {
            let reference_ts = self.last_escalation_secs.max(self.last_step_down_secs);
            if now_secs.saturating_sub(reference_ts) >= self.config.cooldown_secs {
                let from = self.level;
                let stepped = self.level.step_down();
                self.level = stepped;
                self.last_step_down_secs = now_secs;
                actions.push(DefenseAction::TransitionLevel { from, to: stepped });
            }
        }

        // 6. Synchronize PoW difficulty with effective level.
        let desired_pow = match self.level {
            DefenseLevel::Normal => self.config.base_pow_bits,
            DefenseLevel::Elevated => self.config.elevated_pow_bits,
            DefenseLevel::UnderAttack => self.config.under_attack_pow_bits,
            DefenseLevel::Lockdown => self.config.lockdown_pow_bits,
        };
        if desired_pow != self.pow_difficulty_bits {
            self.pow_difficulty_bits = desired_pow;
            actions.push(DefenseAction::SetPowDifficulty { bits: desired_pow });
        }

        // 7. Synchronize anchor pin mode (keep HardLock while UnderAttack/Lockdown if previously set).
        let effective_anchor_mode = match self.level {
            DefenseLevel::Lockdown => AnchorPinMode::HardLock,
            DefenseLevel::UnderAttack => {
                if desired_anchor_mode == AnchorPinMode::HardLock
                    || self.anchor_pin_mode == AnchorPinMode::HardLock
                {
                    AnchorPinMode::HardLock
                } else {
                    AnchorPinMode::SoftPrefer
                }
            }
            DefenseLevel::Elevated => {
                if desired_anchor_mode == AnchorPinMode::HardLock {
                    AnchorPinMode::HardLock
                } else {
                    AnchorPinMode::SoftPrefer
                }
            }
            DefenseLevel::Normal => AnchorPinMode::Disabled,
        };
        if effective_anchor_mode != self.anchor_pin_mode {
            self.anchor_pin_mode = effective_anchor_mode;
            actions.push(DefenseAction::SetAnchorPinMode {
                mode: effective_anchor_mode,
            });
        }

        // 8. Emit Dandelion++ stem rotation when triggered.
        if let Some(reason) = rotate_reason {
            self.stem_epoch = self.stem_epoch.saturating_add(1);
            actions.push(DefenseAction::RotateDandelionStem { reason });
        }

        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u8) -> PeerId {
        let mut p = [0u8; 32];
        p[0] = id;
        p
    }

    #[test]
    fn normal_traffic_stays_normal_with_zero_overhead() {
        let mut sentinel = SentinelEngine::new(SentinelConfig::default());
        let honest_a = SubnetKey::ipv4_slash16(10, 1, 64501);
        let honest_b = SubnetKey::ipv4_slash16(10, 2, 64502);

        for i in 0..50u64 {
            let actions = sentinel.observe(TelemetryEvent::NormalBlock {
                height: i + 1,
                timestamp_secs: 1_000 + i * 10,
            });
            assert!(actions.is_empty(), "normal blocks must emit zero actions");
        }

        for i in 0..4u8 {
            let a1 = sentinel.observe(TelemetryEvent::PeerJoin {
                peer_id: peer(i),
                subnet: honest_a,
                timestamp_secs: 1_500 + u64::from(i),
            });
            let a2 = sentinel.observe(TelemetryEvent::PeerJoin {
                peer_id: peer(100 + i),
                subnet: honest_b,
                timestamp_secs: 1_500 + u64::from(i),
            });
            assert!(a1.is_empty());
            assert!(a2.is_empty());
        }

        assert_eq!(sentinel.level(), DefenseLevel::Normal);
        assert_eq!(sentinel.pow_difficulty_bits(), 16);
        assert_eq!(sentinel.anchor_pin_mode(), AnchorPinMode::Disabled);
        assert!(sentinel.is_subnet_allowed(&honest_a, 1_510));
        assert!(sentinel.is_subnet_allowed(&honest_b, 1_510));
    }

    #[test]
    fn ai_sybil_subnet_burst_triggers_under_attack_and_spares_honest_peers() {
        let mut sentinel = SentinelEngine::new(SentinelConfig::default());
        let attacker = SubnetKey::ipv4_slash16(203, 0, 65000);
        let honest = SubnetKey::ipv4_slash16(198, 51, 65001);

        let mut all_actions = Vec::new();
        for i in 0..16u8 {
            let actions = sentinel.observe(TelemetryEvent::PeerJoin {
                peer_id: peer(i),
                subnet: attacker,
                timestamp_secs: 2_000 + u64::from(i),
            });
            all_actions.extend(actions);
        }

        assert_eq!(sentinel.level(), DefenseLevel::UnderAttack);
        assert_eq!(sentinel.pow_difficulty_bits(), 21);
        assert!(!sentinel.is_subnet_allowed(&attacker, 2_020));
        assert!(sentinel.is_subnet_allowed(&honest, 2_020));
        assert!(sentinel.stem_epoch() >= 1);
        assert!(all_actions.iter().any(|a| matches!(
            a,
            DefenseAction::QuarantineSubnet {
                subnet,
                reason: QuarantineReason::SybilJoinBurst,
                ..
            } if *subnet == attacker
        )));
    }

    #[test]
    fn invalid_proof_dos_burst_quarantines_attacker() {
        let mut sentinel = SentinelEngine::new(SentinelConfig::default());
        let attacker = SubnetKey::ipv4_slash16(192, 0, 65100);
        let honest = SubnetKey::ipv4_slash16(172, 16, 65101);

        let mut saw_quarantine = false;
        for i in 0..5u8 {
            let actions = sentinel.observe(TelemetryEvent::InvalidProof {
                peer_id: peer(i),
                subnet: attacker,
                kind: ProofKind::Stark,
                timestamp_secs: 3_000 + u64::from(i),
            });
            if actions.iter().any(|a| {
                matches!(
                    a,
                    DefenseAction::QuarantineSubnet {
                        subnet,
                        reason: QuarantineReason::InvalidProofFlood,
                        ..
                    } if *subnet == attacker
                )
            }) {
                saw_quarantine = true;
            }
        }

        assert!(saw_quarantine);
        assert_eq!(sentinel.level(), DefenseLevel::UnderAttack);
        assert!(!sentinel.is_subnet_allowed(&attacker, 3_010));
        assert!(sentinel.is_subnet_allowed(&honest, 3_010));
    }

    #[test]
    fn deep_reorg_triggers_anchor_pin_hard_lock() {
        let mut sentinel = SentinelEngine::new(SentinelConfig::default());

        let actions = sentinel.observe(TelemetryEvent::ReorgObserved {
            depth: 12,
            timestamp_secs: 4_000,
        });

        assert_eq!(sentinel.level(), DefenseLevel::UnderAttack);
        assert_eq!(sentinel.anchor_pin_mode(), AnchorPinMode::HardLock);
        assert!(actions.contains(&DefenseAction::SetAnchorPinMode {
            mode: AnchorPinMode::HardLock
        }));
    }

    #[test]
    fn relay_abuse_spike_quarantines_and_rotates_stem() {
        let mut sentinel = SentinelEngine::new(SentinelConfig::default());
        let abuser = SubnetKey::ipv6_slash48([0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xbb], 65200);

        let mut rotated = false;
        for i in 0..6u8 {
            let actions = sentinel.observe(TelemetryEvent::RelayAbuse {
                peer_id: peer(i),
                subnet: abuser,
                excess_bytes: 512 * 1024,
                timestamp_secs: 5_000 + u64::from(i),
            });
            if actions
                .iter()
                .any(|a| matches!(a, DefenseAction::RotateDandelionStem { .. }))
            {
                rotated = true;
            }
        }

        assert!(rotated);
        assert!(!sentinel.is_subnet_allowed(&abuser, 5_010));
        assert_eq!(sentinel.level(), DefenseLevel::Elevated);
    }

    #[test]
    fn cooldown_hysteresis_prevents_flapping_and_recovers_cleanly() {
        let config = SentinelConfig {
            window_secs: 30,
            cooldown_secs: 100,
            quarantine_duration_secs: 250,
            ..SentinelConfig::default()
        };
        let mut sentinel = SentinelEngine::new(config);
        let attacker = SubnetKey::ipv4_slash16(198, 18, 65300);

        // Escalate to UnderAttack at t=1000..1015
        for i in 0..16u8 {
            sentinel.observe(TelemetryEvent::PeerJoin {
                peer_id: peer(i),
                subnet: attacker,
                timestamp_secs: 1_000 + u64::from(i),
            });
        }
        assert_eq!(sentinel.level(), DefenseLevel::UnderAttack);

        // At t=1080 (only 65s since last escalation, < 100s cooldown), must NOT step down
        sentinel.tick(1_080);
        assert_eq!(sentinel.level(), DefenseLevel::UnderAttack);

        // At t=1120 (>100s after escalation & window clean), steps down UnderAttack -> Elevated
        sentinel.tick(1_120);
        assert_eq!(sentinel.level(), DefenseLevel::Elevated);
        assert_eq!(sentinel.pow_difficulty_bits(), 18);

        // At t=1180 (<100s since last step-down), stays Elevated
        sentinel.tick(1_180);
        assert_eq!(sentinel.level(), DefenseLevel::Elevated);

        // At t=1230 (>100s since step-down), returns cleanly to Normal
        sentinel.tick(1_230);
        assert_eq!(sentinel.level(), DefenseLevel::Normal);
        assert_eq!(sentinel.pow_difficulty_bits(), 16);
        assert_eq!(sentinel.anchor_pin_mode(), AnchorPinMode::Disabled);

        // Once quarantine duration (250s) has elapsed, subnet is unbanned
        sentinel.tick(1_300);
        assert!(sentinel.is_subnet_allowed(&attacker, 1_300));
    }

    #[test]
    fn quarantine_table_enforces_hard_memory_cap() {
        let config = SentinelConfig {
            max_quarantine_entries: 8,
            invalid_proof_quarantine_threshold: 1,
            ..SentinelConfig::default()
        };
        let mut sentinel = SentinelEngine::new(config);

        for i in 0..32u8 {
            let subnet = SubnetKey::ipv4_slash16(100, i, 65400 + u32::from(i));
            sentinel.observe(TelemetryEvent::InvalidProof {
                peer_id: peer(i),
                subnet,
                kind: ProofKind::MlDsa,
                timestamp_secs: 6_000 + u64::from(i),
            });
            assert!(sentinel.quarantine_table_len() <= 8);
        }

        assert_eq!(sentinel.quarantine_table_len(), 8);
    }
}
