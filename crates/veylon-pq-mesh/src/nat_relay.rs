//! Layer 2: Zero-central-server NAT traversal and Rotating Community Relay Ring.
//!
//! Provides:
//! - Consent-based UPnP/NAT-PMP port-mapping discovery with safe timeout fallback and
//!   hostile-LAN AutoNAT multi-peer reachability verification.
//! - DCUtR-style simultaneous UDP hole-punch coordination state machine.
//! - PoW-stamped, time-capped, and byte-capped Rotating Community Relay Ring.

use crate::kademlia::SubnetPrefix;
use crate::{MeshError, NodeIdentity, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use veylon_crypto::mldsa;

/// User consent mode for automatic router port mapping (UPnP / NAT-PMP / PCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMapMode {
    /// Prompt the operator before touching the local router.
    Ask,
    /// Attempt UPnP / NAT-PMP mapping automatically on startup.
    Auto,
    /// Never query or modify local router port mappings.
    Off,
}

/// Transport protocol for router port mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortProtocol {
    Udp,
    Tcp,
}

/// Configuration for local NAT port-mapping discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapConfig {
    pub mode: PortMapMode,
    pub local_port: u16,
    pub protocol: PortProtocol,
    pub lease_secs: u32,
    pub probe_timeout_ms: u64,
}

impl Default for PortMapConfig {
    fn default() -> Self {
        Self {
            mode: PortMapMode::Ask,
            local_port: 9545,
            protocol: PortProtocol::Udp,
            lease_secs: 3600,
            probe_timeout_ms: 400,
        }
    }
}

/// Outcome of a local UPnP/NAT-PMP discovery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMapStatus {
    Disabled,
    NeedsConsent,
    NoRouterFound,
    RouterDiscovered {
        control_location: String,
        verified_by_autonat: bool,
    },
}

/// Probe the local LAN for a UPnP IGD router via SSDP M-SEARCH with a bounded timeout.
///
/// Safe in headless/cloud/sandbox environments: falls back cleanly to `NoRouterFound`
/// if no router responds or multicast is unavailable.
pub async fn discover_port_map(cfg: &PortMapConfig) -> PortMapStatus {
    match cfg.mode {
        PortMapMode::Off => return PortMapStatus::Disabled,
        PortMapMode::Ask => return PortMapStatus::NeedsConsent,
        PortMapMode::Auto => {}
    }

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return PortMapStatus::NoRouterFound;
    };

    let msearch = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    );

    if sock
        .send_to(msearch.as_bytes(), "239.255.255.250:1900")
        .await
        .is_err()
    {
        return PortMapStatus::NoRouterFound;
    }

    let mut buf = [0u8; 2048];
    let timeout = Duration::from_millis(cfg.probe_timeout_ms.max(50));
    match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _src))) => {
            let text = String::from_utf8_lossy(&buf[..n]);
            for line in text.lines() {
                if let Some(rest) = line
                    .strip_prefix("LOCATION:")
                    .or_else(|| line.strip_prefix("location:"))
                {
                    return PortMapStatus::RouterDiscovered {
                        control_location: rest.trim().to_string(),
                        verified_by_autonat: false,
                    };
                }
            }
            PortMapStatus::NoRouterFound
        }
        _ => PortMapStatus::NoRouterFound,
    }
}

/// Signed AutoNAT reachability confirmation from an independent remote peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoNatConfirmation {
    pub observer_peer_id: PeerId,
    pub observer_mldsa_pk: Vec<u8>,
    pub observed_addr: SocketAddr,
    pub target_peer_id: PeerId,
    pub timestamp_secs: u64,
    pub signature: Vec<u8>,
}

impl AutoNatConfirmation {
    /// Sign a reachability confirmation for `target_peer_id` at `observed_addr`.
    pub fn sign(
        observer: &NodeIdentity,
        target_peer_id: PeerId,
        observed_addr: SocketAddr,
        timestamp_secs: u64,
    ) -> Self {
        let msg = Self::signing_payload(
            observer.peer_id(),
            target_peer_id,
            observed_addr,
            timestamp_secs,
        );
        let signature = observer.sign(&msg);
        Self {
            observer_peer_id: observer.peer_id(),
            observer_mldsa_pk: observer.public_key().to_vec(),
            observed_addr,
            target_peer_id,
            timestamp_secs,
            signature,
        }
    }

    /// Verify the ML-DSA-65 signature and PeerID binding.
    pub fn verify(&self) -> bool {
        if PeerId::from_mldsa_pk(&self.observer_mldsa_pk) != self.observer_peer_id {
            return false;
        }
        let msg = Self::signing_payload(
            self.observer_peer_id,
            self.target_peer_id,
            self.observed_addr,
            self.timestamp_secs,
        );
        mldsa::verify(&self.observer_mldsa_pk, &msg, &self.signature)
    }

    fn signing_payload(
        observer: PeerId,
        target: PeerId,
        addr: SocketAddr,
        timestamp_secs: u64,
    ) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.autonat.confirm.v1");
        h.update(observer.as_bytes());
        h.update(target.as_bytes());
        h.update(addr.to_string().as_bytes());
        h.update(&timestamp_secs.to_be_bytes());
        h.finalize().as_bytes().to_vec()
    }
}

/// Hostile-LAN AutoNAT verifier requiring at least `quorum` independent peers to agree
/// on an observed external address before trusting a router-reported IP.
pub struct AutoNatVerifier {
    local_peer_id: PeerId,
    quorum: usize,
    confirmations: HashMap<SocketAddr, HashSet<PeerId>>,
}

impl AutoNatVerifier {
    pub fn new(local_peer_id: PeerId, quorum: usize) -> Self {
        Self {
            local_peer_id,
            quorum: quorum.max(2),
            confirmations: HashMap::new(),
        }
    }

    /// Record a signed confirmation and return `Some(addr)` once quorum is reached.
    pub fn record(&mut self, conf: &AutoNatConfirmation) -> Result<Option<SocketAddr>, MeshError> {
        if conf.target_peer_id != self.local_peer_id || conf.observer_peer_id == self.local_peer_id
        {
            return Err(MeshError::HolePunch(
                "invalid AutoNAT target/observer".to_string(),
            ));
        }
        if !conf.verify() {
            return Err(MeshError::InvalidSignature);
        }
        let entry = self.confirmations.entry(conf.observed_addr).or_default();
        entry.insert(conf.observer_peer_id);
        if entry.len() >= self.quorum {
            Ok(Some(conf.observed_addr))
        } else {
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// DCUtR-style simultaneous UDP hole-punch coordination
// ---------------------------------------------------------------------------

/// Step 1 message sent by the initiator through a volunteer relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolePunchConnect {
    pub initiator: PeerId,
    pub candidates: Vec<SocketAddr>,
    pub sent_at_ms: u64,
}

/// Step 2 message returned by the responder to synchronize simultaneous UDP punches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolePunchSync {
    pub responder: PeerId,
    pub candidates: Vec<SocketAddr>,
    pub echoed_sent_at_ms: u64,
    pub responder_now_ms: u64,
}

/// State machine for DCUtR simultaneous UDP hole punching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HolePunchState {
    Idle,
    ConnectSent {
        sent_at_ms: u64,
    },
    PunchScheduled {
        target: SocketAddr,
        rtt_ms: u64,
        punch_at_ms: u64,
    },
    Connected {
        direct_addr: SocketAddr,
    },
    Failed(String),
}

/// Coordinates RTT measurement and simultaneous punch timing between two NATted peers.
pub struct HolePunchCoordinator {
    local_peer: PeerId,
    state: HolePunchState,
}

impl HolePunchCoordinator {
    pub fn new(local_peer: PeerId) -> Self {
        Self {
            local_peer,
            state: HolePunchState::Idle,
        }
    }

    pub fn state(&self) -> &HolePunchState {
        &self.state
    }

    /// Initiator: build `HolePunchConnect` with local external address candidates.
    pub fn initiate(
        &mut self,
        candidates: Vec<SocketAddr>,
        now_ms: u64,
    ) -> Result<HolePunchConnect, MeshError> {
        if candidates.is_empty() {
            return Err(MeshError::HolePunch(
                "no address candidates supplied".to_string(),
            ));
        }
        self.state = HolePunchState::ConnectSent { sent_at_ms: now_ms };
        Ok(HolePunchConnect {
            initiator: self.local_peer,
            candidates,
            sent_at_ms: now_ms,
        })
    }

    /// Responder: handle `HolePunchConnect` and return `HolePunchSync` while scheduling punch.
    pub fn on_connect(
        &mut self,
        connect: &HolePunchConnect,
        local_candidates: Vec<SocketAddr>,
        estimated_rtt_ms: u64,
        now_ms: u64,
    ) -> Result<HolePunchSync, MeshError> {
        let Some(&target) = connect.candidates.first() else {
            return Err(MeshError::HolePunch(
                "connect has no candidates".to_string(),
            ));
        };
        if local_candidates.is_empty() {
            return Err(MeshError::HolePunch(
                "responder has no candidates".to_string(),
            ));
        }
        let half_rtt = estimated_rtt_ms / 2;
        self.state = HolePunchState::PunchScheduled {
            target,
            rtt_ms: estimated_rtt_ms,
            punch_at_ms: now_ms.saturating_add(half_rtt),
        };
        Ok(HolePunchSync {
            responder: self.local_peer,
            candidates: local_candidates,
            echoed_sent_at_ms: connect.sent_at_ms,
            responder_now_ms: now_ms,
        })
    }

    /// Initiator: handle `HolePunchSync`, compute exact RTT and half-RTT punch timestamp.
    pub fn on_sync(&mut self, sync: &HolePunchSync, now_ms: u64) -> Result<SocketAddr, MeshError> {
        let HolePunchState::ConnectSent { sent_at_ms } = self.state else {
            return Err(MeshError::HolePunch(
                "unexpected HolePunchSync in current state".to_string(),
            ));
        };
        if sync.echoed_sent_at_ms != sent_at_ms {
            return Err(MeshError::HolePunch(
                "echoed timestamp mismatch".to_string(),
            ));
        }
        let Some(&target) = sync.candidates.first() else {
            return Err(MeshError::HolePunch("sync has no candidates".to_string()));
        };
        let rtt_ms = now_ms.saturating_sub(sent_at_ms);
        let punch_at_ms = now_ms.saturating_add(rtt_ms / 2);
        self.state = HolePunchState::PunchScheduled {
            target,
            rtt_ms,
            punch_at_ms,
        };
        Ok(target)
    }

    /// Transition to `Connected` once direct VEYPQ/2 traffic succeeds over the punched socket.
    pub fn mark_connected(&mut self, direct_addr: SocketAddr) {
        self.state = HolePunchState::Connected { direct_addr };
    }

    /// Transition to `Failed` if hole punching timed out.
    pub fn mark_failed(&mut self, reason: impl Into<String>) {
        self.state = HolePunchState::Failed(reason.into());
    }
}

// ---------------------------------------------------------------------------
// Rotating Community Relay Ring (PoW-stamped, TTL- and byte-capped)
// ---------------------------------------------------------------------------

/// Lightweight BLAKE3 PoW micropuzzle required to reserve a volunteer relay slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPowTicket {
    pub relay_peer_id: PeerId,
    pub requester_peer_id: PeerId,
    pub minute_bucket: u64,
    pub nonce: u64,
    pub hash: [u8; 32],
}

impl RelayPowTicket {
    /// Compute the PoW hash for a relay reservation tuple.
    pub fn compute_hash(
        relay_peer_id: PeerId,
        requester_peer_id: PeerId,
        minute_bucket: u64,
        nonce: u64,
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.relay.pow.v1");
        h.update(relay_peer_id.as_bytes());
        h.update(requester_peer_id.as_bytes());
        h.update(&minute_bucket.to_be_bytes());
        h.update(&nonce.to_be_bytes());
        *h.finalize().as_bytes()
    }

    /// Mine a valid relay PoW ticket with at least `difficulty_bits` leading zero bits.
    pub fn mine(
        relay_peer_id: PeerId,
        requester_peer_id: PeerId,
        now_secs: u64,
        difficulty_bits: u32,
    ) -> Self {
        let minute_bucket = now_secs / 60;
        let mut nonce = 0u64;
        loop {
            let hash = Self::compute_hash(relay_peer_id, requester_peer_id, minute_bucket, nonce);
            if leading_zero_bits(&hash) >= difficulty_bits {
                return Self {
                    relay_peer_id,
                    requester_peer_id,
                    minute_bucket,
                    nonce,
                    hash,
                };
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    /// Verify PoW ticket validity against the current or previous minute bucket.
    pub fn verify(
        &self,
        expected_relay: PeerId,
        expected_requester: PeerId,
        now_secs: u64,
        difficulty_bits: u32,
    ) -> bool {
        if self.relay_peer_id != expected_relay || self.requester_peer_id != expected_requester {
            return false;
        }
        let current_bucket = now_secs / 60;
        if self.minute_bucket != current_bucket
            && self.minute_bucket != current_bucket.saturating_sub(1)
        {
            return false;
        }
        let expected_hash = Self::compute_hash(
            self.relay_peer_id,
            self.requester_peer_id,
            self.minute_bucket,
            self.nonce,
        );
        expected_hash == self.hash && leading_zero_bits(&self.hash) >= difficulty_bits
    }
}

/// Anti-abuse configuration for a volunteer Community Relay Ring node.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RelayConfig {
    /// Maximum concurrent active relay reservations (default: 16).
    pub max_reservations: usize,
    /// Hard time-to-live per reservation in seconds (default: 30s).
    pub ttl_secs: u64,
    /// Maximum opaque ciphertext bytes relayed per reservation (default: 2 MiB).
    pub max_bytes_per_slot: u64,
    /// Maximum concurrent reservations from a single PeerID (default: 1).
    pub max_per_peer: usize,
    /// Maximum concurrent reservations from a single /16 IPv4 or /48 IPv6 subnet (default: 2).
    pub max_per_subnet: usize,
    /// Required leading zero bits on `RelayPowTicket` (default: 8).
    pub pow_difficulty_bits: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_reservations: 16,
            ttl_secs: 30,
            max_bytes_per_slot: 2 * 1024 * 1024,
            max_per_peer: 1,
            max_per_subnet: 2,
            pow_difficulty_bits: 8,
        }
    }
}

/// An active, bounded relay reservation slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayReservation {
    pub requester: PeerId,
    pub requester_ip: IpAddr,
    pub created_at_secs: u64,
    pub expires_at_secs: u64,
    pub bytes_forwarded: u64,
}

/// Candidate volunteer relay metadata used for ASN- and subnet-diverse rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayCandidate {
    pub peer_id: PeerId,
    pub addr: SocketAddr,
    pub asn: u32,
}

/// Volunteer relay reservation manager enforcing PoW, TTL, byte, and subnet caps.
pub struct CommunityRelayRing {
    local_peer_id: PeerId,
    config: RelayConfig,
    slots: HashMap<PeerId, RelayReservation>,
}

impl CommunityRelayRing {
    pub fn new(local_peer_id: PeerId, config: RelayConfig) -> Self {
        Self {
            local_peer_id,
            config,
            slots: HashMap::new(),
        }
    }

    /// Evict all reservations whose TTL has expired at `now_secs`.
    pub fn evict_expired(&mut self, now_secs: u64) -> usize {
        let before = self.slots.len();
        self.slots.retain(|_, r| now_secs < r.expires_at_secs);
        before - self.slots.len()
    }

    /// Number of currently active (non-expired) reservations.
    pub fn active_count(&self) -> usize {
        self.slots.len()
    }

    /// Reserve a time- and byte-capped relay slot after verifying the requester's PoW ticket.
    pub fn reserve(
        &mut self,
        requester: PeerId,
        requester_ip: IpAddr,
        ticket: &RelayPowTicket,
        now_secs: u64,
    ) -> Result<RelayReservation, MeshError> {
        self.evict_expired(now_secs);

        if !ticket.verify(
            self.local_peer_id,
            requester,
            now_secs,
            self.config.pow_difficulty_bits,
        ) {
            return Err(MeshError::InvalidPow(
                "invalid relay PoW ticket".to_string(),
            ));
        }

        if self.slots.contains_key(&requester) {
            let count = 1usize;
            if count >= self.config.max_per_peer {
                return Err(MeshError::RelayRejected(
                    "per-peer reservation limit reached".to_string(),
                ));
            }
        }

        let subnet = SubnetPrefix::from_ip(requester_ip);
        let subnet_count = self
            .slots
            .values()
            .filter(|r| SubnetPrefix::from_ip(r.requester_ip) == subnet)
            .count();
        if subnet_count >= self.config.max_per_subnet {
            return Err(MeshError::RelayRejected(
                "per-subnet reservation limit reached".to_string(),
            ));
        }

        if self.slots.len() >= self.config.max_reservations {
            return Err(MeshError::RelayRejected(
                "relay ring capacity reached".to_string(),
            ));
        }

        let reservation = RelayReservation {
            requester,
            requester_ip,
            created_at_secs: now_secs,
            expires_at_secs: now_secs.saturating_add(self.config.ttl_secs),
            bytes_forwarded: 0,
        };
        self.slots.insert(requester, reservation.clone());
        Ok(reservation)
    }

    /// Account for opaque ciphertext bytes forwarded on an active reservation.
    /// Rejects and evicts the slot if the TTL or byte cap is exceeded.
    pub fn forward_bytes(
        &mut self,
        requester: &PeerId,
        bytes: u64,
        now_secs: u64,
    ) -> Result<u64, MeshError> {
        self.evict_expired(now_secs);

        let Some(slot) = self.slots.get_mut(requester) else {
            return Err(MeshError::RelayRejected(
                "reservation missing or expired".to_string(),
            ));
        };

        let next_total = slot.bytes_forwarded.saturating_add(bytes);
        if next_total > self.config.max_bytes_per_slot {
            self.slots.remove(requester);
            return Err(MeshError::RelayRejected(
                "relay byte cap exceeded".to_string(),
            ));
        }
        slot.bytes_forwarded = next_total;
        Ok(next_total)
    }

    /// Select up to `count` volunteer relays from distinct `/16`/`/48` subnets and ASNs.
    pub fn select_diverse_relays(
        candidates: &[RelayCandidate],
        count: usize,
    ) -> Vec<RelayCandidate> {
        let mut chosen = Vec::with_capacity(count);
        let mut used_subnets = HashSet::new();
        let mut used_asns = HashSet::new();
        for c in candidates {
            if chosen.len() >= count {
                break;
            }
            let subnet = SubnetPrefix::from_ip(c.addr.ip());
            if used_subnets.contains(&subnet) || used_asns.contains(&c.asn) {
                continue;
            }
            used_subnets.insert(subnet);
            used_asns.insert(c.asn);
            chosen.push(c.clone());
        }
        chosen
    }
}

pub(crate) fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut zeros = 0u32;
    for &b in hash {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros
}
