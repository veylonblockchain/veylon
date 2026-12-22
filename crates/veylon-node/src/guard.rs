//! Isolation and fork guard.
//!
//! It never changes what is a valid block or which chain wins (no consensus change). It only decides
//! whether this node hands out mining work, and says in plain words what its view of the network is:
//!
//! * `synced`   - in contact with other nodes and no heavier chain is known
//! * `syncing`  - another node has a heavier chain that is being fetched
//! * `isolated` - no other node has answered for longer than the grace period (or none yet)
//! * `forked`   - a heavier chain exists that this node may not switch to by itself
//!
//! Mining is paused in every state except `synced`, unless the owner set a time-limited override.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    /// absent = on for mainnet and testnet, off for local development chains
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// seconds without an answer from any node before this node counts as isolated
    pub isolated_after_s: u64,
    /// minutes without a new block before a "stale tip" warning (warning only: if every miner
    /// stopped because no block came, no block would ever come again)
    pub stale_tip_minutes: u64,
    /// mine anyway for this many minutes after start, even while isolated (0 = never; loud warning)
    pub override_minutes: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig { enabled: None, isolated_after_s: 90, stale_tip_minutes: 10, override_minutes: 0 }
    }
}

/// A heavier chain seen for this long counts as "behind" even if it is not clearly longer.
const BEHIND_GRACE: Duration = Duration::from_secs(8);
/// A claim of a heavier chain that brought no blocks is ignored this long (a lying node must not
/// be able to stop everybody else's mining).
const DISTRUST: Duration = Duration::from_secs(600);
const STRIKES: u32 = 10;
const FORK_MEMORY: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Inner {
    enabled: bool,
    cfg: GuardConfig,
    override_until: Option<Instant>,
    last_contact: Option<Instant>,
    /// node address -> (chain work, height, when it said so)
    peers: HashMap<String, (u128, u64, Instant)>,
    /// node address -> (failed claims, last one)
    distrust: HashMap<String, (u32, Instant)>,
    behind_since: Option<Instant>,
    forked: Option<(Instant, String)>,
    last_state: &'static str,
}

#[derive(Default)]
pub struct Guard(Mutex<Inner>);

#[derive(Debug, Clone, PartialEq)]
pub struct Health {
    pub state: &'static str,
    pub warning: Option<String>,
    pub mining_allowed: bool,
    pub overridden: bool,
    pub peers: usize,
    pub best_peer_height: u64,
    pub best_peer_work: u128,
    pub seconds_since_peer: Option<u64>,
    pub tip_age_s: u64,
    pub stale_tip: bool,
}

impl Health {
    pub fn json(&self, height: u64, work: u128) -> Value {
        json!({
            "state": self.state, "warning": self.warning, "mining_allowed": self.mining_allowed, "override": self.overridden,
            "peers_answering": self.peers, "local_height": height, "local_work": work.to_string(),
            "best_peer_height": self.best_peer_height, "best_peer_work": self.best_peer_work.to_string(),
            "seconds_since_peer": self.seconds_since_peer, "tip_age_s": self.tip_age_s, "stale_tip": self.stale_tip,
        })
    }
}

impl Guard {
    /// `public_chain`: mainnet or testnet, where the guard is on unless the config says otherwise.
    pub fn configure(&self, cfg: &GuardConfig, public_chain: bool, now: Instant) {
        let mut g = self.0.lock().unwrap();
        g.enabled = cfg.enabled.unwrap_or(public_chain);
        let minutes = std::env::var("QV_MINE_ISOLATED_MINUTES").ok().and_then(|v| v.parse().ok()).unwrap_or(cfg.override_minutes).min(24 * 60);
        g.override_until = (minutes > 0).then(|| now + Duration::from_secs(minutes * 60));
        g.cfg = cfg.clone();
    }

    /// A node of the same chain answered with its height and total work.
    pub fn report(&self, peer: &str, work: u128, height: u64, now: Instant) {
        let mut g = self.0.lock().unwrap();
        g.last_contact = Some(now);
        g.peers.insert(peer.to_string(), (work, height, now));
    }

    /// Blocks are arriving from this node (a long catch-up must not look like isolation).
    pub fn contact(&self, peer: &str, now: Instant) {
        let mut g = self.0.lock().unwrap();
        g.last_contact = Some(now);
        if let Some(p) = g.peers.get_mut(peer) {
            p.2 = now;
        }
    }

    /// The node claimed a heavier chain but fetching from it did not deliver it. Ten strikes (a slow
    /// line) or three failed full reads (weight 4) and its claims are ignored for a while.
    pub fn unproven(&self, peer: &str, weight: u32, now: Instant) {
        let mut g = self.0.lock().unwrap();
        let s = g.distrust.entry(peer.to_string()).or_insert((0, now));
        *s = (s.0.saturating_add(weight), now);
    }

    /// The node delivered what it claimed.
    pub fn proven(&self, peer: &str) {
        self.0.lock().unwrap().distrust.remove(peer);
    }

    /// A heavier chain that cannot be adopted automatically (beyond the reorg limit).
    pub fn forked(&self, reason: String, now: Instant) {
        self.0.lock().unwrap().forked = Some((now, reason));
    }

    pub fn assess(&self, now: Instant, my_work: u128, my_height: u64, tip_time_ms: u64, now_ms: u64) -> Health {
        let mut g = self.0.lock().unwrap();
        let fresh = Duration::from_secs(g.cfg.isolated_after_s.max(10));
        g.peers.retain(|_, p| now.saturating_duration_since(p.2) <= fresh);
        g.distrust.retain(|_, s| now.saturating_duration_since(s.1) < DISTRUST);
        let best = g.peers.iter().filter(|(a, _)| g.distrust.get(*a).is_none_or(|s| s.0 < STRIKES)).map(|(_, p)| (p.0, p.1)).max().unwrap_or((0, 0));
        let heavier = best.0 > my_work;
        g.behind_since = if heavier { Some(g.behind_since.unwrap_or(now)) } else { None };
        if !g.peers.is_empty() && !g.peers.values().any(|p| p.0 > my_work) {
            g.forked = None;
        }
        if g.forked.as_ref().is_some_and(|(t, _)| now.saturating_duration_since(*t) >= FORK_MEMORY) {
            g.forked = None;
        }
        let since = g.last_contact.map(|t| now.saturating_duration_since(t));
        let behind = heavier && (best.1 >= my_height + 3 || g.behind_since.is_some_and(|t| now.saturating_duration_since(t) >= BEHIND_GRACE));
        let tip_age_s = if my_height == 0 { 0 } else { now_ms.saturating_sub(tip_time_ms) / 1000 };
        let stale_tip = my_height > 0 && tip_age_s >= g.cfg.stale_tip_minutes.max(1) * 60;
        let (state, mut warning): (&'static str, Option<String>) = if since.map(|s| s > fresh).unwrap_or(true) {
            let text = match since {
                Some(s) => format!("isolated: no other node has answered for {} s. Mining is paused because new blocks would likely be thrown away. Reconnecting automatically.", s.as_secs()),
                None => "isolated: no other node has answered yet. Mining waits until the node is connected and up to date.".to_string(),
            };
            ("isolated", Some(text))
        } else if let Some((_, reason)) = &g.forked {
            ("forked", Some(format!("forked: {reason}. Mining is paused. This node cannot switch chains by itself this far back: resync it (docs/FINALITY.md).")))
        } else if behind {
            ("syncing", Some(format!("syncing: another node has a heavier chain (its block {}, yours {my_height}). Mining resumes after catching up.", best.1)))
        } else {
            ("synced", None)
        };
        if state == "synced" && stale_tip {
            warning = Some(format!("stale tip: no new block for {} minutes. Check that the network is producing blocks.", tip_age_s / 60));
        }
        let overridden = g.enabled && g.override_until.is_some_and(|u| now < u) && state != "synced";
        if overridden {
            warning = Some(format!("OVERRIDE: mining although {state}. Blocks and rewards found now are likely to be lost. {}", warning.unwrap_or_default()));
        }
        Health {
            state, warning, overridden,
            mining_allowed: !g.enabled || state == "synced" || overridden,
            peers: g.peers.len(), best_peer_height: best.1, best_peer_work: best.0,
            seconds_since_peer: since.map(|s| s.as_secs()), tip_age_s, stale_tip,
        }
    }

    /// The new state, once, when it changes (for the log).
    pub fn changed(&self, h: &Health) -> bool {
        let mut g = self.0.lock().unwrap();
        let changed = g.last_state != h.state;
        g.last_state = h.state;
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(cfg: GuardConfig) -> (Guard, Instant) {
        let g = Guard::default();
        let t = Instant::now();
        g.configure(&cfg, true, t);
        (g, t)
    }
    fn at(t: Instant, s: u64) -> Instant {
        t + Duration::from_secs(s)
    }

    #[test]
    fn mining_waits_for_the_first_answer_and_pauses_after_the_grace_period() {
        let (g, t) = on(GuardConfig::default());
        let h = g.assess(t, 100, 10, 0, 1_000);
        assert_eq!((h.state, h.mining_allowed), ("isolated", false));
        g.report("a", 100, 10, t);
        assert_eq!(g.assess(at(t, 89), 100, 10, 0, 1_000).state, "synced");
        let h = g.assess(at(t, 91), 100, 10, 0, 1_000);
        assert_eq!((h.state, h.mining_allowed, h.peers), ("isolated", false, 0));
        g.report("a", 100, 10, at(t, 120));
        assert!(g.assess(at(t, 121), 100, 10, 0, 1_000).mining_allowed, "resumes by itself");
    }

    #[test]
    fn a_heavier_chain_pauses_mining_even_when_it_is_shorter() {
        let (g, t) = on(GuardConfig::default());
        g.report("seed", 500, 1766, t);
        assert_eq!(g.assess(t, 400, 4026, 0, 1_000).state, "synced", "a heavier claim gets a few seconds");
        g.report("seed", 500, 1766, at(t, 9));
        let h = g.assess(at(t, 9), 400, 4026, 0, 1_000);
        assert_eq!((h.state, h.mining_allowed), ("syncing", false));
        assert_eq!(g.assess(at(t, 12), 500, 1766, 0, 1_000).state, "synced");
        g.report("seed", 900, 1800, at(t, 13));
        assert_eq!(g.assess(at(t, 13), 500, 1766, 0, 1_000).state, "syncing", "far ahead: at once");
    }

    #[test]
    fn a_claim_without_blocks_is_ignored_and_a_deep_fork_stops_mining() {
        let (g, t) = on(GuardConfig::default());
        g.report("liar", u128::MAX, 1_000_000, t);
        g.report("good", 100, 10, t);
        for _ in 0..3 {
            g.unproven("liar", 4, t);
        }
        assert_eq!(g.assess(at(t, 20), 100, 10, 0, 1_000).state, "synced");
        g.forked("a heavier chain split off more than 100 blocks ago".into(), at(t, 21));
        g.report("good", 200, 300, at(t, 21));
        let h = g.assess(at(t, 21), 100, 10, 0, 1_000);
        assert_eq!((h.state, h.mining_allowed), ("forked", false));
    }

    #[test]
    fn stale_tip_only_warns_and_the_override_is_time_limited() {
        let (g, t) = on(GuardConfig { override_minutes: 1, ..Default::default() });
        let h = g.assess(at(t, 30), 1, 5, 0, 3_600_000);
        assert!(h.mining_allowed && h.overridden && h.warning.unwrap().starts_with("OVERRIDE"));
        assert!(!g.assess(at(t, 61), 1, 5, 0, 3_600_000).mining_allowed);
        g.report("a", 1, 5, at(t, 62));
        let h = g.assess(at(t, 62), 1, 5, 0, 3_600_000);
        assert!(h.stale_tip && h.mining_allowed && h.warning.unwrap().starts_with("stale tip"));
    }

    #[test]
    fn off_for_development_chains_unless_asked() {
        let g = Guard::default();
        let t = Instant::now();
        g.configure(&GuardConfig::default(), false, t);
        assert!(g.assess(t, 1, 1, 0, 0).mining_allowed);
        g.configure(&GuardConfig { enabled: Some(true), ..Default::default() }, false, t);
        assert!(!g.assess(t, 1, 1, 0, 0).mining_allowed);
    }
}
