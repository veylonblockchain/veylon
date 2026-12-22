//! Extensible standards: every VRC token standard, tx type family and VM opcode set is a
//! *versioned module* with a permanent ID. New modules / versions arrive via a QIP and a
//! miner-signalled deployment; an activated module version is never removed or changed
//! (backward-compatibility guarantee, docs/UPGRADEABILITY.md). Status is computed from chain
//! state, so every node agrees on what is live.

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Stage {
    /// consensus rules live from genesis of testnet-v2
    Genesis,
    /// code exists; needs its deployment to be signalled active
    Deployable,
    /// specification only (docs/standards); no consensus code yet
    Spec,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Module {
    /// permanent identifier, e.g. "VRC-1"
    pub id: &'static str,
    pub version: u16,
    pub name: &'static str,
    pub stage: Stage,
    /// deployment name in veylon_state::POW_DEPLOYMENTS (Deployable only)
    pub deployment: Option<&'static str>,
    /// QIP that defines it
    pub qip: &'static str,
}

pub const MODULES: &[Module] = &[
    Module { id: "VRC-1", version: 1, name: "Fungible token (native, fixed supply)", stage: Stage::Genesis, deployment: None, qip: "QIP-0001" },
    Module { id: "VRC-2", version: 1, name: "Non-fungible token", stage: Stage::Spec, deployment: None, qip: "QIP-0002" },
    Module { id: "VRC-3", version: 1, name: "Multi-token", stage: Stage::Spec, deployment: None, qip: "QIP-0003" },
    Module { id: "VRC-4", version: 1, name: "RWA / compliance token", stage: Stage::Spec, deployment: None, qip: "QIP-0004" },
    Module { id: "VRC-5", version: 1, name: "Shielded (private) token", stage: Stage::Spec, deployment: None, qip: "QIP-0005" },
    Module { id: "VRC-6", version: 1, name: "Soulbound / attestation", stage: Stage::Spec, deployment: None, qip: "QIP-0006" },
    Module { id: "VRC-7", version: 1, name: "L2/L3 anchor and bridge", stage: Stage::Genesis, deployment: None, qip: "QIP-0007" },
    Module { id: "SIG-SLH-DSA", version: 1, name: "SLH-DSA-SHAKE-128s signatures (FIPS 205)", stage: Stage::Deployable, deployment: Some("alg-slh-dsa-shake-128s"), qip: "QIP-0010" },
    Module { id: "SIG-HYBRID", version: 1, name: "Hybrid ML-DSA-65 + SLH-DSA signatures", stage: Stage::Deployable, deployment: Some("alg-hybrid-mldsa65-slhdsa128s"), qip: "QIP-0011" },
    Module { id: "KEY-MIGRATE", version: 1, name: "Key-migration transaction", stage: Stage::Genesis, deployment: None, qip: "QIP-0012" },
    // Test chains only until the owner decides otherwise (QIP-0021).
    Module { id: "HANDLE", version: 1, name: "Short names vey1@name (free first claim)", stage: Stage::Deployable, deployment: Some(crate::handle::HANDLE_DEPLOYMENT), qip: "QIP-0021" },
    Module { id: "PURSE", version: 1, name: "Offline payment purses (test chains)", stage: Stage::Deployable, deployment: Some(crate::purse::PURSE_DEPLOYMENT), qip: "QIP-0026" },
    Module { id: "VM-WASM", version: 1, name: "WASM contract VM", stage: Stage::Spec, deployment: None, qip: "QIP-0020" },
];

pub fn find(id: &str, version: u16) -> Option<&'static Module> {
    MODULES.iter().find(|m| m.id == id && m.version == version)
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_ids_unique() {
        let mut s = std::collections::HashSet::new();
        for m in super::MODULES {
            assert!(s.insert((m.id, m.version)));
            assert_eq!(m.deployment.is_some(), m.stage == super::Stage::Deployable);
        }
        assert!(super::find("VRC-1", 1).is_some());
    }

    /// P2a: every VRC standard named in the registry has a written definition in docs/standards/.
    #[test]
    fn every_vrc_module_has_a_spec() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/standards");
        for m in super::MODULES.iter().filter(|m| m.id.starts_with("VRC-")) {
            let f = root.join(format!("{}.md", m.id));
            let txt = std::fs::read_to_string(&f).unwrap_or_else(|_| panic!("{} has no spec at {}", m.id, f.display()));
            assert!(txt.starts_with(&format!("# {} v{}", m.id, m.version)), "{}: spec header", m.id);
            assert!(txt.contains(m.qip), "{}: spec must name {}", m.id, m.qip);
        }
    }
}
