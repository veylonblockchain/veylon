//! Unit tests for `.vey` Decentralized Domain Registry and HoloGate 2-of-3 Quorum Verifier.

use crate::domains::{
    verify_quorum_resolution, ContentKind, DomainRegistry, VeyDomainName, VeyDomainRecord,
};
use crate::holo_entangle::HoloBoundaryAnchor;
use crate::keyring::MlDsaKeypair;

fn make_anchor(payload: &[u8]) -> HoloBoundaryAnchor {
    HoloBoundaryAnchor::project(payload, 4, b"veylon-domain-test-realm")
        .expect("anchor projection must succeed")
}

#[test]
fn vey_domain_name_normalization_and_validation() {
    let ok = VeyDomainName::parse("  Welcome-01.VEY. ").expect("valid domain");
    assert_eq!(ok.as_str(), "welcome-01.vey");
    assert_eq!(ok.label(), "welcome-01");

    // Reject missing .vey suffix, wrong TLD, subdomains, hyphens, punycode, non-ASCII, >63 chars
    assert!(VeyDomainName::parse("welcome").is_err());
    assert!(VeyDomainName::parse("welcome.com").is_err());
    assert!(VeyDomainName::parse("sub.welcome.vey").is_err());
    assert!(VeyDomainName::parse("-welcome.vey").is_err());
    assert!(VeyDomainName::parse("welcome-.vey").is_err());
    assert!(VeyDomainName::parse("xn--confusable.vey").is_err());
    assert!(VeyDomainName::parse(".vey").is_err());
    assert!(VeyDomainName::parse("hello_world.vey").is_err());
    assert!(VeyDomainName::parse(&format!("{}.vey", "a".repeat(64))).is_err());
    assert!(VeyDomainName::parse(&format!("{}.vey", "a".repeat(63))).is_ok());
}

#[test]
fn register_resolve_and_reject_duplicate_or_forged_signature() {
    let alice = MlDsaKeypair::from_seed(&[11u8; 32]);
    let name = VeyDomainName::parse("welcome.vey").unwrap();
    let anchor = make_anchor(b"<html><body>Hello from welcome.vey</body></html>");

    let record = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::Website,
        anchor.clone(),
        1,
        1_766_190_000,
        300,
    )
    .expect("signed record");

    let mut reg = DomainRegistry::new();
    reg.register(record.clone()).expect("initial registration");
    assert_eq!(reg.len(), 1);

    let resolved = reg.resolve("WELCOME.VEY").expect("must resolve case-insensitively");
    assert_eq!(resolved.anchor.boundary_root, anchor.boundary_root);
    assert_eq!(resolved.content_kind, ContentKind::Website);

    // Duplicate registration must fail
    assert!(reg.register(record.clone()).is_err());

    // Forged signature (flipped byte) must be rejected
    let mut forged = VeyDomainRecord::create_signed(
        &alice,
        VeyDomainName::parse("cinema.vey").unwrap(),
        ContentKind::VideoChannel,
        make_anchor(b"cinema-stream-manifest"),
        1,
        1_766_190_001,
        600,
    )
    .unwrap();
    forged.signature[0] ^= 0xFF;
    assert!(forged.verify().is_err());
    assert!(reg.register(forged).is_err());
}

#[test]
fn update_enforces_owner_and_monotonic_version() {
    let alice = MlDsaKeypair::from_seed(&[21u8; 32]);
    let bob = MlDsaKeypair::from_seed(&[22u8; 32]);
    let name = VeyDomainName::parse("docs.vey").unwrap();

    let v1 = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::FileGallery,
        make_anchor(b"docs-v1"),
        1,
        1_766_190_000,
        300,
    )
    .unwrap();

    let mut reg = DomainRegistry::new();
    reg.register(v1).unwrap();

    // Unauthorized update by Bob must fail
    let bob_hijack = VeyDomainRecord::create_signed(
        &bob,
        name.clone(),
        ContentKind::FileGallery,
        make_anchor(b"hijacked"),
        2,
        1_766_190_010,
        300,
    )
    .unwrap();
    assert!(reg.update_record(bob_hijack).is_err());

    // Non-monotonic version (version == 1) by Alice must fail
    let replay_v1 = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::FileGallery,
        make_anchor(b"docs-v1-replay"),
        1,
        1_766_190_020,
        300,
    )
    .unwrap();
    assert!(reg.update_record(replay_v1).is_err());

    // Valid v2 update by Alice succeeds
    let anchor_v2 = make_anchor(b"docs-v2-updated");
    let v2 = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::FileGallery,
        anchor_v2.clone(),
        2,
        1_766_190_030,
        600,
    )
    .unwrap();
    reg.update_record(v2).unwrap();
    let resolved = reg.resolve("docs.vey").unwrap();
    assert_eq!(resolved.version, 2);
    assert_eq!(resolved.anchor.boundary_root, anchor_v2.boundary_root);
}

#[test]
fn owner_transfer_requires_current_owner_signature() {
    let alice = MlDsaKeypair::from_seed(&[31u8; 32]);
    let bob = MlDsaKeypair::from_seed(&[32u8; 32]);
    let mallory = MlDsaKeypair::from_seed(&[33u8; 32]);
    let name = VeyDomainName::parse("market.vey").unwrap();

    let v1 = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::App,
        make_anchor(b"market-v1"),
        1,
        1_766_190_000,
        300,
    )
    .unwrap();

    let mut reg = DomainRegistry::new();
    reg.register(v1).unwrap();

    let bob_v2 = VeyDomainRecord::create_signed(
        &bob,
        name.clone(),
        ContentKind::App,
        make_anchor(b"market-bob-v2"),
        2,
        1_766_190_100,
        300,
    )
    .unwrap();

    // Transfer signed by Mallory (not current owner) must fail
    let fake_transfer_sig = VeyDomainRecord::sign_transfer(
        &mallory,
        &name,
        bob.public_key(),
        2,
        1_766_190_100,
    )
    .unwrap();
    assert!(reg.transfer_owner(bob_v2.clone(), &fake_transfer_sig).is_err());

    // Transfer signed by Alice (current owner) succeeds
    let valid_transfer_sig = VeyDomainRecord::sign_transfer(
        &alice,
        &name,
        bob.public_key(),
        2,
        1_766_190_100,
    )
    .unwrap();
    reg.transfer_owner(bob_v2, &valid_transfer_sig).unwrap();

    let resolved = reg.resolve("market.vey").unwrap();
    assert_eq!(resolved.owner_pubkey, bob.public_key());
    assert_eq!(resolved.version, 2);

    // Alice can no longer update after transferring to Bob
    let alice_stale = VeyDomainRecord::create_signed(
        &alice,
        name.clone(),
        ContentKind::App,
        make_anchor(b"alice-takeback"),
        3,
        1_766_190_200,
        300,
    )
    .unwrap();
    assert!(reg.update_record(alice_stale).is_err());
}

#[test]
fn hologate_two_of_three_quorum_rejects_rogue_gateway() {
    let owner = MlDsaKeypair::from_seed(&[41u8; 32]);
    let rogue = MlDsaKeypair::from_seed(&[42u8; 32]);
    let name = VeyDomainName::parse("cinema.vey").unwrap();

    let honest_anchor = make_anchor(b"official-cinema-v2-manifest");
    let honest_v2 = VeyDomainRecord::create_signed(
        &owner,
        name.clone(),
        ContentKind::VideoChannel,
        honest_anchor.clone(),
        2,
        1_766_190_500,
        300,
    )
    .unwrap();

    // Rogue gateway 1: tampers anchor bytes while reusing owner's signature
    let mut tampered = honest_v2.clone();
    tampered.anchor.boundary_root[0] ^= 0xAA;

    let batch1 = [honest_v2.clone(), tampered, honest_v2.clone()];
    let res = verify_quorum_resolution(&batch1, 2)
        .expect("2-of-3 honest nodes must satisfy quorum");
    assert_eq!(res.anchor.boundary_root, honest_anchor.boundary_root);
    assert_eq!(res.version, 2);

    // Rogue gateway 2: signs a higher version with rogue's own key (valid signature, but only 1 node)
    let rogue_v99 = VeyDomainRecord::create_signed(
        &rogue,
        name.clone(),
        ContentKind::VideoChannel,
        make_anchor(b"phishing-page"),
        99,
        1_766_190_999,
        300,
    )
    .unwrap();
    let batch2 = [honest_v2.clone(), rogue_v99.clone(), honest_v2.clone()];
    let res2 = verify_quorum_resolution(&batch2, 2)
        .expect("2-of-3 honest nodes beat 1 rogue node with higher version");
    assert_eq!(res2.owner_pubkey, owner.public_key());
    assert_eq!(res2.version, 2);

    // Stale node (v1) + 2 honest nodes (v2) -> picks highest version with quorum (v2)
    let stale_v1 = VeyDomainRecord::create_signed(
        &owner,
        name.clone(),
        ContentKind::VideoChannel,
        make_anchor(b"old-cinema-v1"),
        1,
        1_766_190_000,
        300,
    )
    .unwrap();
    let batch3 = [stale_v1.clone(), honest_v2.clone(), honest_v2.clone()];
    let res3 = verify_quorum_resolution(&batch3, 2)
        .expect("2-of-3 v2 nodes win over 1 stale v1 node");
    assert_eq!(res3.version, 2);

    // No quorum when 3 nodes all disagree
    assert!(verify_quorum_resolution(&[stale_v1, honest_v2, rogue_v99], 2).is_none());
}
