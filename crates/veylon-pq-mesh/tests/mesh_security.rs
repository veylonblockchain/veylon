//! Automated integration and attack-simulation test suite for Veylon PQ-Mesh v1.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use veylon_pq_mesh::dandelion::{DandelionConfig, DandelionRouter, RouteAction};
use veylon_pq_mesh::handshake::{CookieManager, InitiatorHandshake, ResponderHandshake};
use veylon_pq_mesh::kademlia::{
    AnchorRecord, AnchorStore, KademliaConfig, PeerMetrics, PeerRecord, PowAdmissionConfig,
    PowAdmissionTicket, QvKademliaTable, SubnetPrefix,
};
use veylon_pq_mesh::nat_relay::{
    discover_port_map, AutoNatConfirmation, AutoNatVerifier, CommunityRelayRing,
    HolePunchCoordinator, HolePunchState, PortMapConfig, PortMapMode, PortMapStatus,
    RelayCandidate, RelayConfig, RelayPowTicket,
};
use veylon_pq_mesh::padding::{
    pad_frame, unpad_frame, JitterConfig, JitterScheduler, MessageKind, FRAME_BUCKETS,
};
use veylon_pq_mesh::ratchet::RatchetConfig;
use veylon_pq_mesh::transport::{PqClient, PqListener};
use veylon_pq_mesh::webrtc_bridge::{IceCandidate, WebRtcDirectDescriptor, WebRtcPqChannel};
use veylon_pq_mesh::{MeshError, NodeIdentity, PeerId};

const TEST_GENESIS: [u8; 32] = [0xAB; 32];

fn test_pow_cfg() -> PowAdmissionConfig {
    // Real Argon2id memory-hard PoW with fast test-friendly parameters so 50+ Sybil
    // tickets mine in under a second during CI.
    PowAdmissionConfig {
        epoch_secs: 604_800,
        difficulty_bits: 2,
        mem_kib: 32,
        passes: 1,
    }
}

/// Test 1: Live async VEYPQ/2 hybrid X25519 + ML-KEM-768 + mutual ML-DSA-65 handshake,
/// encrypted bidirectional messaging, and automatic forward-secure key ratchet rotation.
#[tokio::test]
async fn test_1_veypq2_live_handshake_messaging_and_ratchet_rotation() {
    let server_id = NodeIdentity::generate();
    let server_peer = server_id.peer_id();
    let client_id = NodeIdentity::generate();
    let client_peer = client_id.peer_id();

    // Rotate session keys every 3 frames to verify multi-epoch ratcheting live.
    let ratchet_cfg = RatchetConfig {
        max_frames: 3,
        max_age_secs: 300,
    };

    let listener = PqListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        server_id,
        TEST_GENESIS,
        ratchet_cfg,
    )
    .await
    .expect("bind PqListener");
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut session = listener.accept().await.expect("server accept");
        assert_eq!(session.remote_peer_id(), client_peer);
        assert_eq!(session.recv_epoch(), 0);

        for i in 0..7u32 {
            let msg = session.recv_frame().await.expect("server recv");
            let expected = format!("client-msg-{i}");
            assert_eq!(msg, expected.as_bytes());
            let reply = format!("server-ack-{i}");
            session
                .send_frame(reply.as_bytes())
                .await
                .expect("server send");
        }
        // After 7 frames with max_frames=3: frames 0..2 epoch 0, 3..5 epoch 1, 6 epoch 2.
        assert_eq!(session.recv_epoch(), 2);
        assert_eq!(session.send_epoch(), 2);
        session.transcript_hash()
    });

    let mut client_session = PqClient::connect(
        addr,
        &client_id,
        TEST_GENESIS,
        Some(server_peer),
        ratchet_cfg,
    )
    .await
    .expect("client connect");
    assert_eq!(client_session.remote_peer_id(), server_peer);

    for i in 0..7u32 {
        let msg = format!("client-msg-{i}");
        client_session
            .send_frame(msg.as_bytes())
            .await
            .expect("client send");
        let reply = client_session.recv_frame().await.expect("client recv");
        assert_eq!(reply, format!("server-ack-{i}").as_bytes());
    }

    assert_eq!(client_session.send_epoch(), 2);
    assert_eq!(client_session.recv_epoch(), 2);

    let server_transcript = server_task.await.unwrap();
    assert_eq!(client_session.transcript_hash(), server_transcript);
}

/// Test 2: Tampered ML-DSA-65 signature, MITM transcript modification, wrong pinned PeerID,
/// and stateless anti-DoS cookie enforcement.
#[test]
fn test_2_mitm_tampered_sig_wrong_peer_and_dos_cookie_enforcement() {
    let server_id = NodeIdentity::generate();
    let client_id = NodeIdentity::generate();
    let wrong_peer = NodeIdentity::generate().peer_id();
    let cookies = CookieManager::from_secret([0x42; 32], 30);
    let now = 1_766_100_000u64;

    // 2a. Stateless anti-DoS cookie check BEFORE any PQ crypto.
    let (mut init, ch_no_cookie) =
        InitiatorHandshake::start(&client_id, TEST_GENESIS, Some(server_id.peer_id())).unwrap();
    let retry =
        ResponderHandshake::check_cookie(&cookies, b"203.0.113.10:9545", &ch_no_cookie, now)
            .expect_err("must require stateless retry cookie");

    // Forged / spoofed IP cookie must fail.
    let ch_valid_cookie = init.apply_retry(&retry).unwrap();
    assert!(
        ResponderHandshake::check_cookie(&cookies, b"203.0.113.99:9545", &ch_valid_cookie, now)
            .is_err(),
        "cookie bound to another IP must fail"
    );
    assert!(ResponderHandshake::check_cookie(
        &cookies,
        b"203.0.113.10:9545",
        &ch_valid_cookie,
        now
    )
    .is_ok());

    // 2b. Tampered ML-DSA-65 ServerHello signature must be rejected.
    let (_, mut sh_tampered_sig) =
        ResponderHandshake::accept_client_hello(&server_id, &TEST_GENESIS, &ch_valid_cookie)
            .unwrap();
    sh_tampered_sig.server_sig[0] ^= 0xFF;
    let err = init
        .process_server_hello(&sh_tampered_sig, RatchetConfig::default(), now)
        .err()
        .expect("tampered server sig must fail");
    assert!(matches!(err, MeshError::InvalidSignature));

    // 2c. MITM-modified ephemeral X25519 key in ServerHello must break transcript signature.
    let (init2, ch2) =
        InitiatorHandshake::start(&client_id, TEST_GENESIS, Some(server_id.peer_id())).unwrap();
    let (_, mut sh_mitm) =
        ResponderHandshake::accept_client_hello(&server_id, &TEST_GENESIS, &ch2).unwrap();
    sh_mitm.server_x25519_pk[0] ^= 0x01;
    let err = init2
        .process_server_hello(&sh_mitm, RatchetConfig::default(), now)
        .err()
        .expect("MITM key tamper must fail");
    assert!(matches!(err, MeshError::InvalidSignature));

    // 2d. Wrong pinned PeerID must be rejected.
    let (init3, ch3) =
        InitiatorHandshake::start(&client_id, TEST_GENESIS, Some(wrong_peer)).unwrap();
    let (_, sh3) =
        ResponderHandshake::accept_client_hello(&server_id, &TEST_GENESIS, &ch3).unwrap();
    let err = init3
        .process_server_hello(&sh3, RatchetConfig::default(), now)
        .err()
        .expect("wrong pinned peer must fail");
    assert!(matches!(err, MeshError::PeerMismatch { .. }));

    // 2e. Tampered ClientFinish ML-DSA-65 signature must be rejected by responder.
    let (init4, ch4) =
        InitiatorHandshake::start(&client_id, TEST_GENESIS, Some(server_id.peer_id())).unwrap();
    let (resp4, sh4) =
        ResponderHandshake::accept_client_hello(&server_id, &TEST_GENESIS, &ch4).unwrap();
    let (mut cf4, _) = init4
        .process_server_hello(&sh4, RatchetConfig::default(), now)
        .unwrap();
    cf4.client_sig[10] ^= 0xAA;
    let err = resp4
        .process_client_finish(&cf4, RatchetConfig::default(), now)
        .err()
        .expect("tampered client finish sig must fail");
    assert!(matches!(err, MeshError::InvalidSignature));
}

/// Test 3: Sybil PoW attack simulation — reject un-mined and expired-epoch PeerIDs,
/// accept valid current-epoch Argon2id memory-hard PoW PeerIDs.
#[test]
fn test_3_sybil_pow_admission_rejects_unmined_and_expired_epochs() {
    let local = NodeIdentity::generate();
    let pow_cfg = test_pow_cfg();
    let kad_cfg = KademliaConfig {
        pow: pow_cfg,
        ..KademliaConfig::default()
    };
    let mut table = QvKademliaTable::new(local.peer_id(), TEST_GENESIS, kad_cfg);
    let now = 1_766_100_000u64;

    // 3a. Un-mined / forged PoW ticket must be rejected.
    let sybil = NodeIdentity::generate();
    let forged_ticket = PowAdmissionTicket {
        peer_id: sybil.peer_id(),
        epoch: PowAdmissionTicket::epoch_for_time(now, pow_cfg.epoch_secs),
        nonce: 0,
        work_hash: [0u8; 32],
    };
    let forged_record = PeerRecord {
        peer_id: sybil.peer_id(),
        mldsa_pk: sybil.public_key().to_vec(),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9545),
        asn: 64501,
        pow_ticket: forged_ticket,
        metrics: PeerMetrics::default(),
    };
    assert!(matches!(
        table.insert(forged_record, now),
        Err(MeshError::InvalidPow(_))
    ));
    assert_eq!(table.len(), 0);

    // 3b. Valid PoW ticket from an EXPIRED previous epoch must be rejected.
    let prev_epoch_time = now - pow_cfg.epoch_secs;
    let expired_ticket =
        PowAdmissionTicket::mine(&TEST_GENESIS, sybil.public_key(), prev_epoch_time, &pow_cfg)
            .unwrap();
    let expired_record = PeerRecord {
        peer_id: sybil.peer_id(),
        mldsa_pk: sybil.public_key().to_vec(),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 9545),
        asn: 64502,
        pow_ticket: expired_ticket,
        metrics: PeerMetrics::default(),
    };
    assert!(matches!(
        table.insert(expired_record, now),
        Err(MeshError::InvalidPow(_))
    ));
    assert_eq!(table.len(), 0);

    // 3c. Freshly mined current-epoch PoW ticket must be accepted.
    let honest = NodeIdentity::generate();
    let valid_ticket =
        PowAdmissionTicket::mine(&TEST_GENESIS, honest.public_key(), now, &pow_cfg).unwrap();
    let honest_record = PeerRecord {
        peer_id: honest.peer_id(),
        mldsa_pk: honest.public_key().to_vec(),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 9545),
        asn: 64503,
        pow_ticket: valid_ticket,
        metrics: PeerMetrics {
            chain_work: 500_000,
            valid_messages: 100,
            duplicate_messages: 2,
            uptime_secs: 7200,
            rtt_ms: 45,
        },
    };
    table
        .insert(honest_record, now)
        .expect("valid PoW peer admitted");
    assert_eq!(table.len(), 1);
    assert!(table.get(&honest.peer_id()).is_some());
}

/// Test 4: Eclipse /16 IPv4, /48 IPv6, and ASN attack simulation — flood routing table with
/// 50 peers from the same /16 subnet and verify hard cap enforcement while honest diverse
/// peers remain protected, plus anchors.json persistence round-trip.
#[test]
fn test_4_eclipse_subnet_and_asn_flood_plus_anchors_roundtrip() {
    let local = NodeIdentity::generate();
    let pow_cfg = test_pow_cfg();
    let kad_cfg = KademliaConfig {
        pow: pow_cfg,
        max_per_subnet_per_bucket: 2,
        max_per_asn_per_bucket: 2,
        max_per_subnet_total: 2,
        max_per_asn_total: 2,
        ..KademliaConfig::default()
    };
    let mut table = QvKademliaTable::new(local.peer_id(), TEST_GENESIS, kad_cfg);
    let now = 1_766_100_000u64;

    // Seed 4 honest diverse peers across distinct /16 subnets and distinct ASNs.
    let mut honest_ids = Vec::new();
    for i in 0..4u8 {
        let id = NodeIdentity::generate();
        let ticket =
            PowAdmissionTicket::mine(&TEST_GENESIS, id.public_key(), now, &pow_cfg).unwrap();
        let rec = PeerRecord {
            peer_id: id.peer_id(),
            mldsa_pk: id.public_key().to_vec(),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10 + i, 20 + i, 1, 1)), 9545),
            asn: 1000 + u32::from(i),
            pow_ticket: ticket,
            metrics: PeerMetrics {
                chain_work: 1_000_000,
                valid_messages: 500,
                duplicate_messages: 0,
                uptime_secs: 36_000,
                rtt_ms: 30,
            },
        };
        table.insert(rec, now).expect("insert honest peer");
        honest_ids.push(id.peer_id());
    }

    // Flood with 50 Eclipse attackers from the SAME /16 (198.51.x.y) and SAME ASN (64512).
    let mut admitted_attackers = 0usize;
    let mut rejected_attackers = 0usize;
    for i in 0..50u8 {
        let atk = NodeIdentity::generate();
        let ticket =
            PowAdmissionTicket::mine(&TEST_GENESIS, atk.public_key(), now, &pow_cfg).unwrap();
        let rec = PeerRecord {
            peer_id: atk.peer_id(),
            mldsa_pk: atk.public_key().to_vec(),
            addr: SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, i / 10, (i % 10) + 1)),
                9545,
            ),
            asn: 64512,
            pow_ticket: ticket,
            metrics: PeerMetrics {
                chain_work: 10,
                ..PeerMetrics::default()
            },
        };
        match table.insert(rec, now) {
            Ok(()) => admitted_attackers += 1,
            Err(MeshError::DiversityCap(_)) => rejected_attackers += 1,
            Err(other) => panic!("unexpected error during Eclipse flood: {other}"),
        }
    }

    assert_eq!(admitted_attackers, 2, "at most 2 peers from same /16 & ASN");
    assert_eq!(
        rejected_attackers, 48,
        "48 Eclipse flood peers must be blocked"
    );
    assert_eq!(table.count_subnet(SubnetPrefix::Ipv4Slash16([198, 51])), 2);
    assert_eq!(table.count_asn(64512), 2);

    // All 4 honest diverse peers must remain protected in the routing table.
    for h in &honest_ids {
        assert!(table.get(h).is_some(), "honest peer must remain protected");
    }

    // Also verify IPv6 /48 cap (max 2 peers from 2001:db8:abcd::/48).
    let mut v6_admitted = 0usize;
    for i in 0..5u16 {
        let id = NodeIdentity::generate();
        let ticket =
            PowAdmissionTicket::mine(&TEST_GENESIS, id.public_key(), now, &pow_cfg).unwrap();
        let rec = PeerRecord {
            peer_id: id.peer_id(),
            mldsa_pk: id.public_key().to_vec(),
            addr: SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, i, 0, 0, 0, 1)),
                9545,
            ),
            asn: 20_000 + u32::from(i),
            pow_ticket: ticket,
            metrics: PeerMetrics::default(),
        };
        if table.insert(rec, now).is_ok() {
            v6_admitted += 1;
        }
    }
    assert_eq!(v6_admitted, 2, "IPv6 /48 cap must hold at 2");

    // Verify anchors.json persistence round-trip.
    let anchor_store = AnchorStore {
        anchors: honest_ids
            .iter()
            .enumerate()
            .map(|(i, &peer_id)| AnchorRecord {
                peer_id,
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10 + i as u8, 20, 1, 1)), 9545),
                asn: 1000 + i as u32,
                last_chain_work: 1_000_000,
            })
            .collect(),
    };
    let tmp_path = std::env::temp_dir().join(format!(
        "veylon-pq-mesh-anchors-{}.json",
        local.peer_id().short_hex()
    ));
    anchor_store
        .save_to_path(&tmp_path)
        .expect("save anchors.json");
    let loaded = AnchorStore::load_from_path(&tmp_path).expect("load anchors.json");
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(loaded, anchor_store);
}

/// Test 5: Rotating Community Relay Ring DoS caps (PoW ticket, 30s TTL, byte cap, subnet cap)
/// plus DCUtR hole-punch coordination and AutoNAT 2-peer quorum.
#[tokio::test]
async fn test_5_rotating_community_relay_ring_dos_caps() {
    let relay_id = NodeIdentity::generate();
    let peer_a = NodeIdentity::generate();
    let peer_b = NodeIdentity::generate();
    let peer_c = NodeIdentity::generate();

    let cfg = RelayConfig {
        max_reservations: 16,
        ttl_secs: 30,
        max_bytes_per_slot: 1024,
        max_per_peer: 1,
        max_per_subnet: 2,
        pow_difficulty_bits: 6,
    };
    let mut ring = CommunityRelayRing::new(relay_id.peer_id(), cfg);
    let now = 1_766_100_000u64;

    // 5a. Forged PoW ticket rejected.
    let bad_ticket = RelayPowTicket {
        relay_peer_id: relay_id.peer_id(),
        requester_peer_id: peer_a.peer_id(),
        minute_bucket: now / 60,
        nonce: 0,
        hash: [0xFF; 32],
    };
    assert!(matches!(
        ring.reserve(
            peer_a.peer_id(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            &bad_ticket,
            now
        ),
        Err(MeshError::InvalidPow(_))
    ));

    // 5b. Valid PoW ticket accepted with 30s TTL.
    let ticket_a = RelayPowTicket::mine(
        relay_id.peer_id(),
        peer_a.peer_id(),
        now,
        cfg.pow_difficulty_bits,
    );
    let res_a = ring
        .reserve(
            peer_a.peer_id(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            &ticket_a,
            now,
        )
        .expect("reserve slot for peer_a");
    assert_eq!(res_a.expires_at_secs, now + 30);

    // Duplicate reservation by same peer rejected.
    assert!(matches!(
        ring.reserve(
            peer_a.peer_id(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            &ticket_a,
            now
        ),
        Err(MeshError::RelayRejected(_))
    ));

    // Byte cap enforcement: 600 + 424 = 1024 OK, +1 byte exceeds cap and evicts slot.
    assert_eq!(
        ring.forward_bytes(&peer_a.peer_id(), 600, now + 5).unwrap(),
        600
    );
    assert_eq!(
        ring.forward_bytes(&peer_a.peer_id(), 424, now + 6).unwrap(),
        1024
    );
    assert!(matches!(
        ring.forward_bytes(&peer_a.peer_id(), 1, now + 7),
        Err(MeshError::RelayRejected(_))
    ));
    assert_eq!(ring.active_count(), 0);

    // 5c. 30s TTL expiry enforcement and per-/16 subnet cap.
    let ticket_b = RelayPowTicket::mine(
        relay_id.peer_id(),
        peer_b.peer_id(),
        now,
        cfg.pow_difficulty_bits,
    );
    let ticket_c = RelayPowTicket::mine(
        relay_id.peer_id(),
        peer_c.peer_id(),
        now,
        cfg.pow_difficulty_bits,
    );
    ring.reserve(
        peer_b.peer_id(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 1, 2)),
        &ticket_b,
        now,
    )
    .unwrap();
    ring.reserve(
        peer_c.peer_id(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 2, 3)),
        &ticket_c,
        now,
    )
    .unwrap();

    let peer_d = NodeIdentity::generate();
    let ticket_d = RelayPowTicket::mine(
        relay_id.peer_id(),
        peer_d.peer_id(),
        now,
        cfg.pow_difficulty_bits,
    );
    assert!(matches!(
        ring.reserve(
            peer_d.peer_id(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 3, 4)),
            &ticket_d,
            now
        ),
        Err(MeshError::RelayRejected(_))
    ));

    // After 30s TTL, slots auto-evict and forwarding fails.
    assert!(matches!(
        ring.forward_bytes(&peer_b.peer_id(), 64, now + 30),
        Err(MeshError::RelayRejected(_))
    ));
    assert_eq!(ring.active_count(), 0);

    // 5d. Diverse relay selection across distinct /16 and ASN.
    let candidates = vec![
        RelayCandidate {
            peer_id: peer_a.peer_id(),
            addr: "198.51.1.1:9545".parse().unwrap(),
            asn: 100,
        },
        RelayCandidate {
            peer_id: peer_b.peer_id(),
            addr: "198.51.2.2:9545".parse().unwrap(),
            asn: 200,
        },
        RelayCandidate {
            peer_id: peer_c.peer_id(),
            addr: "203.0.113.5:9545".parse().unwrap(),
            asn: 300,
        },
    ];
    let selected = CommunityRelayRing::select_diverse_relays(&candidates, 2);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].peer_id, peer_a.peer_id());
    assert_eq!(selected[1].peer_id, peer_c.peer_id());

    // 5e. DCUtR simultaneous UDP hole-punch state machine + AutoNAT 2-peer quorum + UPnP off/ask check.
    let mut punch_a = HolePunchCoordinator::new(peer_a.peer_id());
    let mut punch_b = HolePunchCoordinator::new(peer_b.peer_id());
    let connect = punch_a
        .initiate(vec!["198.51.100.10:40001".parse().unwrap()], 1000)
        .unwrap();
    let sync = punch_b
        .on_connect(
            &connect,
            vec!["203.0.113.20:40002".parse().unwrap()],
            40,
            1020,
        )
        .unwrap();
    let target = punch_a.on_sync(&sync, 1040).unwrap();
    assert_eq!(target, "203.0.113.20:40002".parse::<SocketAddr>().unwrap());
    assert_eq!(
        punch_a.state(),
        &HolePunchState::PunchScheduled {
            target,
            rtt_ms: 40,
            punch_at_ms: 1060,
        }
    );

    let mut autonat = AutoNatVerifier::new(peer_a.peer_id(), 2);
    let observed: SocketAddr = "198.51.100.10:9545".parse().unwrap();
    let conf1 = AutoNatConfirmation::sign(&peer_b, peer_a.peer_id(), observed, now);
    let conf2 = AutoNatConfirmation::sign(&peer_c, peer_a.peer_id(), observed, now);
    assert_eq!(autonat.record(&conf1).unwrap(), None);
    assert_eq!(autonat.record(&conf2).unwrap(), Some(observed));

    let off_status = discover_port_map(&PortMapConfig {
        mode: PortMapMode::Off,
        ..PortMapConfig::default()
    })
    .await;
    assert_eq!(off_status, PortMapStatus::Disabled);
}

/// Test 6: Dandelion++ stem/fluff transition, embargo fallback, fixed-bucket padding,
/// and zero-overhead block path.
#[test]
fn test_6_dandelion_stem_fluff_embargo_and_fixed_bucket_padding() {
    let mut router = DandelionRouter::new(DandelionConfig {
        epoch_secs: 600,
        stem_peers_count: 2,
        fluff_probability: 0.25,
        embargo_min_secs: 3,
        embargo_max_secs: 5,
    });

    let peers: Vec<PeerId> = (0..6).map(|_| NodeIdentity::generate().peer_id()).collect();
    router.rotate_epoch_if_needed(&peers, 1_000);
    assert_eq!(router.stem_peers().len(), 2);

    // Local tx enters stem phase and arms embargo timer.
    let tx_a = [0x11u8; 32];
    let action = router.submit_local_tx(tx_a, 1_000).unwrap();
    assert!(matches!(action, RouteAction::StemTo(_)));
    assert_eq!(router.pending_embargoes(), 1);

    // Inbound stem tx transitions to fluff when coin_sample < 0.25.
    let tx_b = [0x22u8; 32];
    assert_eq!(
        router.on_receive_stem_tx(tx_b, 0.10, 1_001).unwrap(),
        RouteAction::FluffBroadcast
    );

    // Inbound stem tx continues stem when coin_sample >= 0.25.
    let tx_c = [0x33u8; 32];
    assert!(matches!(
        router.on_receive_stem_tx(tx_c, 0.80, 1_001).unwrap(),
        RouteAction::StemTo(_)
    ));

    // Embargo timer fallback fluffs censored transactions after max embargo window (5s).
    let expired = router.poll_expired_embargoes(1_010);
    assert!(expired.contains(&tx_a));
    assert!(expired.contains(&tx_c));
    assert_eq!(router.pending_embargoes(), 0);

    // Blocks bypass Dandelion++ and incur strictly 0 ms jitter.
    assert_eq!(router.route_block(), RouteAction::BroadcastBlockImmediate);
    let jitter = JitterScheduler::new(JitterConfig {
        tx_min_ms: 50,
        tx_max_ms: 250,
    });
    for _ in 0..20 {
        assert_eq!(jitter.delay_ms(MessageKind::Block).unwrap(), 0);
        let tx_delay = jitter.delay_ms(MessageKind::Transaction).unwrap();
        assert!((50..=250).contains(&tx_delay));
    }

    // Fixed-bucket padding: verify exact bucket sizes [512, 2048, 8192, 32768, 65536].
    let test_sizes = [0usize, 100, 508, 509, 2044, 5_000, 20_000, 65_532];
    let expected_buckets = [512, 512, 512, 2_048, 2_048, 8_192, 32_768, 65_536];
    for (&sz, &bucket) in test_sizes.iter().zip(expected_buckets.iter()) {
        let payload = vec![0x5Au8; sz];
        let padded = pad_frame(&payload).expect("pad_frame");
        assert_eq!(padded.len(), bucket);
        assert!(FRAME_BUCKETS.contains(&padded.len()));
        let recovered = unpad_frame(&padded).expect("unpad_frame");
        assert_eq!(recovered, payload);
    }

    // Non-bucket length must be rejected.
    assert!(matches!(
        unpad_frame(&[0u8; 777]),
        Err(MeshError::InvalidPadding(_))
    ));
}

/// Test 7: WebRTC-Direct SDP-lite descriptor, certhash verification, and full browser-to-node
/// inner VEYPQ/2 DataChannel PQ framing round-trip.
#[test]
fn test_7_webrtc_direct_descriptor_and_inner_veypq2_codec() {
    let node_id = NodeIdentity::generate();
    let phone_id = NodeIdentity::generate();
    let fake_dtls_cert_der = b"veylon-self-signed-dtls-cert-der-bytes-v1";
    let certhash = WebRtcDirectDescriptor::compute_certhash(fake_dtls_cert_der);

    let desc = WebRtcDirectDescriptor {
        peer_id: node_id.peer_id(),
        ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        udp_port: 9546,
        certhash_sha256: certhash,
        ice_ufrag: "veyl0n".to_string(),
        ice_pwd: "pqmesh-ice-password-2026".to_string(),
        candidates: vec![IceCandidate {
            foundation: "1".to_string(),
            component: 1,
            priority: 2130706431,
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            port: 9546,
            candidate_type: "host".to_string(),
        }],
    };

    assert!(desc.verify_certhash(fake_dtls_cert_der));
    assert!(!desc.verify_certhash(b"tampered-cert-bytes"));

    let sdp = desc.to_sdp_lite();
    let parsed = WebRtcDirectDescriptor::from_sdp_lite(&sdp).expect("parse SDP-lite");
    assert_eq!(parsed, desc);

    // Full inner VEYPQ/2 handshake over WebRTC DataChannel binary frames.
    let now = 1_766_100_000u64;
    let ratchet_cfg = RatchetConfig::default();

    let (phone_init, ch_bytes) =
        WebRtcPqChannel::start_client(&phone_id, TEST_GENESIS, Some(parsed.peer_id)).unwrap();
    let (node_resp, sh_bytes) =
        WebRtcPqChannel::accept_on_node(&node_id, &TEST_GENESIS, &ch_bytes).unwrap();
    let (mut phone_chan, cf_bytes) =
        WebRtcPqChannel::finish_client(phone_init, &sh_bytes, ratchet_cfg, now).unwrap();
    let mut node_chan =
        WebRtcPqChannel::finish_node(node_resp, &cf_bytes, ratchet_cfg, now).unwrap();

    assert_eq!(phone_chan.remote_peer_id(), node_id.peer_id());
    assert_eq!(node_chan.remote_peer_id(), phone_id.peer_id());

    // Exchange padded encrypted RPC request & response inside DataChannel.
    let rpc_req = pad_frame(br#"{"jsonrpc":"2.0","method":"veylon_getTip","id":1}"#).unwrap();
    let wire_req = phone_chan.seal_message(now, &rpc_req).unwrap();
    let opened_req = node_chan.open_message(now, &wire_req).unwrap();
    assert_eq!(
        unpad_frame(&opened_req).unwrap(),
        br#"{"jsonrpc":"2.0","method":"veylon_getTip","id":1}"#
    );

    let rpc_res = pad_frame(br#"{"jsonrpc":"2.0","result":{"height":42000},"id":1}"#).unwrap();
    let wire_res = node_chan.seal_message(now, &rpc_res).unwrap();
    let opened_res = phone_chan.open_message(now, &wire_res).unwrap();
    assert_eq!(
        unpad_frame(&opened_res).unwrap(),
        br#"{"jsonrpc":"2.0","result":{"height":42000},"id":1}"#
    );

    // Tampered DataChannel ciphertext must be rejected.
    let mut bad_wire = phone_chan.seal_message(now, b"secret-tx").unwrap();
    let mid = bad_wire.len() / 2;
    bad_wire[mid] ^= 0x01;
    assert!(node_chan.open_message(now, &bad_wire).is_err());
}
