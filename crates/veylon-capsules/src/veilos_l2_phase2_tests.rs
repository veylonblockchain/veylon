//! Real-crypto unit and integration tests for VeilOS L2 Phase 2:
//! 1. Rateless Holographic Fountain Coding (RLNC over GF(2^8)) + peer recoding + tamper rejection
//! 2. Quantum-inspired AONT entanglement + 80-byte Bulk-to-Boundary anchor + realm-salted dedup
//! 3. Post-Quantum Forward-Secrecy Epoch Ratchet (real FIPS 203 ML-KEM-768 + BLAKE3)
//! 4. Watch-to-Carry bounded SwarmCarryCache + 64-byte SamplingPoR
//! 5. End-to-end pipeline: payload -> AONT -> RLNC -> SwarmCarryCache -> recode -> decode -> disentangle

use crate::{
    answer_sampling_por, aont_disentangle, aont_entangle, compute_salted_dedup_tag, gf256_inv,
    gf256_mul, recode_droplets, verify_sampling_por, CapsuleError, FountainDecoder,
    FountainEncoder, HoloBoundaryAnchor, MlKemKeypair, PqEpochRatchet, SamplingPorChallenge,
    SwarmCarryCache, HOLO_BOUNDARY_WIRE_LEN, SAMPLING_POR_CHALLENGE_LEN,
};

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed ^ 0x517c_c1b7_2722_0a95;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn test_gf256_field_inverses_exhaustive() {
    assert_eq!(gf256_inv(0), 0);
    for a in 1u8..=255 {
        let inv = gf256_inv(a);
        assert_eq!(
            gf256_mul(a, inv),
            1,
            "GF(2^8) inverse failed for {a}: inv={inv}"
        );
    }
}

#[test]
fn test_rlnc_fountain_encode_drop_recode_decode_and_tamper_rejection() {
    let payload = deterministic_payload(13_579, 0xF007);
    let block_count = 8u16;
    let encoder = FountainEncoder::new(&payload, block_count, 42).expect("encoder");

    // Emit 16 droplets (unbounded rateless stream) and drop arbitrary ones!
    let all_droplets: Vec<_> = (0u64..16).map(|id| encoder.emit_droplet(id)).collect();

    // Intermediate peer A holds droplets {1, 4, 7} and recodes two fresh droplets WITHOUT decoding!
    let recoded_a = recode_droplets(
        &[&all_droplets[1], &all_droplets[4], &all_droplets[7]],
        &[0x11; 32],
    )
    .expect("recode A");
    let recoded_b = recode_droplets(
        &[&all_droplets[2], &all_droplets[9], &all_droplets[14]],
        &[0x22; 32],
    )
    .expect("recode B");

    // Feed a mix of recoded droplets + remaining droplets (skipping dropped droplets 0, 1, 2, 4, 7...)
    let mut decoder = FountainDecoder::from_droplet_header(&recoded_a).expect("decoder");
    assert!(decoder.absorb(&recoded_a).expect("absorb recoded_a"));
    // Duplicate droplet must be rejected as linearly dependent
    assert!(!decoder.absorb(&recoded_a).expect("duplicate dependent"));
    assert!(decoder.absorb(&recoded_b).expect("absorb recoded_b"));

    for &idx in &[3usize, 5, 6, 8, 10, 11, 12, 13, 15] {
        let _ = decoder.absorb(&all_droplets[idx]).expect("absorb");
        if decoder.is_ready() {
            break;
        }
    }
    assert!(decoder.is_ready());
    assert_eq!(decoder.rank(), usize::from(block_count));

    let recovered = decoder.decode().expect("RLNC decode exact original bytes");
    assert_eq!(recovered, payload);

    // Tampered droplet MUST fail BLAKE3 commitment verification upon decode!
    let mut bad_droplet = all_droplets[0].clone();
    bad_droplet.payload[17] ^= 0x80;
    let mut bad_decoder = FountainDecoder::from_droplet_header(&bad_droplet).expect("bad decoder");
    assert!(bad_decoder.absorb(&bad_droplet).expect("absorb bad"));
    for d in all_droplets.iter().skip(1) {
        let _ = bad_decoder.absorb(d).expect("absorb");
        if bad_decoder.is_ready() {
            break;
        }
    }
    assert!(bad_decoder.is_ready());
    let err = bad_decoder.decode().unwrap_err();
    assert!(matches!(err, CapsuleError::InvalidProof(_)));
}

#[test]
fn test_aont_entanglement_boundary_anchor_and_realm_salted_dedup() {
    let secret_doc = b"Top-secret VeilOS quantum-resistant document content for AONT testing!";
    let entangled = aont_entangle(secret_doc).expect("aont entangle");
    assert_eq!(entangled.len(), secret_doc.len() + 48);

    // Plaintext must not appear in entangled output
    assert!(!entangled.windows(10).any(|w| w == b"Top-secret"));

    // Exact roundtrip succeeds
    let recovered = aont_disentangle(&entangled).expect("aont disentangle");
    assert_eq!(recovered, secret_doc);

    // Removing even 1 byte breaks disentanglement completely
    assert!(aont_disentangle(&entangled[..entangled.len() - 1]).is_err());
    assert!(aont_disentangle(&entangled[1..]).is_err());

    // Flipping even 1 bit in ciphertext OR in blinded key tail breaks disentanglement completely
    let mut flipped_ct = entangled.clone();
    flipped_ct[0] ^= 0x01;
    assert!(aont_disentangle(&flipped_ct).is_err());

    let mut flipped_key = entangled.clone();
    let last = flipped_key.len() - 1;
    flipped_key[last] ^= 0x01;
    assert!(aont_disentangle(&flipped_key).is_err());

    // Bulk-to-Boundary projection stays fixed 80 bytes (<= 128 B, < 1 KB) on L1
    let bulk = deterministic_payload(128 * 1024, 0xB01C);
    let anchor = HoloBoundaryAnchor::project(&bulk, 16, b"public-channel-1").expect("project");
    let wire = anchor.to_bytes();
    assert_eq!(wire.len(), HOLO_BOUNDARY_WIRE_LEN);
    assert!(wire.len() <= 128);
    let decoded_anchor = HoloBoundaryAnchor::from_bytes(&wire).expect("from_bytes");
    assert_eq!(decoded_anchor, anchor);
    assert!(decoded_anchor.verify_bulk(&bulk, b"public-channel-1"));
    assert!(!decoded_anchor.verify_bulk(&bulk, b"other-realm"));

    // Realm-salted deduplication: identical within same realm, unlinkable across different realms
    let tag_alice_1 = compute_salted_dedup_tag(b"realm:vey1@alice", &bulk);
    let tag_alice_2 = compute_salted_dedup_tag(b"realm:vey1@alice", &bulk);
    let tag_bob = compute_salted_dedup_tag(b"realm:vey1@bob", &bulk);
    assert_eq!(tag_alice_1, tag_alice_2);
    assert_ne!(tag_alice_1, tag_bob);
}

#[test]
fn test_pq_epoch_ratchet_with_real_ml_kem_768_and_forward_secrecy() {
    let bob_kem = MlKemKeypair::generate().expect("bob ML-KEM-768");

    let (mut sender, kem_ct) =
        PqEpochRatchet::init_sender(&bob_kem.encaps_key).expect("init sender");
    let mut receiver =
        PqEpochRatchet::init_receiver(bob_kem.decaps_key_bytes(), &kem_ct).expect("init receiver");
    assert_eq!(sender.state_commitment(), receiver.state_commitment());

    // Derive 3 epoch keys in lockstep; every epoch produces a distinct 256-bit key
    let s0 = sender.ratchet_step();
    let r0 = receiver.ratchet_step();
    assert_eq!(&*s0, &*r0);
    assert_eq!(sender.epoch(), 1);

    let s1 = sender.ratchet_step();
    let r1 = receiver.ratchet_step();
    assert_eq!(&*s1, &*r1);
    assert_ne!(&*s0, &*s1);

    // State commitment advances irreversibly after each ratchet step
    let commit_after_1 = sender.state_commitment();
    let s2 = sender.ratchet_step();
    let r2 = receiver.ratchet_step();
    assert_eq!(&*s2, &*r2);
    assert_ne!(sender.state_commitment(), commit_after_1);
    assert_ne!(&*s1, &*s2);

    // Post-compromise ML-KEM-768 rekey at epoch 3 mixes fresh PQ entropy
    let bob_kem_new = MlKemKeypair::generate().expect("bob new ML-KEM-768");
    let rekey_ct = sender
        .rekey_with_ml_kem_sender(&bob_kem_new.encaps_key)
        .expect("rekey sender");
    receiver
        .rekey_with_ml_kem_receiver(bob_kem_new.decaps_key_bytes(), &rekey_ct)
        .expect("rekey receiver");
    assert_eq!(sender.state_commitment(), receiver.state_commitment());

    let s3 = sender.ratchet_step();
    let r3 = receiver.ratchet_step();
    assert_eq!(&*s3, &*r3);
    assert_ne!(&*s2, &*s3);
}

#[test]
fn test_swarm_carry_cache_bounded_eviction_and_64byte_sampling_por() {
    // Bounded cache of 256 bytes: inserting three 100-byte shards MUST evict oldest (shard A)
    let mut cache = SwarmCarryCache::new(256).expect("cache");
    let id_a = *blake3::hash(b"shard-a").as_bytes();
    let id_b = *blake3::hash(b"shard-b").as_bytes();
    let id_c = *blake3::hash(b"shard-c").as_bytes();

    let shard_a = deterministic_payload(100, 1);
    let shard_b = deterministic_payload(100, 2);
    let shard_c = deterministic_payload(100, 3);

    cache.put_shard(id_a, shard_a.clone()).expect("put a");
    cache.put_shard(id_b, shard_b.clone()).expect("put b");
    assert_eq!(cache.stats().bytes_cached, 200);
    assert_eq!(cache.stats().evictions, 0);

    // Touch shard A so shard B becomes least-recently-used!
    assert_eq!(cache.get_shard(&id_a).as_deref(), Some(shard_a.as_slice()));
    assert_eq!(cache.stats().bytes_served, 100);

    // Insert shard C (100B): total would be 300B > 256B -> evicts LRU shard B!
    cache.put_shard(id_c, shard_c.clone()).expect("put c");
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.stats().bytes_cached, 200);
    assert!(cache.get_shard(&id_b).is_none());
    assert_eq!(cache.get_shard(&id_a).as_deref(), Some(shard_a.as_slice()));
    assert_eq!(cache.get_shard(&id_c).as_deref(), Some(shard_c.as_slice()));

    // Item larger than max_bytes rejected cleanly
    assert!(cache
        .put_shard(*blake3::hash(b"huge").as_bytes(), vec![0u8; 300])
        .is_err());

    // 64-byte SamplingPoR challenge/response verification
    let shard_data = deterministic_payload(4096, 0x909);
    let shard_id = *blake3::hash(b"por-shard-01").as_bytes();
    let challenge =
        SamplingPorChallenge::generate(shard_id, shard_data.len(), 64, 77).expect("challenge");
    let wire = challenge.to_bytes();
    assert_eq!(wire.len(), SAMPLING_POR_CHALLENGE_LEN);
    assert_eq!(wire.len(), 64);
    assert_eq!(SamplingPorChallenge::from_bytes(&wire), challenge);

    // Honest peer passes
    let proof = answer_sampling_por(&shard_data, &challenge).expect("answer por");
    assert!(verify_sampling_por(&challenge, &proof, &shard_data));

    // Altered shard byte fails verification
    let mut tampered = shard_data.clone();
    tampered[challenge.sample_offset as usize] ^= 0xFF;
    let bad_proof = answer_sampling_por(&tampered, &challenge).expect("bad answer");
    assert!(!verify_sampling_por(&challenge, &bad_proof, &shard_data));

    // Truncated shard cannot even answer an out-of-bounds challenge
    assert!(answer_sampling_por(&shard_data[..16], &challenge).is_err());
}

#[test]
fn test_veilos_phase2_end_to_end_aont_rlnc_swarm_recode_reconstruct() {
    // Full pipeline:
    // payload -> AONT -> RLNC Fountain -> SwarmCarryCache (viewer 1) -> peer recode ->
    // viewer 2 FountainDecoder -> AONT disentangle -> exact byte-for-byte match!
    let original = deterministic_payload(9_876, 0xE2E2);
    let anchor =
        HoloBoundaryAnchor::project(&original, 6, b"realm:veilos-public-demo").expect("anchor");
    assert_eq!(anchor.to_bytes().len(), 80);

    let entangled = aont_entangle(&original).expect("aont entangle");
    let block_count = 6u16;
    let encoder = FountainEncoder::new(&entangled, block_count, 100).expect("fountain encoder");

    // Viewer 1 watches/caches droplets 0..4 inside a bounded SwarmCarryCache (64 KiB cap)
    let mut viewer1_cache = SwarmCarryCache::new(64 * 1024).expect("swarm cache");
    for id in 0u64..4 {
        let d = encoder.emit_droplet(id);
        let key = *blake3::hash(&id.to_le_bytes()).as_bytes();
        viewer1_cache.put_droplet(key, d).expect("put droplet");
    }

    // Viewer 1 serves 2 fresh recoded droplets to Viewer 2 without ever decoding!
    let recoded_1 = viewer1_cache
        .serve_recoded_droplet(&encoder.commitment(), &[0xAA; 32])
        .expect("serve recoded 1");
    let recoded_2 = viewer1_cache
        .serve_recoded_droplet(&encoder.commitment(), &[0xBB; 32])
        .expect("serve recoded 2");
    assert_eq!(viewer1_cache.stats().droplets_recoded, 2);
    assert!(viewer1_cache.stats().bytes_served > 0);

    // Viewer 2 combines Viewer 1's 2 recoded droplets + 4 fresh droplets from other peers (ids 5..9)
    let mut viewer2 = FountainDecoder::from_droplet_header(&recoded_1).expect("viewer2 decoder");
    assert!(viewer2.absorb(&recoded_1).expect("absorb r1"));
    assert!(viewer2.absorb(&recoded_2).expect("absorb r2"));
    for id in 5u64..12 {
        let _ = viewer2
            .absorb(&encoder.emit_droplet(id))
            .expect("absorb peer droplet");
        if viewer2.is_ready() {
            break;
        }
    }
    assert!(viewer2.is_ready());

    let reconstructed_entangled = viewer2.decode().expect("RLNC decode");
    assert_eq!(reconstructed_entangled, entangled);

    let recovered_original = aont_disentangle(&reconstructed_entangled).expect("AONT disentangle");
    assert_eq!(recovered_original, original);
    assert!(anchor.verify_bulk(&recovered_original, b"realm:veilos-public-demo"));
}
