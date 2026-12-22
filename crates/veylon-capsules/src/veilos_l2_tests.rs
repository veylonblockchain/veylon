//! Comprehensive real-crypto unit and integration tests for VeilOS L2:
//! - `HSRS v1` random-access holographic streaming (missing + tampered shards)
//! - `PqKeyring` multi-recipient `ML-KEM-768` wrap/unwrap, revocation, `ML-DSA-65` tamper checks
//! - `VeyFS v1` Copy-on-Write DAG, seed-roaming remount, and zero-plaintext ciphertext checks

use std::collections::BTreeSet;

use crate::{
    chunk_shard_merkle_proof, compute_recipient_tag, encode_private_capsule, encode_public_capsule,
    unwrap_content_key, verify_ml_dsa_65_with_context, ByteRange, CapsuleConfig, CapsuleError,
    HsrsStreamReader, MemoryBlockStore, MlDsaKeypair, MlKemKeypair, PqKeyring, VeyFs, VeyFsEntry,
    VeyFsFileMeta,
};

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn test_hsrs_byte_range_plan_boundaries() {
    // 5 chunks of 1024 bytes + 300-byte tail = 5420 bytes
    let total = 5 * 1024 + 300;
    let cs = 1024;

    // Single-chunk mid-chunk seek
    let p1 = ByteRange::new(1100, 1500).unwrap().plan(total, cs).unwrap();
    assert_eq!(p1.first_chunk, 1);
    assert_eq!(p1.last_chunk, 1);
    assert_eq!(p1.head_skip, 76);
    assert_eq!(p1.tail_take, 476);
    assert_eq!(p1.expected_len, 400);

    // Exact chunk boundary
    let p2 = ByteRange::new(1024, 2048).unwrap().plan(total, cs).unwrap();
    assert_eq!(p2.first_chunk, 1);
    assert_eq!(p2.last_chunk, 1);
    assert_eq!(p2.head_skip, 0);
    assert_eq!(p2.tail_take, 1024);
    assert_eq!(p2.expected_len, 1024);

    // Cross-chunk seek spanning 3 chunks (chunks 1, 2, 3)
    let p3 = ByteRange::new(2000, 3200).unwrap().plan(total, cs).unwrap();
    assert_eq!(p3.first_chunk, 1);
    assert_eq!(p3.last_chunk, 3);
    assert_eq!(p3.head_skip, 976);
    assert_eq!(p3.tail_take, 128);
    assert_eq!(p3.expected_len, 1200);

    // Tail seek into partial final chunk (chunk 5)
    let p4 = ByteRange::new(total - 100, total)
        .unwrap()
        .plan(total, cs)
        .unwrap();
    assert_eq!(p4.first_chunk, 5);
    assert_eq!(p4.last_chunk, 5);
    assert_eq!(p4.head_skip, 200);
    assert_eq!(p4.tail_take, 300);
    assert_eq!(p4.expected_len, 100);

    // Out-of-bounds and inverted ranges rejected
    assert!(ByteRange::new(500, 500).is_err());
    assert!(ByteRange::new(600, 500).is_err());
    assert!(ByteRange::new(0, total + 1).unwrap().plan(total, cs).is_err());
}

#[test]
fn test_hsrs_random_access_encrypted_with_missing_and_tampered_shards() {
    // Multi-chunk encrypted payload (6 chunks, 4-of-7 RS => tolerates 3 bad/missing shards per chunk).
    let chunk_size = 4096u32;
    let payload = deterministic_bytes(5 * (chunk_size as usize) + 1777, 0xA11CE);
    let alice_kem = MlKemKeypair::generate().expect("keygen");

    let config = CapsuleConfig {
        chunk_size,
        data_shards: 4,
        total_shards: 7,
        content_type: "video/mp4".to_string(),
        owner_pk_hash: *blake3::hash(b"owner-alice").as_bytes(),
    };
    let encoded =
        encode_private_capsule(&payload, &config, &alice_kem.encaps_key).expect("encode private");
    let content_key =
        unwrap_content_key(&encoded.manifest, alice_kem.decaps_key_bytes()).expect("unwrap key");

    let reader =
        HsrsStreamReader::new(encoded.manifest.clone(), Some(*content_key)).expect("reader");

    // 1) Cross-chunk seek spanning chunks 2, 3, 4 ONLY (chunks 0, 1, 5 must NEVER be requested!)
    let range = ByteRange::new(2 * 4096 + 511, 4 * 4096 + 999).expect("range");
    let mut requested_chunks = BTreeSet::new();

    let report = reader
        .read_range_with_report(
            range,
            |chunk_idx| {
                requested_chunks.insert(chunk_idx);
                encoded.stream_proof(chunk_idx)
            },
            |chunk_idx, shard_idx| {
                // Simulate 2 missing shards (0 and 3) + 1 silently tampered shard (1) per chunk!
                // Since N=4, K=7, shards {2, 4, 5, 6} provide exactly 4 valid shards.
                if shard_idx == 0 || shard_idx == 3 {
                    return Ok(None);
                }
                let chunk = &encoded.chunks[chunk_idx as usize];
                let mut data = chunk.shards[shard_idx as usize].clone();
                let proof = chunk_shard_merkle_proof(chunk, shard_idx as usize)?;
                if shard_idx == 1 {
                    // Tamper with a byte inside shard 1 -> must fail BLAKE3 Merkle proof & be skipped!
                    data[0] ^= 0xFF;
                }
                Ok(Some((data, proof)))
            },
        )
        .expect("HSRS cross-chunk read must succeed despite 2 missing + 1 tampered shard");

    assert_eq!(
        report.bytes,
        payload[range.start as usize..range.end_exclusive as usize]
    );
    assert_eq!(report.chunks_fetched, vec![2, 3, 4]);
    assert_eq!(requested_chunks, BTreeSet::from([2u32, 3, 4]));
    // 3 chunks * 4 valid shards verified = 12, 3 chunks * 1 tampered shard rejected = 3, 3 chunks * 2 missing = 6
    assert_eq!(report.shards_verified, 12);
    assert_eq!(report.shards_rejected, 3);
    assert_eq!(report.shards_missing, 6);

    // 2) Single-chunk tail seek (like reading MP4 moov atom or PDF xref at end of file)
    let tail_range = ByteRange::new(payload.len() as u64 - 256, payload.len() as u64).unwrap();
    let tail_report = reader
        .read_range_with_report(
            tail_range,
            |c| encoded.stream_proof(c),
            |c, s| {
                let chunk = &encoded.chunks[c as usize];
                Ok(Some((
                    chunk.shards[s as usize].clone(),
                    chunk_shard_merkle_proof(chunk, s as usize)?,
                )))
            },
        )
        .expect("tail seek");
    assert_eq!(tail_report.chunks_fetched, vec![5]);
    assert_eq!(
        tail_report.bytes,
        payload[payload.len() - 256..payload.len()]
    );
    // Stops fetching as soon as N=4 shards are verified!
    assert_eq!(tail_report.shards_verified, 4);

    // 3) If too many shards are missing/tampered (only 3 valid < N=4), read MUST fail cleanly.
    let err = reader
        .read_range(
            ByteRange::new(0, 128).unwrap(),
            |c| encoded.stream_proof(c),
            |c, s| {
                if s >= 3 {
                    return Ok(None);
                }
                let chunk = &encoded.chunks[c as usize];
                Ok(Some((
                    chunk.shards[s as usize].clone(),
                    chunk_shard_merkle_proof(chunk, s as usize)?,
                )))
            },
        )
        .unwrap_err();
    assert!(matches!(err, CapsuleError::Storage(_)));
}

#[test]
fn test_hsrs_public_capsule_streaming_and_wrong_key_rejection() {
    let payload = deterministic_bytes(3 * 2048 + 500, 0xBEEF);
    let config = CapsuleConfig {
        chunk_size: 2048,
        data_shards: 4,
        total_shards: 6,
        content_type: "application/pdf".to_string(),
        owner_pk_hash: *blake3::hash(b"public-author").as_bytes(),
    };
    let encoded = encode_public_capsule(&payload, &config).expect("encode public");

    // Supplying a content key for a Public capsule must be rejected.
    assert!(HsrsStreamReader::new(encoded.manifest.clone(), Some([0x11; 32])).is_err());

    let reader = HsrsStreamReader::new(encoded.manifest.clone(), None).expect("public reader");
    let range = ByteRange::new(1900, 2300).unwrap();
    let bytes = reader
        .read_range(
            range,
            |c| encoded.stream_proof(c),
            |c, s| {
                let chunk = &encoded.chunks[c as usize];
                Ok(Some((
                    chunk.shards[s as usize].clone(),
                    chunk_shard_merkle_proof(chunk, s as usize)?,
                )))
            },
        )
        .expect("public range read");
    assert_eq!(bytes, payload[1900..2300]);
}

#[test]
fn test_pq_keyring_multi_recipient_revocation_and_mldsa_tamper_detection() {
    let owner_dsa = MlDsaKeypair::generate().expect("owner ML-DSA-65");
    let attacker_dsa = MlDsaKeypair::generate().expect("attacker ML-DSA-65");

    let alice_kem = MlKemKeypair::generate().expect("alice ML-KEM-768");
    let bob_kem = MlKemKeypair::generate().expect("bob ML-KEM-768");
    let carol_kem = MlKemKeypair::generate().expect("carol ML-KEM-768");

    let alice_tag = compute_recipient_tag(b"vey1@alice");
    let bob_tag = compute_recipient_tag(b"vey1@bob");
    let carol_tag = compute_recipient_tag(b"vey1@carol");
    assert_ne!(alice_tag, bob_tag);
    assert_ne!(bob_tag, carol_tag);

    let capsule_id = *blake3::hash(b"capsule-video-001").as_bytes();
    let content_key: [u8; 32] = *blake3::hash(b"super-secret-content-key").as_bytes();

    let mut keyring = PqKeyring::new(capsule_id, &owner_dsa).expect("new keyring");
    keyring.verify_keyring().expect("empty keyring verifies");
    assert_eq!(keyring.revision, 1);

    // Add Alice, Bob, and Carol without touching any shards.
    keyring
        .add_recipient(&content_key, alice_tag, &alice_kem.encaps_key, &owner_dsa)
        .expect("add alice");
    keyring
        .add_recipient(&content_key, bob_tag, &bob_kem.encaps_key, &owner_dsa)
        .expect("add bob");
    keyring
        .add_recipient(&content_key, carol_tag, &carol_kem.encaps_key, &owner_dsa)
        .expect("add carol");
    assert_eq!(keyring.recipient_count(), 3);
    assert_eq!(keyring.revision, 4);
    keyring.verify_keyring().expect("signed keyring verifies");

    // Verify plaintext recipient handles do not appear anywhere in serialized keyring.
    let serialized = serde_json::to_vec(&keyring).expect("serialize keyring");
    assert!(!serialized.windows(10).any(|w| w == b"vey1@alice"));
    assert!(!serialized.windows(8).any(|w| w == b"vey1@bob"));

    // All three recipients unwrap the EXACT 32-byte content key!
    let k_alice = keyring
        .unwrap_for_recipient(alice_kem.decaps_key_bytes(), &alice_tag)
        .expect("alice unwrap");
    let k_bob = keyring
        .unwrap_for_recipient(bob_kem.decaps_key_bytes(), &bob_tag)
        .expect("bob unwrap");
    let k_carol = keyring
        .unwrap_for_recipient(carol_kem.decaps_key_bytes(), &carol_tag)
        .expect("carol unwrap");
    assert_eq!(&*k_alice, &content_key);
    assert_eq!(&*k_bob, &content_key);
    assert_eq!(&*k_carol, &content_key);

    // Wrong secret key for Alice's tag MUST fail!
    assert!(keyring
        .unwrap_for_recipient(bob_kem.decaps_key_bytes(), &alice_tag)
        .is_err());

    // Attacker cannot add or revoke recipients!
    assert!(keyring
        .add_recipient(&content_key, bob_tag, &bob_kem.encaps_key, &attacker_dsa)
        .is_err());
    assert!(keyring.revoke_recipient(&bob_tag, &attacker_dsa).is_err());

    // Revoke Bob -> Bob can no longer unwrap, while Alice & Carol continue working!
    let removed = keyring
        .revoke_recipient(&bob_tag, &owner_dsa)
        .expect("revoke bob");
    assert!(removed);
    assert_eq!(keyring.recipient_count(), 2);
    assert!(!keyring.has_recipient(&bob_tag));
    assert!(matches!(
        keyring.unwrap_for_recipient(bob_kem.decaps_key_bytes(), &bob_tag),
        Err(CapsuleError::NotFound(_))
    ));
    assert_eq!(
        &*keyring
            .unwrap_for_recipient(alice_kem.decaps_key_bytes(), &alice_tag)
            .expect("alice still works"),
        &content_key
    );

    // Tamper with keyring metadata (e.g. revision or recipient entry) -> ML-DSA-65 check fails!
    let mut tampered_rev = keyring.clone();
    tampered_rev.revision += 99;
    assert!(tampered_rev.verify_keyring().is_err());
    assert!(tampered_rev
        .unwrap_for_recipient(alice_kem.decaps_key_bytes(), &alice_tag)
        .is_err());

    let mut tampered_ct = keyring.clone();
    tampered_ct.entries[0].wrapped_key_ct[0] ^= 0x01;
    assert!(tampered_ct.verify_keyring().is_err());
}

#[test]
fn test_veyfs_cow_mutations_seed_roaming_and_zero_plaintext_leakage() {
    let user_seed = b"veylon-master-seed-32-bytes-demo-0001";
    let wrong_seed = b"attacker-wrong-seed-32-bytes-00000002";

    let author_dsa = MlDsaKeypair::generate().expect("author ML-DSA-65");
    let doc_capsule_root = *blake3::hash(b"capsule-whitepaper-pdf").as_bytes();
    let media_capsule_root = *blake3::hash(b"capsule-movie-mp4").as_bytes();
    let author_sig = author_dsa
        .sign_with_context(&doc_capsule_root, b"Veylon/VeyFS/Author/v1")
        .expect("author sig");

    let mut fs = VeyFs::init_empty(user_seed, MemoryBlockStore::new(), 1_766_000_000)
        .expect("init empty VeyFS");
    let root0 = fs.root_hash();

    // Create two sibling subtrees: /Documents and /Media
    fs.mkdir("/Documents/Research", 1_766_000_001)
        .expect("mkdir Documents/Research");
    fs.mkdir("/Media/Videos", 1_766_000_002)
        .expect("mkdir Media/Videos");

    fs.put_file(
        "/Documents/Research/veylon-secret-whitepaper.pdf",
        VeyFsFileMeta {
            mime: "application/pdf".to_string(),
            size: 1_245_000,
            capsule_root: doc_capsule_root,
            keyring_hash: None,
            author_sig: Some(author_sig.clone()),
        },
        1_766_000_003,
    )
    .expect("put pdf");

    fs.put_file(
        "/Media/Videos/quantum-keynote.mp4",
        VeyFsFileMeta {
            mime: "video/mp4".to_string(),
            size: 48_000_000,
            capsule_root: media_capsule_root,
            keyring_hash: Some(*blake3::hash(b"keyring-01").as_bytes()),
            author_sig: None,
        },
        1_766_000_004,
    )
    .expect("put mp4");

    // Record /Media dir_root BEFORE modifying /Documents -> CoW MUST keep /Media untouched!
    let media_dir_before = match fs.stat("/Media").expect("stat Media") {
        VeyFsEntry::Dir { dir_root, .. } => dir_root,
        _ => panic!("expected dir"),
    };
    let root_before_edit = fs.root_hash();

    // Add another file inside /Documents/Research
    fs.put_file(
        "/Documents/Research/notes.md",
        VeyFsFileMeta {
            mime: "text/markdown".to_string(),
            size: 2048,
            capsule_root: *blake3::hash(b"capsule-notes").as_bytes(),
            keyring_hash: None,
            author_sig: None,
        },
        1_766_000_005,
    )
    .expect("put notes");

    let root_after_edit = fs.root_hash();
    assert_ne!(root_after_edit, root_before_edit);
    assert_ne!(root_after_edit, root0);

    let media_dir_after = match fs.stat("/Media").expect("stat Media after") {
        VeyFsEntry::Dir { dir_root, .. } => dir_root,
        _ => panic!("expected dir"),
    };
    assert_eq!(
        media_dir_before, media_dir_after,
        "CoW mutation under /Documents MUST NOT rewrite unrelated /Media subtree"
    );

    // Inspect EVERY encrypted block in the store: ZERO filenames or MIME strings may appear in plaintext!
    let forbidden_strings: &[&[u8]] = &[
        b"Documents",
        b"Research",
        b"veylon-secret-whitepaper.pdf",
        b"quantum-keynote.mp4",
        b"notes.md",
        b"application/pdf",
        b"video/mp4",
        b"text/markdown",
    ];
    for (_id, ciphertext_block) in fs.store().blocks() {
        for needle in forbidden_strings {
            assert!(
                !ciphertext_block.windows(needle.len()).any(|w| w == *needle),
                "plaintext leak detected in VeyFS block store for {:?}",
                String::from_utf8_lossy(needle)
            );
        }
    }

    // Seed-roaming test: clone ONLY the encrypted block store + 32-byte root_hash to a brand-new device!
    let synced_blocks = fs.store().clone();
    let anchored_root = fs.root_hash();

    // Attacker without user_seed CANNOT mount!
    assert!(VeyFs::mount(wrong_seed, anchored_root, synced_blocks.clone()).is_err());

    // Brand-new device with user_seed + anchored_root mounts and reads the full tree!
    let mut new_device =
        VeyFs::mount(user_seed, anchored_root, synced_blocks).expect("mount on new device");

    let root_entries = new_device.ls("/").expect("ls /");
    let root_names: Vec<&str> = root_entries.iter().map(|e| e.name()).collect();
    assert_eq!(root_names, vec!["Documents", "Media"]);

    let research_entries = new_device.ls("/Documents/Research").expect("ls Research");
    let research_names: Vec<&str> = research_entries.iter().map(|e| e.name()).collect();
    assert_eq!(
        research_names,
        vec!["notes.md", "veylon-secret-whitepaper.pdf"]
    );

    // Verify file metadata & ML-DSA-65 author authenticity signature survived roaming intact!
    match new_device
        .resolve_path("/Documents/Research/veylon-secret-whitepaper.pdf")
        .expect("resolve pdf")
    {
        VeyFsEntry::File {
            mime,
            size,
            capsule_root,
            author_sig: Some(sig),
            ..
        } => {
            assert_eq!(mime, "application/pdf");
            assert_eq!(size, 1_245_000);
            assert_eq!(capsule_root, doc_capsule_root);
            assert!(verify_ml_dsa_65_with_context(
                author_dsa.public_key(),
                &capsule_root,
                &sig,
                b"Veylon/VeyFS/Author/v1"
            ));
        }
        other => panic!("unexpected entry: {other:?}"),
    }

    // CoW rm on the roamed device removes notes.md cleanly while preserving whitepaper.pdf
    new_device
        .rm("/Documents/Research/notes.md", 1_766_000_006)
        .expect("rm notes");
    assert!(new_device.stat("/Documents/Research/notes.md").is_err());
    assert!(new_device
        .stat("/Documents/Research/veylon-secret-whitepaper.pdf")
        .is_ok());

    // Path traversal attempts rejected
    assert!(new_device.stat("/Documents/../Media").is_err());
    assert!(new_device.rm("/", 1_766_000_007).is_err());
}

#[test]
fn test_veilos_l2_end_to_end_capsule_keyring_hsrs_veyfs() {
    // Full VeilOS L2 pipeline:
    // 1. Alice encodes a private multi-chunk video Capsule
    // 2. Alice wraps the content key in a signed PqKeyring for Bob (without re-uploading shards)
    // 3. Alice anchors the video in her encrypted VeyFS desktop
    // 4. Bob verifies the ML-DSA-65 keyring, unwraps the content key with ML-KEM-768,
    //    and streams an arbitrary byte range via HSRS v1 while tolerating missing + tampered shards!
    let owner_dsa = MlDsaKeypair::generate().expect("owner dsa");
    let alice_kem = MlKemKeypair::generate().expect("alice kem");
    let bob_kem = MlKemKeypair::generate().expect("bob kem");

    let video_bytes = deterministic_bytes(4 * 4096 + 777, 0x7E105);
    let config = CapsuleConfig {
        chunk_size: 4096,
        data_shards: 4,
        total_shards: 6,
        content_type: "video/webm".to_string(),
        owner_pk_hash: *blake3::hash(owner_dsa.public_key()).as_bytes(),
    };
    let encoded =
        encode_private_capsule(&video_bytes, &config, &alice_kem.encaps_key).expect("encode");
    let content_key =
        unwrap_content_key(&encoded.manifest, alice_kem.decaps_key_bytes()).expect("alice unwrap");

    let bob_tag = compute_recipient_tag(b"vey1@bob");
    let mut keyring = PqKeyring::new(encoded.manifest.capsule_id, &owner_dsa).expect("keyring");
    keyring
        .add_recipient(&content_key, bob_tag, &bob_kem.encaps_key, &owner_dsa)
        .expect("share with bob");

    let mut alice_fs = VeyFs::init_empty(b"alice-seed-001", MemoryBlockStore::new(), 1_766_000_100)
        .expect("init alice fs");
    alice_fs
        .put_file(
            "/Desktop/demo.webm",
            VeyFsFileMeta {
                mime: encoded.manifest.content_type.clone(),
                size: encoded.manifest.total_bytes,
                capsule_root: encoded.manifest.capsule_id,
                keyring_hash: Some(keyring.keyring_hash()),
                author_sig: None,
            },
            1_766_000_101,
        )
        .expect("put demo.webm");

    // Bob unwraps content key from PqKeyring and streams [3500..9000) via HSRS v1 with 1 missing + 1 tampered shard
    let bob_key = keyring
        .unwrap_for_recipient(bob_kem.decaps_key_bytes(), &bob_tag)
        .expect("bob unwrap");
    let bob_reader =
        HsrsStreamReader::new(encoded.manifest.clone(), Some(*bob_key)).expect("bob reader");

    let range = ByteRange::new(3500, 9000).unwrap();
    let report = bob_reader
        .read_range_with_report(
            range,
            |c| encoded.stream_proof(c),
            |c, s| {
                if s == 0 {
                    return Ok(None); // missing shard 0
                }
                let chunk = &encoded.chunks[c as usize];
                let mut data = chunk.shards[s as usize].clone();
                let proof = chunk_shard_merkle_proof(chunk, s as usize)?;
                if s == 2 {
                    data[5] ^= 0xAA; // tampered shard 2
                }
                Ok(Some((data, proof)))
            },
        )
        .expect("bob HSRS stream");

    assert_eq!(report.bytes, video_bytes[3500..9000]);
    assert_eq!(report.chunks_fetched, vec![0, 1, 2]);
    assert_eq!(report.shards_rejected, 3);
    assert_eq!(report.shards_missing, 3);
    assert_eq!(report.shards_verified, 12);
}
