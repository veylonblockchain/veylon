//! Integration and adversarial tests for `veylon-capsules`.

use crate::{
    answer_por_challenge, encode_private_capsule, encode_public_capsule, reconstruct_chunk,
    verify_por_response, CapsuleConfig, CapsuleError, MlKemKeypair, PorChallenge, SiteBundle,
    VeyGateway,
};

fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn test_multichunk_holographic_streaming_and_compact_l1_manifest() {
    // 6 chunks (~321 KiB total) encoded into N=4, K=7 holographic shards.
    let chunk_size = 64 * 1024;
    let payload = deterministic_payload(5 * chunk_size + 1337);
    let config = CapsuleConfig {
        chunk_size: chunk_size as u32,
        data_shards: 4,
        total_shards: 7,
        content_type: "video/mp4".to_string(),
        owner_pk_hash: *blake3::hash(b"owner-alice").as_bytes(),
    };

    let encoded = encode_public_capsule(&payload, &config).expect("encode public capsule");
    assert_eq!(encoded.manifest.chunk_count, 6);
    assert_eq!(encoded.manifest.total_bytes, payload.len() as u64);

    // Verify L1 CapsuleManifest stays strictly < 1 KiB regardless of multi-chunk payload size.
    let l1_bytes = encoded.manifest.encoded_size_bytes();
    let json_len = serde_json::to_vec(&encoded.manifest)
        .expect("serialize manifest")
        .len();
    println!(
        "[MEASURE] Public L1 CapsuleManifest: canonical={} B, json={} B (payload={} B, chunks={})",
        l1_bytes,
        json_len,
        payload.len(),
        encoded.manifest.chunk_count
    );
    assert!(
        l1_bytes < 1024,
        "L1 CapsuleManifest must be < 1 KiB, got {l1_bytes} bytes"
    );
    assert!(
        json_len < 1024,
        "JSON CapsuleManifest must be < 1 KiB, got {json_len} bytes"
    );

    // Random-access streaming reconstruction of chunk 4 ONLY (skipping chunks 0..3 and 5),
    // after deleting K - N = 3 shards (shards 0, 2, 5).
    let target_idx = 4u32;
    let stream_proof = encoded.stream_proof(target_idx).expect("stream proof");
    let mut partial_shards: Vec<Option<Vec<u8>>> = encoded.chunks[target_idx as usize]
        .shards
        .iter()
        .cloned()
        .map(Some)
        .collect();
    partial_shards[0] = None;
    partial_shards[2] = None;
    partial_shards[5] = None; // 4 of 7 shards remain (exact N threshold).

    let recovered = reconstruct_chunk(&encoded.manifest, &stream_proof, partial_shards, None)
        .expect("reconstruct chunk 4 from 4-of-7 shards");

    let expected_slice =
        &payload[(target_idx as usize * chunk_size)..((target_idx as usize + 1) * chunk_size)];
    assert_eq!(recovered, expected_slice);

    // Deleting one more shard (leaving N - 1 = 3 shards) must fail cleanly.
    let mut too_few: Vec<Option<Vec<u8>>> = encoded.chunks[target_idx as usize]
        .shards
        .iter()
        .cloned()
        .map(Some)
        .collect();
    too_few[0] = None;
    too_few[1] = None;
    too_few[2] = None;
    too_few[3] = None;
    let err = reconstruct_chunk(&encoded.manifest, &stream_proof, too_few, None).unwrap_err();
    assert!(matches!(err, CapsuleError::Storage(_)));
}

#[test]
fn test_private_ml_kem_768_capsule_roundtrip_and_wrong_key_rejection() {
    let recipient = MlKemKeypair::generate().expect("recipient ML-KEM-768 keypair");
    let attacker = MlKemKeypair::generate().expect("attacker ML-KEM-768 keypair");

    let payload = deterministic_payload(140_000);
    let config = CapsuleConfig {
        chunk_size: 64 * 1024,
        data_shards: 3,
        total_shards: 5,
        content_type: "audio/mpeg".to_string(),
        owner_pk_hash: *blake3::hash(b"owner-bob").as_bytes(),
    };

    let encoded = encode_private_capsule(&payload, &config, &recipient.encaps_key)
        .expect("encode private capsule");
    encoded.manifest.verify().expect("verify private manifest");
    println!(
        "[MEASURE] Private ML-KEM-768 L1 CapsuleManifest: canonical={} B (includes 1,088 B FIPS-203 CT + 48 B AEAD wrapped key)",
        encoded.manifest.encoded_size_bytes()
    );

    // Reconstruct middle chunk (chunk 1) with 2 parity/data shards missing.
    let proof = encoded.stream_proof(1).expect("stream proof");
    let mut shards: Vec<Option<Vec<u8>>> =
        encoded.chunks[1].shards.iter().cloned().map(Some).collect();
    shards[1] = None;
    shards[4] = None;

    // Authorized recipient decrypts cleanly.
    let plain = reconstruct_chunk(
        &encoded.manifest,
        &proof,
        shards.clone(),
        Some(recipient.decaps_key_bytes()),
    )
    .expect("authorized recipient decrypts chunk 1");
    assert_eq!(plain, &payload[65536..131072]);

    // Wrong secret key must fail cleanly.
    let wrong_err = reconstruct_chunk(
        &encoded.manifest,
        &proof,
        shards.clone(),
        Some(attacker.decaps_key_bytes()),
    )
    .unwrap_err();
    assert!(matches!(wrong_err, CapsuleError::Crypto(_)));

    // Missing secret key must fail cleanly.
    let missing_err = reconstruct_chunk(&encoded.manifest, &proof, shards, None).unwrap_err();
    assert!(matches!(missing_err, CapsuleError::Crypto(_)));
}

#[test]
fn test_proof_of_retrievability_honest_vs_corrupted_and_cheating_node() {
    let payload = deterministic_payload(200_000);
    let config = CapsuleConfig {
        chunk_size: 64 * 1024,
        data_shards: 4,
        total_shards: 6,
        content_type: "application/octet-stream".to_string(),
        owner_pk_hash: *blake3::hash(b"owner-carol").as_bytes(),
    };

    let encoded = encode_public_capsule(&payload, &config).expect("encode capsule");
    let challenge = PorChallenge::generate(&encoded.manifest, 2, 3).expect("generate challenge");

    // Honest storage node answers and passes verification using ONLY the L1 manifest.
    let honest_resp = answer_por_challenge(&encoded, &challenge).expect("honest response");
    verify_por_response(&encoded.manifest, &challenge, &honest_resp)
        .expect("honest storage node must pass PoR");

    // Corrupted shard byte must fail PoR.
    let mut corrupted = honest_resp.clone();
    corrupted.shard_bytes[0] ^= 0xFF;
    let err = verify_por_response(&encoded.manifest, &challenge, &corrupted).unwrap_err();
    assert!(matches!(err, CapsuleError::InvalidPor(_)));

    // Cheating node recomputing MAC over corrupted shard still fails Merkle inclusion.
    let mut cheating_mac = honest_resp.clone();
    cheating_mac.shard_bytes[10] ^= 0x01;
    cheating_mac.keyed_proof = crate::compute_por_mac(&challenge, &cheating_mac.shard_bytes);
    let err2 = verify_por_response(&encoded.manifest, &challenge, &cheating_mac).unwrap_err();
    assert!(matches!(err2, CapsuleError::InvalidPor(_)));

    // Replaying a valid response against a new challenge nonce must fail.
    let new_challenge = PorChallenge::generate(&encoded.manifest, 2, 3).expect("new challenge");
    let err3 = verify_por_response(&encoded.manifest, &new_challenge, &honest_resp).unwrap_err();
    assert!(matches!(err3, CapsuleError::InvalidPor(_)));
}

#[test]
fn test_vey_gateway_static_site_bundle_and_traversal_rejection() {
    let mut bundle = SiteBundle::new();
    bundle
        .add_file(
            "index.html",
            b"<!doctype html><h1>Hello Veylon</h1><script src='/app.js'></script>".to_vec(),
            None,
        )
        .expect("add index.html");
    bundle
        .add_file("app.js", b"console.log('veylon-live');".to_vec(), None)
        .expect("add app.js");
    bundle
        .add_file("docs/index.html", b"<h1>Docs</h1>".to_vec(), None)
        .expect("add docs/index.html");

    let config = CapsuleConfig {
        chunk_size: 4096,
        data_shards: 3,
        total_shards: 5,
        content_type: "application/octet-stream".to_string(),
        owner_pk_hash: *blake3::hash(b"site-owner").as_bytes(),
    };
    let site_capsule = bundle.encode_capsule(config).expect("encode site capsule");

    let mut gateway = VeyGateway::new("fthelper.app");
    gateway
        .register_site("demo.vey", site_capsule)
        .expect("register demo.vey");

    // Direct .vey resolution: "/" -> index.html
    let root = gateway
        .resolve_request("demo.vey", "/")
        .expect("resolve demo.vey/");
    assert_eq!(root.normalized_path, "index.html");
    assert_eq!(root.mime_type, "text/html; charset=utf-8");
    assert!(String::from_utf8_lossy(&root.bytes).contains("Hello Veylon"));

    // Community gateway resolution: "demo.vey.fthelper.app" + "/app.js"
    let js = gateway
        .resolve_request("demo.vey.fthelper.app", "/app.js")
        .expect("resolve demo.vey.fthelper.app/app.js");
    assert_eq!(js.domain, "demo.vey");
    assert_eq!(js.normalized_path, "app.js");
    assert_eq!(js.mime_type, "application/javascript; charset=utf-8");
    assert_eq!(js.bytes, b"console.log('veylon-live');");

    // Subdirectory index resolution
    let docs = gateway
        .resolve_request("demo.vey", "/docs/")
        .expect("resolve /docs/");
    assert_eq!(docs.normalized_path, "docs/index.html");

    // Strict path traversal & injection attacks MUST be rejected.
    let attack_paths = [
        "../etc/passwd",
        "/../etc/passwd",
        "/assets/../../etc/passwd",
        "/%2e%2e/etc/passwd",
        "/%2E%2E%2fetc%2fpasswd",
        r"/app.js\..\secret",
        "/app.js\0.png",
        r"C:\Windows\System32\drivers\etc\hosts",
    ];
    for attack in attack_paths {
        let res = gateway.resolve_request("demo.vey", attack);
        assert!(
            matches!(res, Err(CapsuleError::PathTraversal(_))),
            "expected PathTraversal error for '{attack}', got {res:?}"
        );
    }
}

#[test]
fn test_tampered_manifest_and_forged_chunk_proof_rejected() {
    let payload = deterministic_payload(150_000);
    let config = CapsuleConfig {
        chunk_size: 64 * 1024,
        data_shards: 3,
        total_shards: 5,
        content_type: "text/plain".to_string(),
        owner_pk_hash: *blake3::hash(b"owner-dave").as_bytes(),
    };
    let encoded = encode_public_capsule(&payload, &config).expect("encode capsule");

    // Tampered total_bytes breaks capsule_id verification.
    let mut bad_manifest = encoded.manifest.clone();
    bad_manifest.total_bytes += 1;
    assert!(matches!(
        bad_manifest.verify(),
        Err(CapsuleError::InvalidManifest(_))
    ));

    // Forged chunk Merkle proof (swapping chunk 0 proof with chunk 1) must be rejected.
    let mut bad_proof = encoded.stream_proof(0).expect("proof 0");
    bad_proof.chunk_index = 1;
    let shards: Vec<Option<Vec<u8>>> = encoded.chunks[0].shards.iter().cloned().map(Some).collect();
    let err = reconstruct_chunk(&encoded.manifest, &bad_proof, shards, None).unwrap_err();
    assert!(matches!(err, CapsuleError::InvalidProof(_)));
}
