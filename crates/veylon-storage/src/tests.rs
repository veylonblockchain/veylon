use super::*;

fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

const CONFIGS: &[(usize, usize)] = &[(1, 2), (2, 3), (3, 5), (4, 6), (6, 9), (10, 14), (16, 24)];

/// all subsets of {0..k} of size `size`
fn subsets(k: usize, size: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    for mask in 0u32..(1u32 << k) {
        if mask.count_ones() as usize == size {
            out.push((0..k).filter(|i| mask & (1 << i) != 0).collect());
        }
    }
    out
}

fn drop_set(shards: &[Vec<u8>], lost: &[usize]) -> Vec<Option<Vec<u8>>> {
    shards.iter().enumerate().map(|(i, s)| if lost.contains(&i) { None } else { Some(s.clone()) }).collect()
}

#[test]
fn lossless_roundtrip_all_configs_and_sizes() {
    // empty, 1 byte, odd size, 100 KB, and a 2 MB multi-block archive-sized blob
    let sizes = [0usize, 1, 7, 1000, 100 * 1024, 2 * 1024 * 1024 + 3];
    for &(n, k) in CONFIGS {
        for (si, &len) in sizes.iter().enumerate() {
            let p = bytes(len, (n * 1000 + k * 10 + si) as u64);
            let (m, shards) = encode("t", &p, n, k).unwrap();
            m.verify().unwrap();
            assert_eq!(shards.len(), k);
            assert!(shards.iter().all(|s| s.len() as u64 == m.shard_size));
            // no loss
            let (out, rej) = reconstruct(&m, shards.iter().cloned().map(Some).collect()).unwrap();
            assert_eq!(out, p, "N={n} K={k} len={len}");
            assert!(rej.is_empty());
            // only parity lost / only data lost
            let parity: Vec<usize> = (n..k).collect();
            assert_eq!(reconstruct(&m, drop_set(&shards, &parity)).unwrap().0, p);
            let first: Vec<usize> = (0..(k - n)).collect();
            assert_eq!(reconstruct(&m, drop_set(&shards, &first)).unwrap().0, p);
        }
    }
}

#[test]
fn multi_block_archive_json_roundtrip() {
    // a realistic archive: serialized JSON array of block-like records
    let blocks: Vec<serde_json::Value> = (1..=64)
        .map(|h| serde_json::json!({"height": h, "parent": hex::encode(bytes(32, h)), "txs": (0..(h % 5)).map(|t| hex::encode(bytes(200, h * 10 + t))).collect::<Vec<_>>()}))
        .collect();
    let p = serde_json::to_vec(&blocks).unwrap();
    let (m, shards) = encode("veylon-devnet/epoch/0/blocks/1-64", &p, 4, 6).unwrap();
    let (out, _) = reconstruct(&m, drop_set(&shards, &[1, 4])).unwrap();
    assert_eq!(out, p);
    let back: Vec<serde_json::Value> = serde_json::from_slice(&out).unwrap();
    assert_eq!(back, blocks);
}

#[test]
fn any_k_minus_n_loss_exact_reconstruction_exhaustive() {
    for &(n, k) in &[(2usize, 3usize), (3, 5), (4, 6), (6, 9), (4, 8)] {
        let p = bytes(10_000 + n * 17, (n * k) as u64);
        let (m, shards) = encode("t", &p, n, k).unwrap();
        let mut cases = 0;
        for lost in subsets(k, k - n) {
            let (out, rej) = reconstruct(&m, drop_set(&shards, &lost)).unwrap();
            assert_eq!(out, p, "N={n} K={k} lost={lost:?}");
            assert!(rej.is_empty());
            cases += 1;
        }
        assert!(cases > 0);
    }
}

#[test]
fn losing_k_minus_n_plus_one_is_a_clean_error() {
    for &(n, k) in &[(2usize, 3usize), (3, 5), (4, 6), (6, 9)] {
        let p = bytes(5000, 7);
        let (m, shards) = encode("t", &p, n, k).unwrap();
        for lost in subsets(k, k - n + 1) {
            let r = std::panic::catch_unwind(|| reconstruct(&m, drop_set(&shards, &lost)));
            let r = r.expect("must not panic");
            assert_eq!(r, Err(StorageError::NotEnoughShards { have: n - 1, need: n }));
        }
    }
    // everything lost
    let (m, _) = encode("t", b"abc", 2, 4).unwrap();
    assert_eq!(reconstruct(&m, vec![None; 4]), Err(StorageError::NotEnoughShards { have: 0, need: 2 }));
}

#[test]
fn corrupted_shard_is_rejected_and_honest_parity_recovers() {
    let p = bytes(100 * 1024, 42);
    let (m, shards) = encode("t", &p, 4, 6).unwrap();
    for victim in 0..6 {
        for &pos in &[0usize, (m.shard_size / 2) as usize, (m.shard_size - 1) as usize] {
            let mut s = shards.clone();
            s[victim][pos] ^= 0x01; // single bit flip
            assert!(m.verify_shard(victim, &s[victim], &m.proof(victim)).is_err());
            // all 6 present, 1 corrupted -> corrupted discarded, 5 honest left, exact result
            let (out, rej) = reconstruct(&m, s.iter().cloned().map(Some).collect()).unwrap();
            assert_eq!(out, p);
            assert_eq!(rej, vec![victim]);
            // 1 lost + 1 corrupted (= K-N bad) -> still exact via the remaining parity shard
            let other = (victim + 1) % 6;
            let mut slots: Vec<Option<Vec<u8>>> = s.into_iter().map(Some).collect();
            slots[other] = None;
            let (out, rej) = reconstruct(&m, slots).unwrap();
            assert_eq!(out, p);
            assert_eq!(rej, vec![victim]);
        }
    }
    // 2 lost + 1 corrupted -> clean error, the corrupted shard is never used
    let mut slots: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
    slots[0] = None;
    slots[5] = None;
    slots[2].as_mut().unwrap()[10] ^= 0xFF;
    assert_eq!(reconstruct(&m, slots), Err(StorageError::NotEnoughShards { have: 3, need: 4 }));
}

#[test]
fn substituted_shard_from_other_manifest_or_index_rejected() {
    let (m1, s1) = encode("a", &bytes(4096, 1), 3, 5).unwrap();
    let (m2, s2) = encode("b", &bytes(4096, 2), 3, 5).unwrap();
    // right length, valid for another manifest
    assert!(m1.verify_shard(0, &s2[0], &m2.proof(0)).is_err());
    // valid shard presented under the wrong index
    assert!(m1.verify_shard(1, &s1[0], &m1.proof(0)).is_err());
    // envelope round trip + tampered proof + tampered manifest id + wrong length
    let env = m1.envelope(3, &s1[3]);
    let json = serde_json::to_string(&env).unwrap();
    let env2: ShardEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(m1.open_envelope(&env2).unwrap(), (3, s1[3].clone()));
    let mut bad = env.clone();
    bad.proof[0][0] ^= 1;
    assert!(m1.open_envelope(&bad).is_err());
    let mut bad = env.clone();
    bad.manifest_root = m2.manifest_root;
    assert!(m1.open_envelope(&bad).is_err());
    let mut bad = env;
    bad.data.push_str("00");
    assert!(m1.open_envelope(&bad).is_err());
}

#[test]
fn tampered_manifest_rejected() {
    let p = bytes(3000, 9);
    let (m, shards) = encode("t", &p, 4, 6).unwrap();
    let json = serde_json::to_string(&m).unwrap();
    let back: Manifest = serde_json::from_str(&json).unwrap();
    assert_eq!(back, m);
    back.verify().unwrap();
    let mut t = m.clone();
    t.payload_len += 1;
    assert!(t.verify().is_err());
    let mut t = m.clone();
    t.shard_hashes[2][0] ^= 1;
    assert!(t.verify().is_err());
    let mut t = m.clone();
    t.label = "x".into();
    assert!(t.verify().is_err());
    let mut t = m.clone();
    t.payload_hash[0] ^= 1;
    assert!(t.verify().is_err());
    assert!(reconstruct(&t, shards.into_iter().map(Some).collect()).is_err());
    // DoS-shaped manifest (huge payload) refused before any allocation
    let mut t = m.clone();
    t.payload_len = MAX_PAYLOAD + 1;
    assert!(t.verify().is_err());
}

#[test]
fn bad_params_rejected() {
    assert!(encode("t", b"x", 0, 2).is_err());
    assert!(encode("t", b"x", 3, 3).is_err());
    assert!(encode("t", b"x", 4, 2).is_err());
    assert!(encode("t", b"x", 100, 300).is_err());
    assert!(encode("t", b"x", 128, 256).is_ok());
}

#[test]
fn merkle_proofs_all_sizes() {
    for n in 1..40usize {
        let leaves: Vec<Hash> = (0..n).map(|i| leaf_hash(i as u32, &bytes(10, i as u64))).collect();
        let root = merkle_root(&leaves);
        for i in 0..n {
            let pr = merkle_proof(&leaves, i);
            assert!(verify_merkle(&root, &leaves[i], i, n, &pr));
            if n > 1 {
                assert!(!verify_merkle(&root, &leaves[(i + 1) % n], i, n, &pr));
            }
            assert!(!verify_merkle(&root, &leaves[i], i + n, n, &pr));
        }
    }
}

#[test]
fn deterministic_balanced_assignment() {
    let (m, _) = encode("t", &bytes(1000, 3), 4, 6).unwrap();
    let members: Vec<String> = (1..=6).map(|i| format!("n{i}")).collect();
    let a = assign(&m.manifest_root, &members, 6, 1);
    let mut rev = members.clone();
    rev.reverse();
    assert_eq!(a, assign(&m.manifest_root, &rev, 6, 1), "order independent");
    // 6 members, 6 shards, replication 1 -> each member holds exactly one shard
    for id in &members {
        assert_eq!(assigned_to(&m.manifest_root, &members, id, 6, 1).len(), 1, "{id}");
    }
    let mut all: Vec<usize> = members.iter().flat_map(|id| assigned_to(&m.manifest_root, &members, id, 6, 1)).collect();
    all.sort();
    assert_eq!(all, (0..6).collect::<Vec<_>>(), "network keeps every shard");
    // replication 2: every shard on 2 distinct members, each member holds 2
    let a2 = assign(&m.manifest_root, &members, 6, 2);
    assert!(a2.iter().all(|v| v.len() == 2 && v[0] != v[1]));
    for id in &members {
        assert_eq!(assigned_to(&m.manifest_root, &members, id, 6, 2).len(), 2);
    }
    // 3 members, 6 shards -> 2 each
    let few: Vec<String> = (1..=3).map(|i| format!("n{i}")).collect();
    for id in &few {
        assert_eq!(assigned_to(&m.manifest_root, &few, id, 6, 1).len(), 2);
    }
    // non-member / no member list -> full archive node
    assert_eq!(assigned_to(&m.manifest_root, &[], "x", 6, 1).len(), 6);
    assert_eq!(assigned_to(&m.manifest_root, &members, "outsider", 6, 1).len(), 6);
}

#[test]
fn t6c_holographic_12_of_20_survives_8_dead_carriers() {
    use std::time::Instant;
    // one "page": 1 MiB of deterministic pseudo-random bytes (BLAKE3 XOF)
    let mut page = vec![0u8; 1 << 20];
    blake3::Hasher::new_derive_key("veylon t6c test page").finalize_xof().fill(&mut page);
    let digest = *blake3::hash(&page).as_bytes();
    let t = Instant::now();
    let (m, shards) = encode("t6c/page/0", &page, 12, 20).unwrap();
    let enc_us = t.elapsed().as_micros();
    m.verify().unwrap();
    let stored: usize = shards.iter().map(|s| s.len()).sum();
    // failure patterns: first 8, last 8, all data shards 0..8, every other, and 60 pseudo-random sets
    let mut patterns: Vec<Vec<usize>> = vec![(0..8).collect(), (12..20).collect(), (4..12).collect(), (0..16).step_by(2).collect()];
    let mut x = blake3::Hasher::new_derive_key("veylon t6c kill patterns").finalize_xof();
    for _ in 0..60 {
        let mut idx: Vec<usize> = (0..20).collect();
        for i in (1..20).rev() {
            let mut b = [0u8; 1];
            x.fill(&mut b);
            idx.swap(i, b[0] as usize % (i + 1));
        }
        patterns.push(idx[..8].to_vec());
    }
    let (mut max_us, mut tot_us) = (0u128, 0u128);
    for dead in &patterns {
        assert_eq!(dead.len(), 8);
        let slots: Vec<Option<Vec<u8>>> = shards.iter().enumerate().map(|(i, s)| if dead.contains(&i) { None } else { Some(s.clone()) }).collect();
        let t = Instant::now();
        let (out, rejected) = reconstruct(&m, slots).unwrap();
        let us = t.elapsed().as_micros();
        max_us = max_us.max(us);
        tot_us += us;
        assert!(rejected.is_empty());
        assert_eq!(*blake3::hash(&out).as_bytes(), digest, "byte-identical rebuild");
        assert_eq!(out, page);
    }
    // 9 dead carriers (only 11 left) must fail; a corrupted surviving shard is rejected, not trusted
    let slots: Vec<Option<Vec<u8>>> = shards.iter().enumerate().map(|(i, s)| if i < 9 { None } else { Some(s.clone()) }).collect();
    assert!(matches!(reconstruct(&m, slots), Err(StorageError::NotEnoughShards { have: 11, need: 12 })));
    let mut slots: Vec<Option<Vec<u8>>> = shards.iter().enumerate().map(|(i, s)| if i < 7 { None } else { Some(s.clone()) }).collect();
    slots[10].as_mut().unwrap()[0] ^= 1;
    let (out, rejected) = reconstruct(&m, slots).unwrap();
    assert_eq!(rejected, vec![10]);
    assert_eq!(*blake3::hash(&out).as_bytes(), digest);
    println!("T6-METRIC holo k=12 n=20 page_bytes={} shard_bytes={} stored_bytes={stored} overhead={:.4} encode_us={enc_us} patterns={} killed=8 rebuild_avg_us={} rebuild_max_us={max_us} blake3={} identical=true",
        page.len(), m.shard_size, stored as f64 / page.len() as f64, patterns.len(), tot_us / patterns.len() as u128, hex::encode(digest));
}


#[test]
fn t6b_account_proof_verifies_and_rejects_forgery() {
    use crate::light::*;
    let ids: Vec<[u8; 32]> = (0..37u8).map(|i| *blake3::hash(&[i]).as_bytes()).collect();
    let leaves: Vec<[u8; 32]> = ids.iter().enumerate().map(|(i, id)| account_leaf(id, 1_000 + i as u64, i as u64)).collect();
    let root = accounts_root(&leaves);
    for i in [0usize, 17, 36] {
        let p = AccountProof { height: 9, accounts_root: root, id: ids[i], available: 1_000 + i as u64, nonce: i as u64, index: i as u32, n_leaves: 37, proof: crate::merkle_proof(&leaves, i) };
        assert!(p.verify(&root));
        let mut f = p.clone();
        f.available += 1;
        assert!(!f.verify(&root), "inflated balance rejected");
        let mut f = p.clone();
        f.id = ids[(i + 1) % 37];
        assert!(!f.verify(&root), "other account id rejected");
        assert!(!p.verify(&[0u8; 32]), "untrusted root rejected");
    }
}
