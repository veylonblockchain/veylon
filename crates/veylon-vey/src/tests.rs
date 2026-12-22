use super::*;
use veylon_types::PowHeader;

const CHAIN: &str = "veylon-devnet";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn account(k: &SigningKey) -> String {
    hex::encode(veylon_crypto::keys::account_id(k.public_key()))
}

fn files() -> Vec<File> {
    vec![
        File { path: "style.css".into(), data: b"body{color:#123}".to_vec() },
        File { path: "index.html".into(), data: "<h1>hello</h1>".repeat(500).into_bytes() },
    ]
}

/// A published site: record, manifest, all fragments.
fn site(owner: &SigningKey, seq: u64) -> (SiteRecord, Manifest, Vec<Vec<u8>>) {
    let (m, shards) = split("demo.vey", &pack(files()).unwrap()).unwrap();
    (SiteRecord::sign(owner, CHAIN, "demo.vey", &m, seq, 1_000), m, shards)
}

fn pick(shards: &[Vec<u8>], which: &[usize]) -> Vec<(usize, Vec<u8>)> {
    which.iter().map(|&i| (i, shards[i].clone())).collect()
}

fn proof(owner: &SigningKey) -> OwnershipProof {
    let pk = owner.public_key().to_vec();
    let sig = owner.sign(&domain_msg(CHAIN, &pk, "demo", 1, 500, 10, 0));
    let tx = Tx::DomainRegister { owner_pk: pk, name: "demo".into(), terms: 1, price: 500, fee: 10, nonce: 0, sig };
    let tx_root = veylon_types::tx_root(std::slice::from_ref(&tx));
    let header = PowHeader { chain_id: CHAIN.into(), version: 1, height: 7, parent: [1; 32], tx_root, timestamp_ms: 1, algo: 1, difficulty: 1, nonce: 0 };
    OwnershipProof { height: 7, header, tx_hashes: vec![hex::encode(tx.hash())], tx }
}

fn body(owner: &SigningKey, record: Option<SiteRecord>) -> Body {
    Body {
        v: 1,
        chain_id: CHAIN.into(),
        name: "demo.vey".into(),
        nonce: "n1".into(),
        height: 20,
        tip: "00".into(),
        owner: account(owner),
        registered_owner: account(owner),
        registered_height: 7,
        expires_at_height: 1_000,
        active: true,
        site: record,
        proof: Some(proof(owner)),
    }
}

#[test]
fn bundle_round_trip_and_bad_paths() {
    let bundle = pack(files()).unwrap();
    let out = unpack(&bundle).unwrap();
    assert_eq!(out.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["index.html", "style.css"]);
    let mut reversed = files();
    reversed.reverse();
    assert_eq!(pack(reversed).unwrap(), bundle, "same files, same bytes");
    for bad in ["../x", "/x", "a//b", "a/./b", "a\\b", "", "a b"] {
        assert!(!safe_path(bad), "{bad}");
    }
    assert!(pack(vec![File { path: "a.txt".into(), data: vec![] }]).is_err(), "no index.html");
    assert!(unpack(&bundle[..bundle.len() - 1]).is_err());
}

#[test]
fn any_four_of_eight_fragments() {
    let owner = key(1);
    let (record, m, shards) = site(&owner, 1);
    let mut tried = 0;
    for mask in 0u32..256 {
        if mask.count_ones() != DATA_SHARDS as u32 {
            continue;
        }
        let which: Vec<usize> = (0..TOTAL_SHARDS).filter(|i| mask & (1 << i) != 0).collect();
        let (out, refused) = open_site(&record, &m, pick(&shards, &which)).unwrap();
        assert_eq!((out.len(), refused), (2, 0));
        tried += 1;
    }
    assert_eq!(tried, 70);
    assert!(open_site(&record, &m, pick(&shards, &[0, 1, 2])).is_err(), "three are not enough");
}

#[test]
fn a_tampered_fragment_is_refused() {
    let owner = key(1);
    let (record, m, shards) = site(&owner, 1);
    let mut got = pick(&shards, &[0, 1, 2, 3, 4]);
    got[1].1[0] ^= 1;
    let (out, refused) = open_site(&record, &m, got.clone()).unwrap();
    assert_eq!((out.len(), refused), (2, 1));
    got.truncate(4);
    assert!(open_site(&record, &m, got).is_err());
}

#[test]
fn content_the_owner_did_not_sign_is_refused() {
    let owner = key(1);
    let (record, ..) = site(&owner, 1);
    let mut other = files();
    other[1].data = b"<h1>fake</h1>".to_vec();
    let (m, shards) = split("demo.vey", &pack(other).unwrap()).unwrap();
    assert!(open_site(&record, &m, pick(&shards, &[0, 1, 2, 3])).is_err());
}

#[test]
fn a_forged_site_record_is_refused() {
    let (owner, thief) = (key(1), key(2));
    let (record, ..) = site(&owner, 1);
    record.verify(CHAIN, "demo.vey", &account(&owner)).unwrap();
    let (stolen, ..) = site(&thief, 9);
    assert!(stolen.verify(CHAIN, "demo.vey", &account(&owner)).is_err(), "not the owner");
    let mut edited = record.clone();
    edited.root = "11".repeat(32);
    assert!(edited.verify(CHAIN, "demo.vey", &account(&owner)).is_err(), "edited");
    assert!(record.verify("veylon-mainnet", "demo.vey", &account(&owner)).is_err(), "other network");
    assert!(record.verify(CHAIN, "other.vey", &account(&owner)).is_err(), "other name");
}

#[test]
fn answers_are_checked_by_the_reader() {
    let (owner, node) = (key(1), key(3));
    let (record, ..) = site(&owner, 1);
    let answer = Answer::sign(&node, &body(&owner, Some(record)));
    let ok = answer.verify(CHAIN, "demo", "n1").unwrap();
    assert!(ok.proven);
    assert_eq!(ok.resolver_id, resolver_id(node.public_key()));
    assert!(answer.verify(CHAIN, "demo", "n2").is_err(), "replayed");
    assert!(answer.verify(CHAIN, "other", "n1").is_err());
    let mut tampered = answer.clone();
    tampered.body = tampered.body.replace("\"height\":20", "\"height\":21");
    assert!(tampered.verify(CHAIN, "demo", "n1").is_err());
    let mut expired = body(&owner, None);
    expired.expires_at_height = 20;
    assert!(Answer::sign(&node, &expired).verify(CHAIN, "demo", "n1").is_err());
    // a resolver that serves a thief's site under the real owner's proof
    let (stolen, ..) = site(&key(2), 9);
    assert!(Answer::sign(&node, &body(&owner, Some(stolen))).verify(CHAIN, "demo", "n1").is_err());
}

#[test]
fn a_lying_resolver_cannot_win_alone() {
    let (owner, thief) = (key(1), key(2));
    let (record, ..) = site(&owner, 1);
    // every honest resolver serves the same block (signatures are randomised: build it once)
    let truth = body(&owner, Some(record));
    let honest = |n: u8| Answer::sign(&key(n), &truth).verify(CHAIN, "demo", "n1").unwrap();
    // the liar invents a block in which the thief registered the name
    let (stolen, ..) = site(&thief, 9);
    let lie = Answer::sign(&key(9), &body(&thief, Some(stolen))).verify(CHAIN, "demo", "n1").unwrap();
    assert!(agree(&[honest(3), lie.clone()], 2).is_err());
    assert!(agree(&[lie.clone(), lie], 2).is_err(), "one resolver twice is one answer");
    let two = [honest(3), honest(4)];
    assert_eq!(agree(&two, 2).unwrap().body.owner, account(&owner));
    // a resolver that has only the older record does not block the newer one
    let (newer, ..) = site(&owner, 2);
    let fresh = Answer::sign(&key(5), &Body { site: Some(newer), ..truth.clone() }).verify(CHAIN, "demo", "n1").unwrap();
    assert_eq!(agree(&[honest(3), fresh], 2).unwrap().body.site.as_ref().unwrap().seq, 2);
}
