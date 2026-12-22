use veylon_crypto::agility::{verify_tagged, AlgId, AnySigningKey};
use std::time::Instant;
fn main() {
    for alg in [AlgId::MlDsa65, AlgId::SlhDsaShake128s, AlgId::HybridMlDsa65SlhDsa128s] {
        let t = Instant::now();
        let k = AnySigningKey::from_seed(alg, &[9; 32]).unwrap();
        let kg = t.elapsed();
        let n = if alg == AlgId::MlDsa65 { 200 } else { 5 };
        let t = Instant::now();
        let mut sig = vec![];
        for _ in 0..n { sig = k.sign(b"bench"); }
        let s = t.elapsed() / n;
        let pk = k.public_key();
        let t = Instant::now();
        for _ in 0..n { assert!(verify_tagged(&pk, b"bench", &sig, |_| true)); }
        let v = t.elapsed() / n;
        println!("{:<40} pk {:>5} B  sig {:>6} B  keygen {:>9.2?}  sign {:>9.2?}  verify {:>9.2?}", alg.info().name, pk.len(), sig.len(), kg, s, v);
    }
}
