//! Salted (hiding) Merkle vector commitment for the zero-knowledge proof system
//! "veylon-stark-v3-zk".
//!
//! winterfell 0.13's MerkleTree commits to H(row) directly, so every unopened sibling leaf in a
//! batch opening is the plain hash of an LDE row. Here each leaf is H(item || salt) with a fresh
//! 32-byte salt from the OS RNG, and only the salts of OPENED leaves are revealed. Unopened
//! leaves are therefore hashes of inputs carrying 256 bits of secret entropy (hiding in the
//! random-oracle model), which is the commitment requirement of ZK-STARK constructions.
use veylon_crypto::hash::random32;
use winterfell::crypto::{hashers::Blake3_256, BatchMerkleProof, Hasher, MerkleTree, MerkleTreeError, VectorCommitment};
use winter_utils::{ByteReader, ByteWriter, Deserializable, DeserializationError, Serializable};
use veylon_crypto::rescue::Felt;

type H = Blake3_256<Felt>;
type D = <H as Hasher>::Digest;

pub struct SaltedMerkle {
    tree: MerkleTree<H>,
    items: Vec<D>,
    salts: Vec<D>,
}

#[derive(Clone)]
pub struct SaltedProof {
    pub salt: D,
    pub path: Vec<D>,
}

pub struct SaltedMultiProof {
    pub salts: Vec<D>,
    pub inner: BatchMerkleProof<H>,
}

fn leaf(item: &D, salt: &D) -> D {
    H::merge(&[*item, *salt])
}

impl Serializable for SaltedProof {
    fn write_into<W: ByteWriter>(&self, t: &mut W) {
        self.salt.write_into(t);
        self.path.write_into(t);
    }
}
impl Deserializable for SaltedProof {
    fn read_from<R: ByteReader>(s: &mut R) -> Result<Self, DeserializationError> {
        Ok(SaltedProof { salt: D::read_from(s)?, path: Vec::<D>::read_from(s)? })
    }
}
impl Serializable for SaltedMultiProof {
    fn write_into<W: ByteWriter>(&self, t: &mut W) {
        t.write_usize(self.salts.len());
        for s in &self.salts {
            s.write_into(t);
        }
        self.inner.write_into(t);
    }
}
impl Deserializable for SaltedMultiProof {
    fn read_from<R: ByteReader>(s: &mut R) -> Result<Self, DeserializationError> {
        let n = s.read_usize()?;
        if n > 4096 {
            return Err(DeserializationError::InvalidValue("too many salts".into()));
        }
        let mut salts = Vec::with_capacity(n);
        for _ in 0..n {
            salts.push(D::read_from(s)?);
        }
        Ok(SaltedMultiProof { salts, inner: BatchMerkleProof::<H>::read_from(s)? })
    }
}

impl VectorCommitment<H> for SaltedMerkle {
    type Options = ();
    type Proof = SaltedProof;
    type MultiProof = SaltedMultiProof;
    type Error = MerkleTreeError;

    fn with_options(items: Vec<D>, _o: ()) -> Result<Self, Self::Error> {
        let salts: Vec<D> = (0..items.len()).map(|_| D::new(random32())).collect();
        let leaves = items.iter().zip(&salts).map(|(i, s)| leaf(i, s)).collect();
        Ok(SaltedMerkle { tree: MerkleTree::new(leaves)?, items, salts })
    }
    fn commitment(&self) -> D {
        *self.tree.root()
    }
    fn domain_len(&self) -> usize {
        self.salts.len()
    }
    fn get_proof_domain_len(p: &SaltedProof) -> usize {
        1usize << p.path.len().saturating_sub(1)
    }
    fn get_multiproof_domain_len(p: &SaltedMultiProof) -> usize {
        1usize << p.inner.depth
    }
    fn open(&self, index: usize) -> Result<(D, SaltedProof), Self::Error> {
        let (_, path) = <MerkleTree<H> as VectorCommitment<H>>::open(&self.tree, index)?;
        Ok((self.items[index], SaltedProof { salt: self.salts[index], path }))
    }
    fn open_many(&self, indexes: &[usize]) -> Result<(Vec<D>, SaltedMultiProof), Self::Error> {
        let (_leaves, inner) = <MerkleTree<H> as VectorCommitment<H>>::open_many(&self.tree, indexes)?;
        let salts = indexes.iter().map(|&i| self.salts[i]).collect();
        Ok((indexes.iter().map(|&i| self.items[i]).collect(), SaltedMultiProof { salts, inner }))
    }
    fn verify(commitment: D, index: usize, item: D, p: &SaltedProof) -> Result<(), Self::Error> {
        <MerkleTree<H> as VectorCommitment<H>>::verify(commitment, index, leaf(&item, &p.salt), &p.path)
    }
    fn verify_many(commitment: D, indexes: &[usize], items: &[D], p: &SaltedMultiProof) -> Result<(), Self::Error> {
        if p.salts.len() != indexes.len() || items.len() != indexes.len() {
            return Err(MerkleTreeError::InvalidProof);
        }
        let leaves: Vec<D> = items.iter().zip(&p.salts).map(|(i, s)| leaf(i, s)).collect();
        <MerkleTree<H> as VectorCommitment<H>>::verify_many(commitment, indexes, &leaves, &p.inner)
    }
}

