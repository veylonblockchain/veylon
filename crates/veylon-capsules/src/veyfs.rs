//! Post-Quantum Copy-on-Write Virtual Filesystem (`VeyFS v1`) for Veylon VeilOS L2.
//!
//! Organizes a user's encrypted virtual desktop, files, media libraries, and `.vey` deployments
//! into a content-addressed Copy-on-Write Merkle DAG whose entire state collapses into a single
//! 32-byte L1-anchorable `root_hash`.
//!
//! - Every directory block is encrypted at rest with ChaCha20-Poly1305 using a key derived from
//!   the user's seed via `BLAKE3("Veylon/VeyFS/RootKey/v1" || seed)`.
//! - Fresh random 96-bit nonces ensure that attackers with full access to the encrypted block
//!   store see zero filenames, MIME types, or directory structure.
//! - Modifying any file rewrites ONLY the directory chain from that file's parent up to the root,
//!   preserving unmodified sibling subtrees verbatim.
//! - Seed-roaming: given ONLY the 32-byte `root_hash`, the encrypted block store, and the user's
//!   seed, any new device mounts and traverses the entire filesystem.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CapsuleError;
use crate::manifest::Hash;

/// Current `VeyFS` directory block wire version.
pub const VEYFS_VERSION: u32 = 1;

const CTX_VEYFS_ROOT_KEY: &str = "Veylon/VeyFS/RootKey/v1";
const CTX_VEYFS_BLOCK_ID: &str = "Veylon/VeyFS/BlockId/v1";
const AAD_VEYFS_DIR_BLOCK: &[u8] = b"Veylon/VeyFS/DirBlock/v1";

const MAX_SEGMENT_LEN: usize = 255;
const MAX_MIME_LEN: usize = 255;
const MAX_AUTHOR_SIG_LEN: usize = 8192;

/// Derive the 256-bit `VeyFS` symmetric root key from a user seed using domain-separated BLAKE3.
pub fn derive_veyfs_root_key(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(CTX_VEYFS_ROOT_KEY);
    h.update(seed);
    Zeroizing::new(*h.finalize().as_bytes())
}

/// Compute the content-addressed block identifier for an encrypted `VeyFS` directory block.
pub fn veyfs_block_id(encrypted_block: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_VEYFS_BLOCK_ID);
    h.update(encrypted_block);
    *h.finalize().as_bytes()
}

/// Metadata supplied when inserting or updating a file in `VeyFS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeyFsFileMeta {
    /// MIME media type (e.g., `video/mp4`, `application/pdf`, `text/markdown`).
    pub mime: String,
    /// Exact plaintext file size in bytes.
    pub size: u64,
    /// L1/L2 `CapsuleManifest::capsule_id` or `chunks_merkle_root` referencing the file's data.
    pub capsule_root: Hash,
    /// Optional `PqKeyring::keyring_hash()` when shared across multiple recipients.
    pub keyring_hash: Option<Hash>,
    /// Optional `ML-DSA-65` author authenticity signature over the file's content digest.
    pub author_sig: Option<Vec<u8>>,
}

/// A single entry inside a `VeyFsDirectory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VeyFsEntry {
    /// File leaf pointing to a Veylon Capsule.
    File {
        name: String,
        mime: String,
        size: u64,
        capsule_root: Hash,
        keyring_hash: Option<Hash>,
        author_sig: Option<Vec<u8>>,
    },
    /// Subdirectory pointer referencing an encrypted child `VeyFsDirectory` block.
    Dir { name: String, dir_root: Hash },
}

impl VeyFsEntry {
    /// Borrow the entry's filename or directory name.
    pub fn name(&self) -> &str {
        match self {
            VeyFsEntry::File { name, .. } => name,
            VeyFsEntry::Dir { name, .. } => name,
        }
    }

    /// Returns true if this entry is a directory.
    pub fn is_dir(&self) -> bool {
        matches!(self, VeyFsEntry::Dir { .. })
    }
}

/// Plaintext representation of a `VeyFS` directory node (encrypted before storage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeyFsDirectory {
    /// Format version (`VEYFS_VERSION`).
    pub version: u32,
    /// Unix timestamp (seconds) of the last CoW mutation to this directory.
    pub timestamp_secs: u64,
    /// Canonical entries sorted strictly ascending by `entry.name()`.
    pub entries: Vec<VeyFsEntry>,
}

impl VeyFsDirectory {
    /// Construct a new empty directory node.
    pub fn empty(timestamp_secs: u64) -> Self {
        Self {
            version: VEYFS_VERSION,
            timestamp_secs,
            entries: Vec::new(),
        }
    }

    /// Canonical deterministic binary serialization (length-prefixed little-endian).
    pub fn encode_canonical(&self) -> Result<Vec<u8>, CapsuleError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.timestamp_secs.to_le_bytes());
        let count = u32::try_from(self.entries.len()).map_err(|_| {
            CapsuleError::InvalidParams("directory entry count exceeds u32::MAX".to_string())
        })?;
        out.extend_from_slice(&count.to_le_bytes());

        for entry in &self.entries {
            match entry {
                VeyFsEntry::File {
                    name,
                    mime,
                    size,
                    capsule_root,
                    keyring_hash,
                    author_sig,
                } => {
                    out.push(0u8); // tag = File
                    write_bytes_u16(&mut out, name.as_bytes())?;
                    write_bytes_u16(&mut out, mime.as_bytes())?;
                    out.extend_from_slice(&size.to_le_bytes());
                    out.extend_from_slice(capsule_root);
                    match keyring_hash {
                        None => out.push(0u8),
                        Some(kh) => {
                            out.push(1u8);
                            out.extend_from_slice(kh);
                        }
                    }
                    match author_sig {
                        None => out.push(0u8),
                        Some(sig) => {
                            out.push(1u8);
                            write_bytes_u32(&mut out, sig)?;
                        }
                    }
                }
                VeyFsEntry::Dir { name, dir_root } => {
                    out.push(1u8); // tag = Dir
                    write_bytes_u16(&mut out, name.as_bytes())?;
                    out.extend_from_slice(dir_root);
                }
            }
        }
        Ok(out)
    }

    /// Decode a canonical binary directory node and verify sorted unique entry names.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CapsuleError> {
        let mut cursor = 0usize;
        let version = read_u32(bytes, &mut cursor)?;
        if version != VEYFS_VERSION {
            return Err(CapsuleError::InvalidManifest(format!(
                "unsupported VeyFS directory version {version}"
            )));
        }
        let timestamp_secs = read_u64(bytes, &mut cursor)?;
        let count = read_u32(bytes, &mut cursor)? as usize;

        let mut entries = Vec::with_capacity(count.min(1024));
        let mut prev_name: Option<String> = None;

        for _ in 0..count {
            let tag = read_u8(bytes, &mut cursor)?;
            let entry = match tag {
                0 => {
                    let name = read_string_u16(bytes, &mut cursor, MAX_SEGMENT_LEN)?;
                    validate_segment(&name)?;
                    let mime = read_string_u16(bytes, &mut cursor, MAX_MIME_LEN)?;
                    let size = read_u64(bytes, &mut cursor)?;
                    let capsule_root = read_hash(bytes, &mut cursor)?;
                    let has_kh = read_u8(bytes, &mut cursor)?;
                    let keyring_hash = match has_kh {
                        0 => None,
                        1 => Some(read_hash(bytes, &mut cursor)?),
                        _ => {
                            return Err(CapsuleError::InvalidBundle(
                                "invalid keyring_hash presence tag".to_string(),
                            ));
                        }
                    };
                    let has_sig = read_u8(bytes, &mut cursor)?;
                    let author_sig = match has_sig {
                        0 => None,
                        1 => Some(read_bytes_u32(bytes, &mut cursor, MAX_AUTHOR_SIG_LEN)?),
                        _ => {
                            return Err(CapsuleError::InvalidBundle(
                                "invalid author_sig presence tag".to_string(),
                            ));
                        }
                    };
                    VeyFsEntry::File {
                        name,
                        mime,
                        size,
                        capsule_root,
                        keyring_hash,
                        author_sig,
                    }
                }
                1 => {
                    let name = read_string_u16(bytes, &mut cursor, MAX_SEGMENT_LEN)?;
                    validate_segment(&name)?;
                    let dir_root = read_hash(bytes, &mut cursor)?;
                    VeyFsEntry::Dir { name, dir_root }
                }
                _ => {
                    return Err(CapsuleError::InvalidBundle(format!(
                        "unknown VeyFS entry tag {tag}"
                    )));
                }
            };

            if let Some(prev) = &prev_name {
                if entry.name() <= prev.as_str() {
                    return Err(CapsuleError::InvalidBundle(
                        "VeyFS directory entries are not strictly sorted".to_string(),
                    ));
                }
            }
            prev_name = Some(entry.name().to_string());
            entries.push(entry);
        }

        if cursor != bytes.len() {
            return Err(CapsuleError::InvalidBundle(
                "trailing bytes in VeyFS directory block".to_string(),
            ));
        }

        Ok(Self {
            version,
            timestamp_secs,
            entries,
        })
    }
}

/// Content-addressed encrypted block storage backend for `VeyFS`.
pub trait VeyFsBlockStore {
    /// Fetch an encrypted directory block by its 32-byte content-addressed hash.
    fn get(&self, id: &Hash) -> Option<Vec<u8>>;
    /// Store an encrypted directory block under its 32-byte content-addressed hash.
    fn put(&mut self, id: Hash, data: Vec<u8>);
}

/// In-memory `VeyFsBlockStore` backed by a deterministic `BTreeMap`.
#[derive(Debug, Clone, Default)]
pub struct MemoryBlockStore {
    blocks: BTreeMap<Hash, Vec<u8>>,
}

impl MemoryBlockStore {
    /// Create an empty in-memory block store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of encrypted directory blocks stored.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Returns true if no blocks are stored.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Borrow all stored encrypted blocks (useful for syncing or ciphertext inspection).
    pub fn blocks(&self) -> &BTreeMap<Hash, Vec<u8>> {
        &self.blocks
    }
}

impl VeyFsBlockStore for MemoryBlockStore {
    fn get(&self, id: &Hash) -> Option<Vec<u8>> {
        self.blocks.get(id).cloned()
    }

    fn put(&mut self, id: Hash, data: Vec<u8>) {
        self.blocks.insert(id, data);
    }
}

/// Post-Quantum Copy-on-Write Virtual Filesystem (`VeyFS v1`).
pub struct VeyFs<S: VeyFsBlockStore> {
    root_key: Zeroizing<[u8; 32]>,
    root_hash: Hash,
    store: S,
}

impl<S: VeyFsBlockStore> VeyFs<S> {
    /// Initialize a brand-new empty `VeyFS` rooted at an encrypted empty root directory.
    pub fn init_empty(
        seed: &[u8],
        mut store: S,
        timestamp_secs: u64,
    ) -> Result<Self, CapsuleError> {
        let root_key = derive_veyfs_root_key(seed);
        let root_dir = VeyFsDirectory::empty(timestamp_secs);
        let root_hash = encrypt_and_put_dir(&root_key, &root_dir, &mut store)?;
        Ok(Self {
            root_key,
            root_hash,
            store,
        })
    }

    /// Mount an existing `VeyFS` on any device given ONLY the user's `seed`, the 32-byte
    /// `root_hash`, and the encrypted block store. Verifies root decryption immediately.
    pub fn mount(seed: &[u8], root_hash: Hash, store: S) -> Result<Self, CapsuleError> {
        let root_key = derive_veyfs_root_key(seed);
        // Verify root block exists, matches content-addressed hash, and decrypts cleanly.
        let _ = fetch_and_decrypt_dir(&root_key, &root_hash, &store)?;
        Ok(Self {
            root_key,
            root_hash,
            store,
        })
    }

    /// Current 32-byte L1-anchorable `VeyFS` root hash.
    pub fn root_hash(&self) -> Hash {
        self.root_hash
    }

    /// Borrow the underlying encrypted block store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Consume this `VeyFS` handle and return the underlying encrypted block store.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Create a directory at `path` (creating any missing parent directories along the way).
    /// Returns the new 32-byte `root_hash`.
    pub fn mkdir(&mut self, path: &str, timestamp_secs: u64) -> Result<Hash, CapsuleError> {
        let segments = parse_path(path)?;
        if segments.is_empty() {
            return Ok(self.root_hash);
        }
        let new_root = self.cow_mkdir(self.root_hash, &segments, timestamp_secs)?;
        self.root_hash = new_root;
        Ok(new_root)
    }

    /// Insert or replace a file at `path`, creating any missing parent directories.
    /// Rewrites ONLY directories on the path from leaf to root (pure Copy-on-Write).
    /// Returns the new 32-byte `root_hash`.
    pub fn put_file(
        &mut self,
        path: &str,
        meta: VeyFsFileMeta,
        timestamp_secs: u64,
    ) -> Result<Hash, CapsuleError> {
        let segments = parse_path(path)?;
        if segments.is_empty() {
            return Err(CapsuleError::InvalidParams(
                "cannot put_file at root path '/'".to_string(),
            ));
        }
        if meta.mime.len() > MAX_MIME_LEN {
            return Err(CapsuleError::InvalidParams(format!(
                "mime length {} exceeds max {MAX_MIME_LEN}",
                meta.mime.len()
            )));
        }
        if let Some(sig) = &meta.author_sig {
            if sig.len() > MAX_AUTHOR_SIG_LEN {
                return Err(CapsuleError::InvalidParams(format!(
                    "author_sig length {} exceeds max {MAX_AUTHOR_SIG_LEN}",
                    sig.len()
                )));
            }
        }
        let new_root = self.cow_put_file(self.root_hash, &segments, meta, timestamp_secs)?;
        self.root_hash = new_root;
        Ok(new_root)
    }

    /// Remove the file or directory at `path`. Rewrites ONLY ancestor directories to root.
    /// Returns the new 32-byte `root_hash`.
    pub fn rm(&mut self, path: &str, timestamp_secs: u64) -> Result<Hash, CapsuleError> {
        let segments = parse_path(path)?;
        if segments.is_empty() {
            return Err(CapsuleError::InvalidParams(
                "cannot remove root directory '/'".to_string(),
            ));
        }
        let new_root = self.cow_rm(self.root_hash, &segments, timestamp_secs)?;
        self.root_hash = new_root;
        Ok(new_root)
    }

    /// List all entries inside the directory at `path` (use `"/"` for root).
    pub fn ls(&self, path: &str) -> Result<Vec<VeyFsEntry>, CapsuleError> {
        let entry = self.resolve_path(path)?;
        match entry {
            VeyFsEntry::Dir { dir_root, .. } => {
                let dir = fetch_and_decrypt_dir(&self.root_key, &dir_root, &self.store)?;
                Ok(dir.entries)
            }
            VeyFsEntry::File { name, .. } => Err(CapsuleError::InvalidParams(format!(
                "cannot ls file '{name}'"
            ))),
        }
    }

    /// Return metadata for the file or directory at `path`.
    pub fn stat(&self, path: &str) -> Result<VeyFsEntry, CapsuleError> {
        self.resolve_path(path)
    }

    /// Traverse the encrypted DAG from `root_hash` to resolve `path`.
    pub fn resolve_path(&self, path: &str) -> Result<VeyFsEntry, CapsuleError> {
        let segments = parse_path(path)?;
        if segments.is_empty() {
            return Ok(VeyFsEntry::Dir {
                name: "/".to_string(),
                dir_root: self.root_hash,
            });
        }

        let mut cur_root = self.root_hash;
        for (idx, seg) in segments.iter().enumerate() {
            let dir = fetch_and_decrypt_dir(&self.root_key, &cur_root, &self.store)?;
            let pos = dir
                .entries
                .binary_search_by(|e| e.name().cmp(seg.as_str()))
                .map_err(|_| CapsuleError::NotFound(format!("path '{path}' not found")))?;
            let found = &dir.entries[pos];
            if idx + 1 == segments.len() {
                return Ok(found.clone());
            }
            match found {
                VeyFsEntry::Dir { dir_root, .. } => cur_root = *dir_root,
                VeyFsEntry::File { .. } => {
                    return Err(CapsuleError::NotFound(format!(
                        "intermediate component '{seg}' in '{path}' is a file"
                    )));
                }
            }
        }
        unreachable!("segments is non-empty")
    }

    fn cow_mkdir(
        &mut self,
        dir_hash: Hash,
        segments: &[String],
        timestamp_secs: u64,
    ) -> Result<Hash, CapsuleError> {
        let mut dir = fetch_and_decrypt_dir(&self.root_key, &dir_hash, &self.store)?;
        let head = &segments[0];
        let rest = &segments[1..];

        let existing_pos = dir.entries.binary_search_by(|e| e.name().cmp(head.as_str()));
        let child_root = match existing_pos {
            Ok(pos) => match &dir.entries[pos] {
                VeyFsEntry::Dir { dir_root, .. } => {
                    if rest.is_empty() {
                        return Ok(dir_hash); // directory already exists
                    }
                    self.cow_mkdir(*dir_root, rest, timestamp_secs)?
                }
                VeyFsEntry::File { .. } => {
                    return Err(CapsuleError::InvalidParams(format!(
                        "cannot create directory '{head}': a file exists with that name"
                    )));
                }
            },
            Err(_) => {
                let empty_hash = encrypt_and_put_dir(
                    &self.root_key,
                    &VeyFsDirectory::empty(timestamp_secs),
                    &mut self.store,
                )?;
                if rest.is_empty() {
                    empty_hash
                } else {
                    self.cow_mkdir(empty_hash, rest, timestamp_secs)?
                }
            }
        };

        upsert_entry(
            &mut dir,
            VeyFsEntry::Dir {
                name: head.clone(),
                dir_root: child_root,
            },
            timestamp_secs,
        );
        encrypt_and_put_dir(&self.root_key, &dir, &mut self.store)
    }

    fn cow_put_file(
        &mut self,
        dir_hash: Hash,
        segments: &[String],
        meta: VeyFsFileMeta,
        timestamp_secs: u64,
    ) -> Result<Hash, CapsuleError> {
        let mut dir = fetch_and_decrypt_dir(&self.root_key, &dir_hash, &self.store)?;
        let head = &segments[0];
        let rest = &segments[1..];

        if rest.is_empty() {
            if let Ok(pos) = dir.entries.binary_search_by(|e| e.name().cmp(head.as_str())) {
                if dir.entries[pos].is_dir() {
                    return Err(CapsuleError::InvalidParams(format!(
                        "cannot overwrite directory '{head}' with a file"
                    )));
                }
            }
            upsert_entry(
                &mut dir,
                VeyFsEntry::File {
                    name: head.clone(),
                    mime: meta.mime,
                    size: meta.size,
                    capsule_root: meta.capsule_root,
                    keyring_hash: meta.keyring_hash,
                    author_sig: meta.author_sig,
                },
                timestamp_secs,
            );
            return encrypt_and_put_dir(&self.root_key, &dir, &mut self.store);
        }

        let child_root = match dir.entries.binary_search_by(|e| e.name().cmp(head.as_str())) {
            Ok(pos) => match &dir.entries[pos] {
                VeyFsEntry::Dir { dir_root, .. } => *dir_root,
                VeyFsEntry::File { .. } => {
                    return Err(CapsuleError::InvalidParams(format!(
                        "intermediate path component '{head}' is a file"
                    )));
                }
            },
            Err(_) => encrypt_and_put_dir(
                &self.root_key,
                &VeyFsDirectory::empty(timestamp_secs),
                &mut self.store,
            )?,
        };

        let new_child_root = self.cow_put_file(child_root, rest, meta, timestamp_secs)?;
        upsert_entry(
            &mut dir,
            VeyFsEntry::Dir {
                name: head.clone(),
                dir_root: new_child_root,
            },
            timestamp_secs,
        );
        encrypt_and_put_dir(&self.root_key, &dir, &mut self.store)
    }

    fn cow_rm(
        &mut self,
        dir_hash: Hash,
        segments: &[String],
        timestamp_secs: u64,
    ) -> Result<Hash, CapsuleError> {
        let mut dir = fetch_and_decrypt_dir(&self.root_key, &dir_hash, &self.store)?;
        let head = &segments[0];
        let rest = &segments[1..];

        let pos = dir
            .entries
            .binary_search_by(|e| e.name().cmp(head.as_str()))
            .map_err(|_| CapsuleError::NotFound(format!("entry '{head}' not found")))?;

        if rest.is_empty() {
            dir.entries.remove(pos);
            dir.timestamp_secs = timestamp_secs;
            return encrypt_and_put_dir(&self.root_key, &dir, &mut self.store);
        }

        let child_root = match &dir.entries[pos] {
            VeyFsEntry::Dir { dir_root, .. } => *dir_root,
            VeyFsEntry::File { .. } => {
                return Err(CapsuleError::NotFound(format!(
                    "intermediate component '{head}' is a file"
                )));
            }
        };
        let new_child_root = self.cow_rm(child_root, rest, timestamp_secs)?;
        dir.entries[pos] = VeyFsEntry::Dir {
            name: head.clone(),
            dir_root: new_child_root,
        };
        dir.timestamp_secs = timestamp_secs;
        encrypt_and_put_dir(&self.root_key, &dir, &mut self.store)
    }
}

fn upsert_entry(dir: &mut VeyFsDirectory, entry: VeyFsEntry, timestamp_secs: u64) {
    match dir
        .entries
        .binary_search_by(|e| e.name().cmp(entry.name()))
    {
        Ok(pos) => dir.entries[pos] = entry,
        Err(pos) => dir.entries.insert(pos, entry),
    }
    dir.timestamp_secs = timestamp_secs;
}

fn encrypt_and_put_dir<S: VeyFsBlockStore>(
    root_key: &[u8; 32],
    dir: &VeyFsDirectory,
    store: &mut S,
) -> Result<Hash, CapsuleError> {
    let plaintext = Zeroizing::new(dir.encode_canonical()?);
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;

    let cipher = ChaCha20Poly1305::new(root_key.into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: AAD_VEYFS_DIR_BLOCK,
            },
        )
        .map_err(|_| CapsuleError::Crypto("VeyFS directory encryption failed".to_string()))?;

    let mut block = Vec::with_capacity(12 + ct.len());
    block.extend_from_slice(&nonce);
    block.extend_from_slice(&ct);

    let id = veyfs_block_id(&block);
    store.put(id, block);
    Ok(id)
}

fn fetch_and_decrypt_dir<S: VeyFsBlockStore>(
    root_key: &[u8; 32],
    dir_hash: &Hash,
    store: &S,
) -> Result<VeyFsDirectory, CapsuleError> {
    let block = store
        .get(dir_hash)
        .ok_or_else(|| CapsuleError::NotFound("VeyFS directory block not found".to_string()))?;
    if veyfs_block_id(&block) != *dir_hash {
        return Err(CapsuleError::InvalidProof(
            "VeyFS block hash mismatch (tampered block store)".to_string(),
        ));
    }
    if block.len() < 12 + 16 {
        return Err(CapsuleError::InvalidBundle(
            "VeyFS encrypted block too short".to_string(),
        ));
    }
    let (nonce, ct) = block.split_at(12);
    let cipher = ChaCha20Poly1305::new(root_key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: AAD_VEYFS_DIR_BLOCK,
                },
            )
            .map_err(|_| {
                CapsuleError::Crypto(
                    "VeyFS directory decryption failed (wrong seed or tampered block)".to_string(),
                )
            })?,
    );
    VeyFsDirectory::decode_canonical(&plaintext)
}

fn parse_path(path: &str) -> Result<Vec<String>, CapsuleError> {
    if path.contains('\0') {
        return Err(CapsuleError::PathTraversal(
            "null byte in VeyFS path".to_string(),
        ));
    }
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segments = Vec::new();
    for raw in trimmed.split('/') {
        if raw.is_empty() {
            return Err(CapsuleError::PathTraversal(format!(
                "empty path segment in '{path}'"
            )));
        }
        validate_segment(raw)?;
        segments.push(raw.to_string());
    }
    Ok(segments)
}

fn validate_segment(seg: &str) -> Result<(), CapsuleError> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(CapsuleError::PathTraversal(format!(
            "invalid VeyFS path segment '{seg}'"
        )));
    }
    if seg.len() > MAX_SEGMENT_LEN {
        return Err(CapsuleError::InvalidParams(format!(
            "VeyFS segment exceeds {MAX_SEGMENT_LEN} bytes"
        )));
    }
    if seg.contains('/') || seg.contains('\\') || seg.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CapsuleError::PathTraversal(format!(
            "forbidden character in VeyFS segment '{seg}'"
        )));
    }
    Ok(())
}

fn write_bytes_u16(out: &mut Vec<u8>, data: &[u8]) -> Result<(), CapsuleError> {
    let len = u16::try_from(data.len())
        .map_err(|_| CapsuleError::InvalidParams("field exceeds u16::MAX".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn write_bytes_u32(out: &mut Vec<u8>, data: &[u8]) -> Result<(), CapsuleError> {
    let len = u32::try_from(data.len())
        .map_err(|_| CapsuleError::InvalidParams("field exceeds u32::MAX".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_exact<'a>(bytes: &'a [u8], cursor: &mut usize, n: usize) -> Result<&'a [u8], CapsuleError> {
    let end = cursor
        .checked_add(n)
        .ok_or_else(|| CapsuleError::InvalidBundle("VeyFS decode overflow".to_string()))?;
    if end > bytes.len() {
        return Err(CapsuleError::InvalidBundle(
            "unexpected EOF decoding VeyFS directory".to_string(),
        ));
    }
    let slice = &bytes[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8, CapsuleError> {
    Ok(read_exact(bytes, cursor, 1)?[0])
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, CapsuleError> {
    let s = read_exact(bytes, cursor, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, CapsuleError> {
    let s = read_exact(bytes, cursor, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, CapsuleError> {
    let s = read_exact(bytes, cursor, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_hash(bytes: &[u8], cursor: &mut usize) -> Result<Hash, CapsuleError> {
    let s = read_exact(bytes, cursor, 32)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(s);
    Ok(h)
}

fn read_string_u16(
    bytes: &[u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<String, CapsuleError> {
    let len = usize::from(read_u16(bytes, cursor)?);
    if len > max_len {
        return Err(CapsuleError::InvalidBundle(
            "string exceeds max length".to_string(),
        ));
    }
    let raw = read_exact(bytes, cursor, len)?;
    String::from_utf8(raw.to_vec())
        .map_err(|_| CapsuleError::InvalidBundle("invalid UTF-8 in VeyFS directory".to_string()))
}

fn read_bytes_u32(
    bytes: &[u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<Vec<u8>, CapsuleError> {
    let len = read_u32(bytes, cursor)? as usize;
    if len > max_len {
        return Err(CapsuleError::InvalidBundle(
            "byte field exceeds max length".to_string(),
        ));
    }
    Ok(read_exact(bytes, cursor, len)?.to_vec())
}
