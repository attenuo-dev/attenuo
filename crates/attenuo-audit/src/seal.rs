//! Sealing primitives for stored content under customer-held keys (ADR-0040,
//! `docs/decisions/0040-customer-held-encryption-keys.md`).
//!
//! It holds the formats and the cryptography that the store will use to seal audit records
//! and column values. Nothing in attenuo seals anything yet. What reads a sealed entry
//! without its key (the log, an export and their verifiers) parses its envelope here.
//!
//! # Keys
//!
//! - A **data key** (DEK) is 32 random bytes. HKDF-SHA256 (empty salt) turns it into two keys
//!   that are never used for anything else: the AES-256-GCM key (info: the canonical JSON of
//!   `["attenuo-dek-aead-v1", tenant, dek_id]`) and a commitment key (info:
//!   `["attenuo-dek-commit-v1", tenant, dek_id]`). The DEK itself is never used as a key.
//! - The DEK's **commitment** is HMAC-SHA256 under the commitment key of the canonical JSON of
//!   `["attenuo-dek-commit-v1", tenant, dek_id]`, as 64 lowercase hex characters. AES-GCM does
//!   not commit to its key, so the commitment (kept in the audit chain) is what ties a
//!   ciphertext to the one DEK that may open it.
//! - [`SealingDek`] is a DEK made in this process by [`SealingDek::generate`]. It counts its
//!   encryptions and refuses more than [`MAX_SEALS_PER_DEK`]. [`OpenOnlyDek`] is a DEK read
//!   back from storage. It can only open, and it can only be built by checking the key
//!   against its commitment. A key read from storage therefore never encrypts, so the count of
//!   a [`SealingDek`] is the whole count of its key and no nonce space is ever shared.
//! - An [`IndexKey`] makes keyed tags. HKDF-SHA256 turns its 32 bytes into a tag key (info:
//!   `["attenuo-index-tag-v1", tenant, ix]`) and a commitment key (info:
//!   `["attenuo-index-commit-v1", tenant, ix]`). A tag is HMAC-SHA256 under the tag key of the
//!   canonical JSON of `["attenuo-tag-v1", field, value]`, the first 32 hex characters,
//!   prefixed `t1:`. The same bytes under another tenant or index key id give other tags. The
//!   commitment is made as a DEK's is, with the label `attenuo-index-commit-v1`.
//!
//! Key types never print their key: `Debug` shows the tenant and id and `[redacted]`. Key
//! bytes handed in or out are a [`KeyMaterial`]: zeroed when dropped, printed as
//! `[redacted]`, never cloned or compared, read only through [`KeyMaterial::expose`].
//! Plaintext is zeroed where this module holds it as bytes: the buffer a record or value
//! opens into (on the refusal paths too, and returned as [`Zeroizing`] by `open_value`), the
//! canonical JSON a record is sealed from, and the re-encoding that opening compares the
//! plaintext with. Other copies are not zeroed: the [`DecisionRecord`] that `open_record`
//! returns and the one a caller passes to `seal_record` (their strings are ordinary heap
//! memory), the tree the canonical JSON encoder builds and any buffer it outgrows, and the
//! JSON parser's scratch space. The key objects of `aws-lc-rs` overwrite their memory when
//! dropped (ADR-0048).
//!
//! # Envelopes
//!
//! A sealed audit record is a [`RecordEnvelope`]: canonical JSON (RFC 8785) with a clear
//! header (the record's id, time, kind, decision, reason, chain id, lease ids and tenant, the
//! DEK id `dek`, the index key id `ix`, keyed tags of the subject, agents, server and tool, and
//! `sealed: "attenuo-sealed-record-v1"`), a random 96-bit `nonce` and `ct`, the AES-256-GCM
//! ciphertext and tag of the whole canonical record, both base64url without padding. The
//! associated data is the canonical JSON of `["attenuo-seal-record-v1", header]`, where the
//! header is the envelope without `nonce` and `ct`, so no header member can change without
//! the key. Opening checks the record against every header member, tags included.
//!
//! A sealed column value is a [`ValueEnvelope`]: `{"ct", "dek", "nonce", "sealed":
//! "attenuo-sealed-value-v1"}`, with the associated data
//! `["attenuo-seal-value-v1", tenant, table, column, row key values..., dek_id]`, so a value
//! cannot be moved to another cell, table or tenant.
//!
//! Both envelopes are parsed strictly: exactly their members, canonical bytes, strict
//! base64url, a 12-byte nonce, a ciphertext at least as long as the tag, lowercase tags, and
//! no `tenant` member naming `default` (a record of the default chain has no `tenant`).
//! Integer row keys are limited to plus or minus 2^53, the range every canonical JSON
//! encoder writes with the same digits. A sealed entry's
//! chain hash is [`entry_hash_sealed`].
//!
//! The vectors in `crates/attenuo-audit/tests/vectors/sealed-v1.json` are made by the test
//! `tests/seal_vectors.rs` from fixed seeds; `scripts/check-seal-vectors.py` recomputes every
//! one of them with another AES-GCM and HKDF implementation.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use attenuo_core::jcs;
use attenuo_core::tenant::{TenantId, DEFAULT_TENANT, PLATFORM};
use attenuo_core::DecisionRecord;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::{aead, hkdf, hmac};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// The `sealed` member of a sealed audit record.
pub const SEALED_RECORD_V1: &str = "attenuo-sealed-record-v1";
/// The `sealed` member of a sealed column value.
pub const SEALED_VALUE_V1: &str = "attenuo-sealed-value-v1";
/// The first element of a sealed record's associated data.
pub const RECORD_AAD_V1: &str = "attenuo-seal-record-v1";
/// The first element of a sealed value's associated data.
pub const VALUE_AAD_V1: &str = "attenuo-seal-value-v1";
/// The HKDF label of a DEK's AES-256-GCM key.
pub const DEK_AEAD_V1: &str = "attenuo-dek-aead-v1";
/// The HKDF label of a DEK's commitment key, and the first element of its committed message.
pub const DEK_COMMIT_V1: &str = "attenuo-dek-commit-v1";
/// The HKDF label of an index key's commitment key, and the first element of its committed
/// message.
pub const INDEX_COMMIT_V1: &str = "attenuo-index-commit-v1";
/// The HKDF label of an index key's tag key.
pub const INDEX_TAG_V1: &str = "attenuo-index-tag-v1";
/// The first element of a keyed tag's message.
pub const TAG_V1: &str = "attenuo-tag-v1";
/// What every keyed tag starts with.
pub const TAG_PREFIX: &str = "t1:";
/// The first element of the array a sealed entry's chain hash covers.
pub const ENTRY_HASH_SEALED_VERSION: &str = "attenuo-audit-entry-v3";
/// The most encryptions one [`SealingDek`] makes: 2^28. At that count the chance that two
/// random 96-bit nonces are equal is about 2^-41.
pub const MAX_SEALS_PER_DEK: u64 = 1 << 28;

/// Bytes in a DEK or an index key.
pub const KEY_LEN: usize = 32;
/// Bytes in a nonce.
pub const NONCE_LEN: usize = 12;
/// Bytes in an AES-GCM tag, at the end of every ciphertext.
pub const AEAD_TAG_LEN: usize = 16;
/// Hex characters of a keyed tag after its prefix.
const TAG_HEX_LEN: usize = 32;
/// The longest DEK or index key id.
const MAX_ID_LEN: usize = 64;
/// The largest magnitude of an integer row key: 2^53.
pub const MAX_ROW_KEY_INT: u64 = 1 << 53;

/// Why sealing or opening failed. No variant carries key material or sealed content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// The text is not an envelope of the expected kind: not JSON, a missing or extra member,
    /// a member of the wrong type, a bad base64url value, a nonce or ciphertext of the wrong
    /// length, or a tag of the wrong shape.
    #[error("not a sealed envelope: {0}")]
    Malformed(&'static str),
    /// The envelope is valid JSON but not in its canonical (RFC 8785) form.
    #[error("the sealed envelope is not in canonical form")]
    NotCanonical,
    /// The envelope's `sealed` member names a format this version does not know.
    #[error("unknown sealed format")]
    UnknownFormat,
    /// The envelope names another DEK than the one given to open it.
    #[error("the envelope names another data key")]
    WrongDek,
    /// The envelope names another index key than the one given to open it.
    #[error("the envelope names another index key")]
    WrongIndexKey,
    /// The key, the record or the cell belong to different tenants.
    #[error("the key belongs to another tenant")]
    WrongTenant,
    /// AES-GCM refused the ciphertext: another key, other associated data, or a changed
    /// nonce, ciphertext or tag.
    #[error("the sealed content does not open under this key and context")]
    OpenFailed,
    /// The content opened but is not the canonical JSON of a record.
    #[error("the opened content is not a canonical record")]
    BadPlaintext,
    /// The record opened but does not match the envelope's clear header.
    #[error("the opened record does not match its clear header")]
    HeaderMismatch,
    /// The key does not match the commitment it was checked against.
    #[error("the key does not match its commitment")]
    CommitmentMismatch,
    /// The DEK has made [`MAX_SEALS_PER_DEK`] encryptions and makes no more.
    #[error("the data key has reached its limit of encryptions")]
    UseLimitReached,
    /// An input is not acceptable (an id, a tenant, a commitment, a table or column name, an
    /// empty row key).
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// A test nonce list ran out, or held the same nonce twice.
    #[error("no unused nonce is left")]
    NonceUnavailable,
}

/// The field a keyed tag is made for. For a record's header it is named as the member that
/// holds the tag; for a column value it is the column's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagField {
    /// The originating user's subject (header `subject`), and the subject columns of the
    /// lease store and the console sessions.
    Subject,
    /// One agent of the chain (header `agents`, one tag per agent).
    Agents,
    /// The server (header `server`).
    Server,
    /// The tool (header `tool`).
    Tool,
    /// The digest that finds an identical retry of an approval (`approvals.call_hash`). No
    /// record header holds it.
    CallHash,
    /// The user of a stored connection (`user_connections.user_tag`): the canonical JSON array
    /// of the issuer and the user key, which [`ConnectionUser`](crate::ConnectionUser) makes. No
    /// record header holds it.
    User,
}

impl TagField {
    /// The name used in the tag's message, which is also the header member's or the column's
    /// name.
    pub fn as_str(self) -> &'static str {
        match self {
            TagField::Subject => "subject",
            TagField::Agents => "agents",
            TagField::Server => "server",
            TagField::Tool => "tool",
            TagField::CallHash => "call_hash",
            TagField::User => "user_tag",
        }
    }
}

// ------------------------------------------------------------------------------------------
// Primitives. Every use of `aws-lc-rs` is in these few functions, which the unit tests check
// against published vectors.
// ------------------------------------------------------------------------------------------

/// An HKDF output length for `aws-lc-rs`'s `expand`.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256 (RFC 5869) with an empty salt: fills `out` from `ikm` and `info`.
fn hkdf_sha256(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(ikm);
    prk.expand(&[info], Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("an HKDF-SHA256 output of at most 255 blocks");
}

/// The canonical JSON of `[label, tenant, id]`: the HKDF info and the committed message.
fn labelled(label: &str, tenant: &str, id: &str) -> Vec<u8> {
    jcs::to_vec(&[label, tenant, id]).expect("strings have a canonical JSON form")
}

/// A 32-byte key derived from `material` for `label`, `tenant` and `id`.
fn derive(material: &[u8; KEY_LEN], label: &str, tenant: &str, id: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(material, &labelled(label, tenant, id), &mut out[..]);
    out
}

/// An AES-256-GCM key.
fn aead_key(bytes: &[u8; 32]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, bytes).expect("a 32-byte AES-256 key"),
    )
}

/// AES-256-GCM: `buf` becomes the ciphertext followed by the 16-byte tag.
fn aead_seal(key: &aead::LessSafeKey, nonce: [u8; NONCE_LEN], aad: &[u8], buf: &mut Vec<u8>) {
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        buf,
    )
    .expect("a plaintext within AES-GCM's length limit");
}

/// AES-256-GCM: the plaintext of `ct` (ciphertext and tag), or [`SealError::OpenFailed`]. The
/// buffer is zeroed when dropped, on every path.
fn aead_open(
    key: &aead::LessSafeKey,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let mut buf = Zeroizing::new(ct.to_vec());
    let len = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| SealError::OpenFailed)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// HMAC-SHA256 key.
fn hmac_key(bytes: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, bytes)
}

/// The commitment of a key: HMAC-SHA256 under `commit_key` of `[label, tenant, id]`.
fn commitment(commit_key: &hmac::Key, label: &str, tenant: &str, id: &str) -> Commitment {
    let tag = hmac::sign(commit_key, &labelled(label, tenant, id));
    Commitment(tag.as_ref().try_into().expect("HMAC-SHA256 gives 32 bytes"))
}

/// Check a key's commitment in constant time.
fn check_commitment(
    commit_key: &hmac::Key,
    label: &str,
    tenant: &str,
    id: &str,
    expected: &Commitment,
) -> Result<(), SealError> {
    hmac::verify(commit_key, &labelled(label, tenant, id), &expected.0)
        .map_err(|_| SealError::CommitmentMismatch)
}

/// A key's commitment, as the chain's key records hold it: 32 bytes, written as 64 lowercase
/// hex characters. It is public; it is not a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Commitment([u8; 32]);

impl Commitment {
    /// `text` as a commitment: exactly 64 lowercase hex characters.
    ///
    /// # Errors
    ///
    /// [`SealError::Invalid`] for anything else.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        decode_lower_hex(text, 32)
            .and_then(|b| b.try_into().ok())
            .map(Self)
            .ok_or(SealError::Invalid("commitment"))
    }
}

impl fmt::Display for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Commitment({self})")
    }
}

/// The bytes of a DEK or an index key. They live on the heap, are zeroed when dropped, print
/// as `[redacted]`, and cannot be cloned, compared, displayed or serialized; the only way to
/// read them is [`KeyMaterial::expose`], to wrap them under the KEK.
pub struct KeyMaterial(Box<Zeroizing<[u8; KEY_LEN]>>);

impl KeyMaterial {
    /// Key bytes from an unwrapped buffer (which is zeroed when it drops).
    pub fn from_bytes(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        boxed.copy_from_slice(&bytes[..]);
        Self(boxed)
    }

    /// 32 bytes from the system random source.
    fn random(rng: &SystemRandom) -> Result<Self, SealError> {
        let mut boxed = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        rng.fill(&mut boxed[..]).map_err(|_| SealError::Random)?;
        Ok(Self(boxed))
    }

    /// The bytes, to wrap them under the KEK.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial([redacted])")
    }
}

/// `text` as `len` bytes of lowercase hex, or `None`.
fn decode_lower_hex(text: &str, len: usize) -> Option<Vec<u8>> {
    if text.len() != len * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    hex::decode(text).ok()
}

/// Strict base64url without padding: the decoding of `text` only when encoding it again
/// gives `text` back.
pub(crate) fn decode_b64(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

fn check_id(what: &'static str, id: &str) -> Result<(), SealError> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(SealError::Invalid(what))
    }
}

fn check_tenant(tenant: &str) -> Result<(), SealError> {
    if tenant == DEFAULT_TENANT || tenant == PLATFORM || TenantId::parse(tenant).is_ok() {
        Ok(())
    } else {
        Err(SealError::Invalid("tenant"))
    }
}

/// A record's `tenant` (absent in the default chain) against the key's tenant.
fn check_record_tenant(record_tenant: Option<&str>, key_tenant: &str) -> Result<(), SealError> {
    let ok = match record_tenant {
        None => key_tenant == DEFAULT_TENANT,
        Some(t) => t != DEFAULT_TENANT && t == key_tenant,
    };
    if ok {
        Ok(())
    } else {
        Err(SealError::WrongTenant)
    }
}

/// A `tenant` member as stored: a tenant name, never `default`.
fn check_stored_tenant(tenant: Option<&str>) -> Result<(), SealError> {
    match tenant {
        None => Ok(()),
        Some(t) if t != DEFAULT_TENANT && check_tenant(t).is_ok() => Ok(()),
        Some(_) => Err(SealError::Malformed("tenant")),
    }
}

fn is_tag(text: &str) -> bool {
    text.strip_prefix(TAG_PREFIX)
        .is_some_and(|hex| decode_lower_hex(hex, TAG_HEX_LEN / 2).is_some())
}

/// The chain hash of a sealed entry: SHA-256, hex, of the canonical JSON array
/// `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`, the clear entry hash's framing with
/// its own tag, over the envelope as stored.
pub fn entry_hash_sealed(seq: u64, prev_hash: &str, envelope: &RecordEnvelope) -> String {
    let envelope = envelope.to_json();
    let mut buf = Vec::with_capacity(envelope.len() + prev_hash.len() + 56);
    buf.push(b'[');
    jcs::write_str(&mut buf, ENTRY_HASH_SEALED_VERSION);
    buf.push(b',');
    buf.extend_from_slice(seq.to_string().as_bytes());
    buf.push(b',');
    jcs::write_str(&mut buf, prev_hash);
    buf.push(b',');
    buf.extend_from_slice(envelope.as_bytes());
    buf.push(b']');
    hex::encode(Sha256::digest(&buf))
}

// ------------------------------------------------------------------------------------------
// Keys.
// ------------------------------------------------------------------------------------------

/// What a DEK is used through, sealing or not.
struct DekKeys {
    tenant: String,
    id: String,
    aead: aead::LessSafeKey,
    commit: hmac::Key,
}

impl DekKeys {
    fn from_material(tenant: &str, id: &str, material: &[u8; KEY_LEN]) -> Result<Self, SealError> {
        check_tenant(tenant)?;
        check_id("DEK id", id)?;
        let aead = aead_key(&derive(material, DEK_AEAD_V1, tenant, id));
        let commit = hmac_key(&derive(material, DEK_COMMIT_V1, tenant, id)[..]);
        Ok(Self {
            tenant: tenant.to_owned(),
            id: id.to_owned(),
            aead,
            commit,
        })
    }

    fn commitment(&self) -> Commitment {
        commitment(&self.commit, DEK_COMMIT_V1, &self.tenant, &self.id)
    }

    fn open_record(
        &self,
        index: &IndexKey,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, SealError> {
        let header = &envelope.header;
        if header.dek != self.id {
            return Err(SealError::WrongDek);
        }
        if header.ix != index.id {
            return Err(SealError::WrongIndexKey);
        }
        if index.tenant != self.tenant {
            return Err(SealError::WrongTenant);
        }
        check_record_tenant(header.tenant.as_deref(), &self.tenant)?;
        let plaintext = aead_open(
            &self.aead,
            envelope.nonce,
            &header.associated_data(),
            &envelope.ct,
        )?;
        let record: DecisionRecord =
            serde_json::from_slice(&plaintext).map_err(|_| SealError::BadPlaintext)?;
        let reencoded = Zeroizing::new(jcs::to_vec(&record).map_err(|_| SealError::BadPlaintext)?);
        if reencoded[..] != plaintext[..] {
            return Err(SealError::BadPlaintext);
        }
        let expected =
            RecordHeader::for_record(&record, &plaintext, &self.id, &self.tenant, index)?;
        if bool::from(expected.to_bytes().ct_eq(&header.to_bytes())) {
            Ok(record)
        } else {
            Err(SealError::HeaderMismatch)
        }
    }

    fn open_value(
        &self,
        cell: &Cell<'_>,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        if envelope.dek != self.id {
            return Err(SealError::WrongDek);
        }
        cell.check()?;
        if cell.tenant != self.tenant {
            return Err(SealError::WrongTenant);
        }
        aead_open(
            &self.aead,
            envelope.nonce,
            &cell.associated_data(&self.id),
            &envelope.ct,
        )
    }
}

/// Where a [`SealingDek`] takes its nonces from.
enum NonceSource {
    System(SystemRandom),
    #[cfg(feature = "testing")]
    Fixed(std::sync::Mutex<std::collections::VecDeque<[u8; NONCE_LEN]>>),
}

/// A DEK made in this process: it seals and opens, at most [`MAX_SEALS_PER_DEK`] times.
///
/// The only way to get one is [`SealingDek::generate`]: a key read back from storage is an
/// [`OpenOnlyDek`], which cannot seal.
///
/// ```
/// # use attenuo_audit::seal::{Cell, KeyPart, SealingDek};
/// # let (dek, _material) = SealingDek::generate("default", "d1").unwrap();
/// let row = [KeyPart::Int(1)];
/// let cell = Cell { tenant: "default", table: "hop_limits", column: "limits", row_key: &row };
/// dek.seal_value(&cell, b"{}").unwrap();
/// ```
pub struct SealingDek {
    keys: DekKeys,
    used: AtomicU64,
    nonces: NonceSource,
}

impl fmt::Debug for SealingDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingDek")
            .field("tenant", &self.keys.tenant)
            .field("id", &self.keys.id)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

impl SealingDek {
    /// A new DEK of `tenant` with id `dek_id`: 32 bytes from the system random source.
    /// Returns the key and its bytes, which the caller wraps under the KEK and then drops.
    ///
    /// # Errors
    ///
    /// [`SealError::Invalid`] for a tenant that is not a valid name, `default` or `platform`,
    /// or an id that is not 1 to 64 of `A-Z a-z 0-9 - _`; [`SealError::Random`] if the
    /// random source fails.
    pub fn generate(tenant: &str, dek_id: &str) -> Result<(Self, KeyMaterial), SealError> {
        let rng = SystemRandom::new();
        let material = KeyMaterial::random(&rng)?;
        let keys = DekKeys::from_material(tenant, dek_id, material.expose())?;
        Ok((
            Self {
                keys,
                used: AtomicU64::new(0),
                nonces: NonceSource::System(rng),
            },
            material,
        ))
    }

    /// The tenant the key belongs to.
    pub fn tenant(&self) -> &str {
        &self.keys.tenant
    }

    /// The DEK id.
    pub fn id(&self) -> &str {
        &self.keys.id
    }

    /// The key's commitment.
    pub fn commitment(&self) -> Commitment {
        self.keys.commitment()
    }

    /// Encryptions made so far, refused ones not counted.
    pub fn seals_used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    /// Count one encryption and take its nonce.
    fn next_nonce(&self) -> Result<[u8; NONCE_LEN], SealError> {
        // A compare-and-swap loop that never takes the count past the limit (`fetch_update`
        // is deprecated on newer toolchains, `try_update` is too new for the MSRV).
        let mut n = self.used.load(Ordering::SeqCst);
        loop {
            if n >= MAX_SEALS_PER_DEK {
                return Err(SealError::UseLimitReached);
            }
            match self
                .used
                .compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
        let mut nonce = [0u8; NONCE_LEN];
        match &self.nonces {
            NonceSource::System(rng) => rng.fill(&mut nonce).map_err(|_| SealError::Random)?,
            #[cfg(feature = "testing")]
            NonceSource::Fixed(list) => {
                nonce = list
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pop_front()
                    .ok_or(SealError::NonceUnavailable)?;
            }
        }
        Ok(nonce)
    }

    /// Encrypt a copy of `plaintext`. The copy is made only once a nonce is taken and is
    /// encrypted in place at once, in a buffer with room for the tag, so it never holds
    /// plaintext past this call.
    fn seal_raw(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), SealError> {
        let nonce = self.next_nonce()?;
        let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        buf.extend_from_slice(plaintext);
        aead_seal(&self.keys.aead, nonce, aad, &mut buf);
        Ok((nonce, buf))
    }

    /// Seal `record`: its canonical JSON under this key, its header with the tags of
    /// `index`. The record's `tenant` must be this key's tenant (absent for `default`).
    ///
    /// # Errors
    ///
    /// [`SealError::WrongTenant`] when the record, this key and `index` do not share a tenant;
    /// [`SealError::UseLimitReached`]; [`SealError::Random`].
    pub fn seal_record(
        &self,
        index: &IndexKey,
        record: &DecisionRecord,
    ) -> Result<RecordEnvelope, SealError> {
        if index.tenant != self.keys.tenant {
            return Err(SealError::WrongTenant);
        }
        let plaintext =
            Zeroizing::new(jcs::to_vec(record).map_err(|_| SealError::Invalid("record"))?);
        let header =
            RecordHeader::for_record(record, &plaintext, &self.keys.id, &self.keys.tenant, index)?;
        let (nonce, ct) = self.seal_raw(&header.associated_data(), &plaintext)?;
        Ok(RecordEnvelope { header, nonce, ct })
    }

    /// Seal `plaintext` for one cell.
    ///
    /// # Errors
    ///
    /// [`SealError::WrongTenant`] for a cell of another tenant; [`SealError::Invalid`] for a
    /// bad table or column name or an empty row key; [`SealError::UseLimitReached`];
    /// [`SealError::Random`].
    pub fn seal_value(
        &self,
        cell: &Cell<'_>,
        plaintext: &[u8],
    ) -> Result<ValueEnvelope, SealError> {
        cell.check()?;
        if cell.tenant != self.keys.tenant {
            return Err(SealError::WrongTenant);
        }
        let (nonce, ct) = self.seal_raw(&cell.associated_data(&self.keys.id), plaintext)?;
        Ok(ValueEnvelope {
            dek: self.keys.id.clone(),
            nonce,
            ct,
        })
    }

    /// Open a record sealed under this key. See [`OpenOnlyDek::open_record`].
    ///
    /// # Errors
    ///
    /// As [`OpenOnlyDek::open_record`].
    pub fn open_record(
        &self,
        index: &IndexKey,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, SealError> {
        self.keys.open_record(index, envelope)
    }

    /// Open a value sealed under this key. See [`OpenOnlyDek::open_value`].
    ///
    /// # Errors
    ///
    /// As [`OpenOnlyDek::open_value`].
    pub fn open_value(
        &self,
        cell: &Cell<'_>,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.keys.open_value(cell, envelope)
    }
}

#[cfg(feature = "testing")]
impl SealingDek {
    /// Test only: a DEK from fixed bytes that takes its nonces from `nonces`, in order, and
    /// refuses to seal once they are used up. Refuses a list that holds a nonce twice.
    ///
    /// # Errors
    ///
    /// [`SealError::NonceUnavailable`] for a repeated nonce; as [`SealingDek::generate`].
    pub fn with_fixed_nonces(
        tenant: &str,
        dek_id: &str,
        material: KeyMaterial,
        nonces: Vec<[u8; NONCE_LEN]>,
    ) -> Result<Self, SealError> {
        let mut seen = std::collections::HashSet::new();
        if !nonces.iter().all(|n| seen.insert(*n)) {
            return Err(SealError::NonceUnavailable);
        }
        Ok(Self {
            keys: DekKeys::from_material(tenant, dek_id, material.expose())?,
            used: AtomicU64::new(0),
            nonces: NonceSource::Fixed(std::sync::Mutex::new(nonces.into())),
        })
    }

    /// Test only: set the count of encryptions made, to test the limit without making 2^28.
    pub fn set_seals_used_for_tests(&self, n: u64) {
        self.used.store(n, Ordering::SeqCst);
    }
}

/// A DEK read back from storage: it opens and never seals.
///
/// It has no `seal_record` or `seal_value`:
///
/// ```compile_fail,E0599
/// # use attenuo_audit::seal::{Cell, KeyPart, OpenOnlyDek};
/// # fn f(dek: &OpenOnlyDek) {
/// let row = [KeyPart::Int(1)];
/// let cell = Cell { tenant: "default", table: "hop_limits", column: "limits", row_key: &row };
/// dek.seal_value(&cell, b"{}").unwrap();
/// # }
/// ```
pub struct OpenOnlyDek {
    keys: DekKeys,
}

impl fmt::Debug for OpenOnlyDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOnlyDek")
            .field("tenant", &self.keys.tenant)
            .field("id", &self.keys.id)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

impl OpenOnlyDek {
    /// The DEK `dek_id` of `tenant` from its unwrapped bytes, checked against `commitment`
    /// (the value in the chain's key record) before it can be used.
    ///
    /// # Errors
    ///
    /// [`SealError::CommitmentMismatch`] when the bytes, tenant or id are not the ones
    /// committed to; [`SealError::Invalid`] for a bad tenant or id.
    pub fn new(
        tenant: &str,
        dek_id: &str,
        material: KeyMaterial,
        commitment: &Commitment,
    ) -> Result<Self, SealError> {
        let keys = DekKeys::from_material(tenant, dek_id, material.expose())?;
        check_commitment(&keys.commit, DEK_COMMIT_V1, tenant, dek_id, commitment)?;
        Ok(Self { keys })
    }

    /// The tenant the key belongs to.
    pub fn tenant(&self) -> &str {
        &self.keys.tenant
    }

    /// The DEK id.
    pub fn id(&self) -> &str {
        &self.keys.id
    }

    /// Open a sealed record and check it against every member of its header.
    ///
    /// # Errors
    ///
    /// [`SealError::WrongDek`] or [`SealError::WrongIndexKey`] when the envelope names other
    /// keys; [`SealError::WrongTenant`] when the header's tenant, this key's and the index
    /// key's differ; [`SealError::OpenFailed`] when AES-GCM refuses it;
    /// [`SealError::BadPlaintext`] when the content is not a canonical record;
    /// [`SealError::HeaderMismatch`] when the record does not match the header.
    pub fn open_record(
        &self,
        index: &IndexKey,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, SealError> {
        self.keys.open_record(index, envelope)
    }

    /// Open a sealed value of one cell.
    ///
    /// # Errors
    ///
    /// [`SealError::WrongDek`]; [`SealError::WrongTenant`] for a cell of another tenant;
    /// [`SealError::Invalid`] for a bad cell; [`SealError::OpenFailed`] when AES-GCM refuses
    /// it, for instance because it was sealed for another cell.
    pub fn open_value(
        &self,
        cell: &Cell<'_>,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.keys.open_value(cell, envelope)
    }
}

/// The key keyed tags are made under, for one tenant and index epoch.
pub struct IndexKey {
    tenant: String,
    id: String,
    tag: hmac::Key,
    commit: hmac::Key,
}

impl fmt::Debug for IndexKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexKey")
            .field("tenant", &self.tenant)
            .field("id", &self.id)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

impl IndexKey {
    fn from_material(tenant: &str, id: &str, material: &[u8; KEY_LEN]) -> Result<Self, SealError> {
        check_tenant(tenant)?;
        check_id("index key id", id)?;
        Ok(Self {
            tenant: tenant.to_owned(),
            id: id.to_owned(),
            tag: hmac_key(&derive(material, INDEX_TAG_V1, tenant, id)[..]),
            commit: hmac_key(&derive(material, INDEX_COMMIT_V1, tenant, id)[..]),
        })
    }

    /// A new index key of `tenant` with id `ix_id`, and its bytes for the caller to wrap.
    ///
    /// # Errors
    ///
    /// As [`SealingDek::generate`].
    pub fn generate(tenant: &str, ix_id: &str) -> Result<(Self, KeyMaterial), SealError> {
        let material = KeyMaterial::random(&SystemRandom::new())?;
        Ok((
            Self::from_material(tenant, ix_id, material.expose())?,
            material,
        ))
    }

    /// The index key `ix_id` of `tenant` from its unwrapped bytes, checked against
    /// `commitment`.
    ///
    /// # Errors
    ///
    /// As [`OpenOnlyDek::new`].
    pub fn new(
        tenant: &str,
        ix_id: &str,
        material: KeyMaterial,
        commitment: &Commitment,
    ) -> Result<Self, SealError> {
        let key = Self::from_material(tenant, ix_id, material.expose())?;
        check_commitment(&key.commit, INDEX_COMMIT_V1, tenant, ix_id, commitment)?;
        Ok(key)
    }

    /// The tenant the key belongs to.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The index key id (the header's `ix`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The key's commitment.
    pub fn commitment(&self) -> Commitment {
        commitment(&self.commit, INDEX_COMMIT_V1, &self.tenant, &self.id)
    }

    /// The keyed tag of `value` for `field`: `t1:` and 32 hex characters.
    pub fn tag(&self, field: TagField, value: &str) -> String {
        let message =
            jcs::to_vec(&[TAG_V1, field.as_str(), value]).expect("strings have a canonical form");
        let mac = hmac::sign(&self.tag, &message);
        format!(
            "{TAG_PREFIX}{}",
            hex::encode(&mac.as_ref()[..TAG_HEX_LEN / 2])
        )
    }
}

#[cfg(feature = "testing")]
impl IndexKey {
    /// Test only: an index key from fixed bytes, without a commitment to check.
    ///
    /// # Errors
    ///
    /// As [`SealingDek::generate`].
    pub fn fixed_for_tests(
        tenant: &str,
        ix_id: &str,
        material: KeyMaterial,
    ) -> Result<Self, SealError> {
        Self::from_material(tenant, ix_id, material.expose())
    }
}

// ------------------------------------------------------------------------------------------
// Envelopes.
// ------------------------------------------------------------------------------------------

/// The clear header of a sealed record: the envelope without `nonce` and `ct`. Every member
/// is hashed into the chain and bound to the ciphertext as associated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordHeader {
    /// The record id.
    pub id: String,
    /// When the event happened (RFC 3339, as the record has it).
    pub at: String,
    /// The record kind.
    pub kind: String,
    /// The decision.
    pub decision: String,
    /// The reason code.
    pub reason: String,
    /// The chain id, when the record has one.
    pub chain_id: Option<String>,
    /// The lease ids, root first.
    pub leases: Vec<String>,
    /// The tenant, absent in the default chain.
    pub tenant: Option<String>,
    /// The DEK id.
    pub dek: String,
    /// The index key id the tags were made under.
    pub ix: String,
    /// The tag of the originating subject.
    pub subject: String,
    /// The tag of each agent, root first.
    pub agents: Vec<String>,
    /// The tag of the server.
    pub server: String,
    /// The tag of the tool.
    pub tool: String,
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    agents: &'a [String],
    at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain_id: Option<&'a str>,
    decision: &'a str,
    dek: &'a str,
    id: &'a str,
    ix: &'a str,
    kind: &'a str,
    leases: &'a [String],
    reason: &'a str,
    sealed: &'static str,
    server: &'a str,
    subject: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<&'a str>,
    tool: &'a str,
}

#[derive(Serialize)]
struct RecordEnvelopeOut<'a> {
    #[serde(flatten)]
    header: HeaderOut<'a>,
    nonce: String,
    ct: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordEnvelopeIn {
    agents: Vec<String>,
    at: String,
    #[serde(default)]
    chain_id: Option<String>,
    decision: String,
    dek: String,
    id: String,
    ix: String,
    kind: String,
    leases: Vec<String>,
    reason: String,
    #[allow(dead_code)]
    sealed: String,
    server: String,
    subject: String,
    #[serde(default)]
    tenant: Option<String>,
    tool: String,
    nonce: String,
    ct: String,
}

impl RecordHeader {
    /// The header `record` gets under a DEK and `index`. `canonical` is the record's
    /// canonical JSON, which the caller already holds in a zeroed buffer; `id` and `at` are
    /// read from it, so they are exactly as the record serializes them, without making
    /// another copy of the whole record.
    fn for_record(
        record: &DecisionRecord,
        canonical: &[u8],
        dek_id: &str,
        dek_tenant: &str,
        index: &IndexKey,
    ) -> Result<Self, SealError> {
        #[derive(Deserialize)]
        struct IdAt {
            id: String,
            at: String,
        }
        check_record_tenant(record.tenant.as_deref(), dek_tenant)?;
        let IdAt { id, at } =
            serde_json::from_slice(canonical).map_err(|_| SealError::Invalid("record"))?;
        Ok(Self {
            id,
            at,
            kind: record.kind.as_str().to_owned(),
            decision: record.decision.as_str().to_owned(),
            reason: record.reason.clone(),
            chain_id: record.chain_id.clone(),
            leases: record.leases.iter().map(|l| l.0.clone()).collect(),
            tenant: record.tenant.clone(),
            dek: dek_id.to_owned(),
            ix: index.id.clone(),
            subject: index.tag(TagField::Subject, &record.originating_subject),
            agents: record
                .agents
                .iter()
                .map(|a| index.tag(TagField::Agents, &a.0))
                .collect(),
            server: index.tag(TagField::Server, &record.server),
            tool: index.tag(TagField::Tool, &record.tool),
        })
    }

    fn out(&self) -> HeaderOut<'_> {
        HeaderOut {
            agents: &self.agents,
            at: &self.at,
            chain_id: self.chain_id.as_deref(),
            decision: &self.decision,
            dek: &self.dek,
            id: &self.id,
            ix: &self.ix,
            kind: &self.kind,
            leases: &self.leases,
            reason: &self.reason,
            sealed: SEALED_RECORD_V1,
            server: &self.server,
            subject: &self.subject,
            tenant: self.tenant.as_deref(),
            tool: &self.tool,
        }
    }

    /// The canonical JSON of the header (with `sealed`).
    pub fn to_bytes(&self) -> Vec<u8> {
        jcs::to_vec(&self.out()).expect("a header has a canonical JSON form")
    }

    /// The associated data: the canonical JSON of `["attenuo-seal-record-v1", header]`.
    pub fn associated_data(&self) -> Vec<u8> {
        jcs::to_vec(&(RECORD_AAD_V1, self.out())).expect("a header has a canonical JSON form")
    }
}

/// A sealed audit record: its clear header, nonce and ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordEnvelope {
    header: RecordHeader,
    nonce: [u8; NONCE_LEN],
    ct: Vec<u8>,
}

impl Serialize for RecordEnvelope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RecordEnvelopeOut {
            header: self.header.out(),
            nonce: URL_SAFE_NO_PAD.encode(self.nonce),
            ct: URL_SAFE_NO_PAD.encode(&self.ct),
        }
        .serialize(serializer)
    }
}

impl RecordEnvelope {
    /// The clear header.
    pub fn header(&self) -> &RecordHeader {
        &self.header
    }

    /// The canonical JSON text, as it is stored and hashed.
    pub fn to_json(&self) -> String {
        jcs::to_string(self).expect("an envelope has a canonical JSON form")
    }

    /// Parse a stored envelope, strictly, without any key.
    ///
    /// # Errors
    ///
    /// [`SealError::UnknownFormat`] when `sealed` is not `attenuo-sealed-record-v1`;
    /// [`SealError::Malformed`] for anything else that is not an envelope;
    /// [`SealError::NotCanonical`] when the text is not the envelope's canonical form.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        let value = parse_object(text, SEALED_RECORD_V1)?;
        let wire: RecordEnvelopeIn =
            serde_json::from_value(value).map_err(|_| SealError::Malformed("members"))?;
        for id in [&wire.dek, &wire.ix] {
            check_id("id", id).map_err(|_| SealError::Malformed("key id"))?;
        }
        check_stored_tenant(wire.tenant.as_deref())?;
        let tags_ok = [&wire.subject, &wire.server, &wire.tool]
            .into_iter()
            .chain(wire.agents.iter())
            .all(|t| is_tag(t));
        if !tags_ok {
            return Err(SealError::Malformed("tag"));
        }
        let (nonce, ct) = nonce_and_ct(&wire.nonce, &wire.ct)?;
        let envelope = Self {
            header: RecordHeader {
                id: wire.id,
                at: wire.at,
                kind: wire.kind,
                decision: wire.decision,
                reason: wire.reason,
                chain_id: wire.chain_id,
                leases: wire.leases,
                tenant: wire.tenant,
                dek: wire.dek,
                ix: wire.ix,
                subject: wire.subject,
                agents: wire.agents,
                server: wire.server,
                tool: wire.tool,
            },
            nonce,
            ct,
        };
        if envelope.to_json() != text {
            return Err(SealError::NotCanonical);
        }
        Ok(envelope)
    }
}

/// A sealed column value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueEnvelope {
    dek: String,
    nonce: [u8; NONCE_LEN],
    ct: Vec<u8>,
}

#[derive(Serialize)]
struct ValueEnvelopeOut<'a> {
    ct: String,
    dek: &'a str,
    nonce: String,
    sealed: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueEnvelopeIn {
    ct: String,
    dek: String,
    nonce: String,
    #[allow(dead_code)]
    sealed: String,
}

impl ValueEnvelope {
    /// The DEK id.
    pub fn dek(&self) -> &str {
        &self.dek
    }

    /// The canonical JSON text, as it is stored.
    pub fn to_json(&self) -> String {
        jcs::to_string(&ValueEnvelopeOut {
            ct: URL_SAFE_NO_PAD.encode(&self.ct),
            dek: &self.dek,
            nonce: URL_SAFE_NO_PAD.encode(self.nonce),
            sealed: SEALED_VALUE_V1,
        })
        .expect("an envelope has a canonical JSON form")
    }

    /// Parse a stored value envelope, strictly, without any key.
    ///
    /// # Errors
    ///
    /// As [`RecordEnvelope::parse`], for `attenuo-sealed-value-v1`.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        let value = parse_object(text, SEALED_VALUE_V1)?;
        let wire: ValueEnvelopeIn =
            serde_json::from_value(value).map_err(|_| SealError::Malformed("members"))?;
        check_id("id", &wire.dek).map_err(|_| SealError::Malformed("key id"))?;
        let (nonce, ct) = nonce_and_ct(&wire.nonce, &wire.ct)?;
        let envelope = Self {
            dek: wire.dek,
            nonce,
            ct,
        };
        if envelope.to_json() != text {
            return Err(SealError::NotCanonical);
        }
        Ok(envelope)
    }
}

/// `text` as a JSON object whose `sealed` member is `version`.
fn parse_object(text: &str, version: &str) -> Result<serde_json::Value, SealError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| SealError::Malformed("not JSON"))?;
    match value.get("sealed") {
        None => Err(SealError::Malformed("no `sealed` member")),
        Some(serde_json::Value::String(v)) if v == version => Ok(value),
        Some(_) => Err(SealError::UnknownFormat),
    }
}

fn nonce_and_ct(nonce: &str, ct: &str) -> Result<([u8; NONCE_LEN], Vec<u8>), SealError> {
    let nonce: [u8; NONCE_LEN] = decode_b64(nonce)
        .and_then(|n| n.try_into().ok())
        .ok_or(SealError::Malformed("nonce"))?;
    let ct = decode_b64(ct)
        .filter(|c| c.len() >= AEAD_TAG_LEN)
        .ok_or(SealError::Malformed("ciphertext"))?;
    Ok((nonce, ct))
}

/// One value of a row's primary key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPart<'a> {
    /// A text key (a UUID, a name).
    Text(&'a str),
    /// An integer key, at most 2^53 in magnitude ([`MAX_ROW_KEY_INT`]).
    Int(i64),
}

/// The cell a sealed value belongs to: its tenant, table, column and the row's primary key.
#[derive(Debug, Clone, Copy)]
pub struct Cell<'a> {
    /// The tenant.
    pub tenant: &'a str,
    /// The table.
    pub table: &'a str,
    /// The column.
    pub column: &'a str,
    /// The row's primary key values, in key order (at least one).
    pub row_key: &'a [KeyPart<'a>],
}

impl Cell<'_> {
    fn check(&self) -> Result<(), SealError> {
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= MAX_ID_LEN
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        check_tenant(self.tenant)?;
        if !name(self.table) {
            return Err(SealError::Invalid("table name"));
        }
        if !name(self.column) {
            return Err(SealError::Invalid("column name"));
        }
        if self.row_key.is_empty() {
            return Err(SealError::Invalid("row key"));
        }
        let in_range = |k: &KeyPart<'_>| match k {
            KeyPart::Text(_) => true,
            KeyPart::Int(n) => n.unsigned_abs() <= MAX_ROW_KEY_INT,
        };
        if !self.row_key.iter().all(in_range) {
            return Err(SealError::Invalid("row key"));
        }
        Ok(())
    }

    /// The associated data of a value of this cell under DEK `dek_id`: the canonical JSON of
    /// `["attenuo-seal-value-v1", tenant, table, column, row key values..., dek_id]`.
    pub fn associated_data(&self, dek_id: &str) -> Vec<u8> {
        let mut parts = vec![
            serde_json::Value::from(VALUE_AAD_V1),
            self.tenant.into(),
            self.table.into(),
            self.column.into(),
        ];
        parts.extend(self.row_key.iter().map(|k| match k {
            KeyPart::Text(s) => serde_json::Value::from(*s),
            KeyPart::Int(n) => serde_json::Value::from(*n),
        }));
        parts.push(dek_id.into());
        jcs::to_vec(&parts).expect("strings and integers have a canonical JSON form")
    }
}
