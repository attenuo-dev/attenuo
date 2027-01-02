//! What the cluster records about itself (plan PR 7b-2a, ADR-0037 sections 2 and 13): each
//! node's report of itself (`cluster_nodes`), the digests of the file sets the leader enforces
//! (`cluster_in_force`), and the ceilings of the checkpoint keys a keys reload dropped
//! (`audit_key_ceilings`).
//!
//! **Who may write what.** The database cannot tell one login of the runtime role from
//! another, so the rows that matter are signed:
//!
//! - A node's row is written only through `cluster_node_report`, a `SECURITY DEFINER`
//!   function (the runtime role may only read the table). The first report of a node stores
//!   the SHA-256 of a random nonce that only this process knows ([`ClusterStore`]); every later
//!   report must give the nonce. So no other login can change the row of a running node. The
//!   rows are advisory: nothing decides on them.
//! - A record of the digests in force ([`InForceRecord`]) is inserted only at the leader epoch
//!   now, in the name of the node that holds it (a trigger), and never changed. It is signed
//!   with the leader's issuer key under [`IN_FORCE_CONTEXT`], and a node trusts it only when
//!   the signature verifies under a key its own keys file lists. Whoever holds the runtime
//!   credential can insert a row that does not verify, which stops takeovers (fail closed),
//!   but cannot make one that verifies.
//! - The entries of the newest record ([`InForceDigests::entries`]) are rows of their own
//!   (`cluster_in_force_entries`), written in the record's transaction. The runtime role may
//!   change them, and the text the record signs holds one digest over all of them. This module
//!   writes and reads both; whoever uses them compares that digest with the rows read.
//! - A key ceiling ([`KeyCeiling`]) is inserted once per chain, key and signer, never changed,
//!   and capped at the head of its chain by a trigger. It counts only when it is signed by
//!   another key the reader's keys file lists, and names a key the file does not list whose
//!   `kid` is the digest of the public key in the row. When it was recorded says when the key
//!   was dropped, and for that alone a row signed by a dropped key counts too ([`drops`]). A
//!   row of the default chain (`chain` NULL) is signed under [`KEY_CEILING_CONTEXT`] over its
//!   version 1 bytes; a row of a tenant's chain or of the platform chain (schema 20) under
//!   [`KEY_CEILING_V2_CONTEXT`] over bytes that name the chain
//!   ([`KeyCeiling::signing_payload_in`]), and counts only for the chain it names, read with
//!   the keys of that chain. So a row cannot be moved from one chain to another, or between the
//!   default chain and another, and still verify.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_token::DetachedSigner;

use super::log::PostgresAudit;
use super::recorded::ClusterChange;
use super::{big, get, Fence, PostgresConfig, PostgresLeaseStore, Tx};
use crate::checkpoint::CheckpointKeys;
use crate::error::AuditError;

/// Domain separation of the signature of a record of the digests in force.
pub const IN_FORCE_CONTEXT: &str = "attenuo-cluster-in-force-v1";

/// Domain separation of the signature of a stored key ceiling of the default chain.
pub const KEY_CEILING_CONTEXT: &str = "attenuo-audit-key-ceiling-v1";

/// Domain separation of the signature of a stored key ceiling of a chain other than the
/// default (a tenant's chain or the platform chain, schema 20).
pub const KEY_CEILING_V2_CONTEXT: &str = "attenuo-audit-key-ceiling-v2";

/// The first member of the bytes a key ceiling of a chain other than the default signs.
const KEY_CEILING_V2_TAG: &str = "attenuo-key-ceiling-v2";

/// Key ceiling rows one read of one chain looks at, at most, in `kid` order (a runtime login
/// could insert many). Each read takes the rows of its own chain only, so another chain's rows
/// never take this room. Past it, the rows of a chain that sort later are not read: the keys
/// they would cap are not trusted for that chain (fail closed), and the read logs it. A runtime
/// login can so make a chain's retired keys count for nothing, never for more.
const CEILING_ROWS_MAX: i64 = 4096;

/// The most characters the store takes for the digests of one record of the digests in force
/// ([`ClusterStore::record_in_force`]): the bound of the trigger on `cluster_in_force`.
pub const IN_FORCE_DIGESTS_MAX: usize = 4096;

/// The most entries a record of the digests in force may have ([`InForceDigests::entries`]). A
/// read stops one row past it, and the entries then count for nothing.
pub const IN_FORCE_ENTRIES_MAX: usize = 65_536;

/// The most entries one statement adds or changes, so that the time a statement may take
/// (`statement_timeout_ms`) is not the time for all of them. The rows that go are deleted by one
/// statement, however many they are.
const IN_FORCE_ENTRIES_AT_ONCE: usize = 8_192;

/// The most characters of an entry's name and of its digest: the checks of
/// `cluster_in_force_entries`.
const IN_FORCE_ENTRY_CHARS: usize = 64;

/// Node rows a listing returns, newest report first.
const NODE_ROWS_MAX: i64 = 64;

/// A time column as RFC 3339 text in UTC, with milliseconds.
macro_rules! utc {
    ($col:literal) => {
        concat!(
            "to_char(",
            $col,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')"
        )
    };
}

/// The columns [`node_row`] reads, from `cluster_nodes`.
macro_rules! node_columns {
    () => {
        concat!(
            "SELECT node_id, ",
            utc!("first_seen"),
            ", ",
            utc!("last_seen"),
            ", (extract(epoch FROM clock_timestamp() - last_seen) * 1000)::bigint, \
             role, epoch, report FROM cluster_nodes"
        )
    };
}

/// One node's row, as it reported itself.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeRow {
    /// The node's id (its lease id).
    pub node_id: String,
    /// Its first report, by the database's clock.
    pub first_seen: String,
    /// Its last report, by the database's clock.
    pub last_seen: String,
    /// How long ago that was, in milliseconds, by the database's clock.
    pub seen_ms_ago: i64,
    /// The role it said it had: `leader`, `standby` or `unknown`.
    pub role: String,
    /// The epoch it last saw.
    pub epoch: u64,
    /// What it reported (its digests, drift, clock skew and, with tenancy on, import pins), as
    /// it wrote it.
    pub report: serde_json::Value,
}

/// The row of [`node_columns`]. A report that is not JSON reads as null.
fn node_row(r: &tokio_postgres::Row) -> Result<NodeRow, AuditError> {
    let report: String = get(r, 6)?;
    Ok(NodeRow {
        node_id: get(r, 0)?,
        first_seen: get(r, 1)?,
        last_seen: get(r, 2)?,
        seen_ms_ago: get(r, 3)?,
        role: get(r, 4)?,
        epoch: u64::try_from(get::<i64>(r, 5)?).unwrap_or(0),
        report: serde_json::from_str(&report).unwrap_or(serde_json::Value::Null),
    })
}

/// The leader lease as a plain read finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseView {
    /// The node the lease names, if any.
    pub holder: Option<String>,
    /// The epoch it names.
    pub epoch: u64,
    /// When it runs out, by the database's clock; `None` once released.
    pub until: Option<String>,
    /// Whether it has run out.
    pub expired: bool,
}

/// A record of the digests of the file sets the leader of `epoch` enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InForceRecord {
    /// The leader epoch it was recorded at.
    pub epoch: u64,
    /// Its order among the records of that epoch, from 1.
    pub seq: u64,
    /// The node that held the epoch.
    pub node_id: String,
    /// The digests, in the canonical text the server makes of them.
    pub digests: String,
    /// The key that signed it.
    pub kid: String,
    /// The signature, base64url.
    pub signature: String,
    /// When it was recorded, by the database's clock (none before it is stored).
    pub recorded_at: Option<String>,
    /// The rows of `cluster_in_force_entries`, name to digest, as they were in the same
    /// snapshot; `None` when there were more than [`IN_FORCE_ENTRIES_MAX`]. The signature does
    /// not cover them: only `digests` can say whether they are the ones recorded.
    pub entries: Option<BTreeMap<String, String>>,
}

/// What [`ClusterStore::record_in_force`] records: the text the record signs, and the entries
/// that go in rows of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InForceDigests {
    /// The text the record holds and signs, at most [`IN_FORCE_DIGESTS_MAX`] characters.
    pub signed: String,
    /// The entries, name to digest, at most [`IN_FORCE_ENTRIES_MAX`]: they take the place of
    /// those of the record before.
    pub entries: BTreeMap<String, String>,
}

impl InForceDigests {
    /// Digests with no entries.
    pub fn of_text(signed: impl Into<String>) -> Self {
        Self {
            signed: signed.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Why the store takes these digests at no time, whatever its state.
    ///
    /// # Errors
    ///
    /// As text: too many characters or entries, or an entry that is too long or empty.
    pub fn check_size(&self) -> Result<(), String> {
        let chars = self.signed.chars().count();
        if chars > IN_FORCE_DIGESTS_MAX {
            return Err(format!(
                "the record of the digests in force would be {chars} characters long, and the \
                 store takes at most {IN_FORCE_DIGESTS_MAX}"
            ));
        }
        let entries = self.entries.len();
        if entries > IN_FORCE_ENTRIES_MAX {
            return Err(format!(
                "the digests in force would have {entries} entries, and the store takes at most \
                 {IN_FORCE_ENTRIES_MAX}: there are too many tenants for it"
            ));
        }
        let fits = |text: &String| (1..=IN_FORCE_ENTRY_CHARS).contains(&text.chars().count());
        match self.entries.iter().find(|(n, d)| !fits(n) || !fits(d)) {
            None => Ok(()),
            Some((name, _)) => Err(format!(
                "the name and the digest of an entry of the digests in force have 1 to \
                 {IN_FORCE_ENTRY_CHARS} characters, and those of `{name:.64}` do not"
            )),
        }
    }
}

impl InForceRecord {
    /// The bytes the signature covers: every field but the signature, the time and the entries.
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "attenuo cluster in force\nepoch {}\nseq {}\nnode {}\nkid {}\ndigests {}",
            self.epoch, self.seq, self.node_id, self.kid, self.digests
        )
        .into_bytes()
    }

    /// `Ok` when the signature verifies under the key of `keys` the record names. It is the
    /// signature of [`digests`](Self::digests), not of [`entries`](Self::entries): whoever reads
    /// those compares them with the digest that the text has of them.
    ///
    /// # Errors
    ///
    /// Why not, as text.
    pub fn verify(&self, keys: &CheckpointKeys) -> Result<(), String> {
        keys.verify_by(
            &self.kid,
            IN_FORCE_CONTEXT,
            &self.signing_payload(),
            &self.signature,
        )
    }
}

/// A stored ceiling of a dropped checkpoint key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCeiling {
    /// The chain whose seq the ceiling is: `None` for the default chain, else the name of a
    /// tenant's chain or `platform` (schema 20).
    pub chain: Option<String>,
    /// The dropped key.
    pub kid: String,
    /// The key that signed the row (the leader's signing key when it was written).
    pub signer_kid: String,
    /// The dropped key's raw Ed25519 public key.
    pub public_key: Vec<u8>,
    /// The highest seq it may vouch for.
    pub ceiling: u64,
    /// The signature, base64url.
    pub signature: String,
    /// When it was stored, by the database's clock.
    pub recorded_at: Option<String>,
}

impl KeyCeiling {
    /// The bytes the signature of a ceiling of the default chain covers (version 1).
    pub fn signing_payload(kid: &str, public_key: &[u8], ceiling: u64) -> Vec<u8> {
        format!(
            "attenuo audit key ceiling\nkid {kid}\nkey {}\nceiling {ceiling}",
            hex::encode(public_key)
        )
        .into_bytes()
    }

    /// The bytes the signature of a ceiling of the chain `chain` (a tenant's chain or the
    /// platform chain) covers: the JSON array `["attenuo-key-ceiling-v2", chain, kid,
    /// public_key, ceiling]`, the public key in lowercase hex and the ceiling a number, in
    /// compact form. Writing a JSON value of strings and a number cannot fail, so there is no
    /// error to pass on and no empty payload is ever signed or checked.
    pub fn signing_payload_in(chain: &str, kid: &str, public_key: &[u8], ceiling: u64) -> Vec<u8> {
        serde_json::Value::Array(vec![
            KEY_CEILING_V2_TAG.into(),
            chain.into(),
            kid.into(),
            hex::encode(public_key).into(),
            ceiling.into(),
        ])
        .to_string()
        .into_bytes()
    }

    /// The context and the bytes the signature of this row covers: version 1 for the default
    /// chain, version 2, naming the chain, for any other.
    fn signed_bytes(&self) -> (&'static str, Vec<u8>) {
        match &self.chain {
            None => (
                KEY_CEILING_CONTEXT,
                Self::signing_payload(&self.kid, &self.public_key, self.ceiling),
            ),
            Some(chain) => (
                KEY_CEILING_V2_CONTEXT,
                Self::signing_payload_in(chain, &self.kid, &self.public_key, self.ceiling),
            ),
        }
    }

    /// `Ok` when the row counts for a reader of the default chain whose keys file lists `keys`
    /// ([`verify_in`](Self::verify_in) with no chain).
    ///
    /// # Errors
    ///
    /// Why not, as text.
    pub fn verify(&self, keys: &CheckpointKeys) -> Result<(), String> {
        self.verify_in(None, keys)
    }

    /// `Ok` when the row counts for a reader of the chain `chain` (`None`: the default chain)
    /// whose keys of that chain are `keys`: it is a row of that chain, it names a key `keys`
    /// does not list, its public key is the one its `kid` is the digest of (and not a weak
    /// one), it is signed by another key, one `keys` lists and not as a source store's key,
    /// and the signature verifies over the bytes of that chain's form (version 1 for the
    /// default chain, version 2 naming the chain for any other).
    ///
    /// # Errors
    ///
    /// Why not, as text.
    pub fn verify_in(&self, chain: Option<&str>, keys: &CheckpointKeys) -> Result<(), String> {
        if self.chain.as_deref() != chain {
            return Err("a ceiling of another chain".into());
        }
        if matches!(chain, Some("" | "default")) {
            return Err("a ceiling names the default chain by name".into());
        }
        if keys.contains(&self.kid) {
            return Err("the keys file lists the key: it is trusted for every seq".into());
        }
        if keys.is_source(&self.signer_kid) {
            return Err("signed by a source store's key".into());
        }
        self.names_its_key()?;
        let (context, payload) = self.signed_bytes();
        keys.verify_by(&self.signer_kid, context, &payload, &self.signature)
    }

    /// `Ok` when the row's public key is the one its `kid` is the digest of (and not a weak
    /// one), and another key signed it.
    fn names_its_key(&self) -> Result<(), String> {
        if self.signer_kid == self.kid {
            return Err("signed by the key it bounds".into());
        }
        let Ok(raw) = <[u8; 32]>::try_from(self.public_key.as_slice()) else {
            return Err("the public key is not 32 bytes".into());
        };
        if attenuo_token::is_weak_ed25519_key(&raw) {
            return Err("a weak public key".into());
        }
        if attenuo_token::Issuer::public_key_id(raw) != self.kid {
            return Err("the kid is not the digest of the public key".into());
        }
        Ok(())
    }

    /// Whether `public_key`, the signer's, verifies the row, and the row names its own key.
    fn signed_by(&self, public_key: &[u8]) -> bool {
        let (context, payload) = self.signed_bytes();
        self.names_its_key().is_ok()
            && attenuo_token::verify_detached(public_key, context, &payload, &self.signature)
    }
}

/// What [`ClusterStore::record_key_ceiling`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeilingWrite {
    /// The row was inserted, with this ceiling (lower than the one asked when the head was
    /// lower: the row then does not verify).
    Inserted(u64),
    /// A row of that key and signer was there already, as given.
    Present(KeyCeiling),
}

/// The cluster tables of one node (see the module docs), on a pool of its own, fenced by the
/// node's [`Fence`] for the writes only the leader makes.
pub struct ClusterStore {
    store: PostgresLeaseStore,
    node_id: String,
    /// The secret that binds this process to its row of `cluster_nodes`.
    nonce: [u8; 32],
    /// The audit log whose change units [`ClusterStore::begin_change`] opens.
    records: Option<std::sync::Arc<PostgresAudit>>,
    /// The budget keys the takeover's check compares `budget_meta` with: those of the
    /// handles that charge with them ([`ClusterStore::with_lease_store`],
    /// [`ClusterStore::with_records`]), else this store's own.
    budget_keys: Vec<super::BudgetKeys>,
}

impl std::fmt::Debug for ClusterStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterStore")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// The columns of a key ceiling, in the order [`ceiling_of`] reads them.
macro_rules! ceiling_columns {
    () => {
        concat!(
            "kid, signer_kid, public_key, ceiling, signature, ",
            utc!("recorded_at"),
            ", chain"
        )
    };
}

fn ceiling_of(row: &tokio_postgres::Row) -> Result<KeyCeiling, AuditError> {
    Ok(KeyCeiling {
        chain: get(row, 6)?,
        kid: get(row, 0)?,
        signer_kid: get(row, 1)?,
        public_key: get(row, 2)?,
        ceiling: u64::try_from(get::<i64>(row, 3)?).unwrap_or(0),
        signature: get(row, 4)?,
        recorded_at: get(row, 5)?,
    })
}

/// Every stored key ceiling of the default chain that counts for a reader whose keys file
/// lists `keys` ([`KeyCeiling::verify`]), as `kid` to (public key, ceiling): the lowest ceiling
/// of the rows of one key that verify. A ceiling of 0 is of a key that had signed no row the
/// chain held when it was dropped, and is there for the time of the drop: it counts only when
/// the key has no other, so a key that was listed again, signed the chain and was dropped again
/// has the ceiling of that. Rows that do not verify are passed over (a key with none is not
/// trusted at all); rows of other chains are not read.
///
/// # Errors
///
/// A store fault.
pub(super) fn verified_ceilings(
    tx: &mut Tx<'_>,
    keys: &CheckpointKeys,
) -> Result<BTreeMap<String, (Vec<u8>, u64)>, AuditError> {
    let rows = tx.query(
        concat!(
            "SELECT ",
            ceiling_columns!(),
            " FROM audit_key_ceilings WHERE chain IS NULL ORDER BY kid, signer_kid, ceiling DESC LIMIT $1"
        ),
        &[&CEILING_ROWS_MAX],
    )?;
    full_read(&rows, None);
    Ok(lowest_verified(&ceilings_in(&rows)?, None, keys))
}

/// The keys the default chain's keys dropped, by the stored ceilings of that chain ([`drops`]).
#[derive(Debug, Default)]
pub(super) struct Drops {
    /// When the database recorded the drop of each key, in microseconds since 1970: the
    /// earliest of its rows that count.
    pub(super) at: BTreeMap<String, i64>,
    /// The keys with rows that count and no time all the same: an earlier row of the key names a
    /// signer that is not known, so it may have been dropped before the time the others give.
    pub(super) untimed: BTreeSet<String>,
    /// The keys that signed those rows, for each key.
    pub(super) signed_by: BTreeMap<String, BTreeSet<String>>,
    /// The read was full: there may be rows it lacks, so it says nothing of any key.
    pub(super) full: bool,
}

/// When each key that the keys of the default chain dropped was dropped, by the stored
/// ceilings of that chain. `keys` are the ones trusted for every row; a key that `listed` names
/// has no time.
///
/// A row counts when one of `keys` signed it, or a dropped key with a row that counts. The
/// second kind is needed for the time: a keys reload that drops the signer of a row stores the
/// ceiling again under the new signer, with the time of that reload, and by that row alone the
/// key would look dropped later than it was. A dropped key can only add a row, and a row can
/// only make a time earlier, so fewer deliveries count, never more.
///
/// A row whose signer is not known cannot be checked: the signer may have been dropped with no
/// ceiling of its own, as by a restart. When such a row is earlier than the time the others
/// give, the key has no time ([`Drops::untimed`]), which is logged.
///
/// A read of [`CEILING_ROWS_MAX`] rows may lack the earliest one of a key, so it gives no time
/// of any key ([`Drops::full`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn drops(
    tx: &mut Tx<'_>,
    keys: &CheckpointKeys,
    listed: impl Fn(&str) -> bool,
) -> Result<Drops, AuditError> {
    let rows = tx.query(
        concat!(
            "SELECT ",
            ceiling_columns!(),
            ", (extract(epoch FROM recorded_at) * 1000000)::bigint \
             FROM audit_key_ceilings WHERE chain IS NULL ORDER BY kid, signer_kid, ceiling DESC LIMIT $1"
        ),
        &[&CEILING_ROWS_MAX],
    )?;
    let mut out = Drops::default();
    if i64::try_from(rows.len()).is_ok_and(|n| n >= CEILING_ROWS_MAX) {
        full_read(&rows, None);
        out.full = true;
        return Ok(out);
    }
    let mut left = rows
        .iter()
        .map(|r| Ok((ceiling_of(r)?, get::<i64>(r, 7)?)))
        .collect::<Result<Vec<_>, AuditError>>()?;
    left.retain(|(c, _)| !listed(&c.kid));
    let mut signers: BTreeMap<String, Vec<u8>> = keys
        .entries()
        .map(|(kid, key)| (kid.to_owned(), key.to_vec()))
        .collect();
    while !signers.is_empty() {
        let mut found = BTreeMap::new();
        left.retain(|(c, at)| {
            let Some(key) = signers.get(&c.signer_kid) else {
                return true;
            };
            if c.signed_by(key) {
                if !out.at.contains_key(&c.kid) {
                    found.insert(c.kid.clone(), c.public_key.clone());
                }
                let first = out.at.entry(c.kid.clone()).or_insert(*at);
                *first = (*first).min(*at);
                out.signed_by
                    .entry(c.kid.clone())
                    .or_default()
                    .insert(c.signer_kid.clone());
            }
            false
        });
        signers = found;
    }
    // What is left names a signer that is not known.
    left.retain(|(c, at)| c.names_its_key().is_ok() && out.at.get(&c.kid).is_some_and(|t| at < t));
    for (c, _) in left {
        out.at.remove(&c.kid);
        if out.untimed.insert(c.kid.clone()) {
            tracing::warn!(
                key = %c.kid,
                signer = %c.signer_kid,
                "a stored ceiling of a dropped audit key names a signer this node does not know, \
                 and it is earlier than the ones that verify: when the key was dropped cannot be \
                 told, so no delivery it signed counts on the chains of tenants and on the \
                 platform chain. The Postgres durability guide says what to do"
            );
        }
    }
    Ok(out)
}

/// [`verified_ceilings`] for the chain of `chain` (a tenant's chain or the platform chain):
/// its own rows only, each verified as a row of that chain under `keys`, the keys that chain
/// trusts for every row ([`KeyCeiling::verify_in`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn verified_chain_ceilings(
    tx: &mut Tx<'_>,
    chain: &attenuo_core::TenantId,
    keys: &CheckpointKeys,
) -> Result<BTreeMap<String, (Vec<u8>, u64)>, AuditError> {
    if chain.is_default() {
        return verified_ceilings(tx, keys);
    }
    let rows = tx.query(
        concat!(
            "SELECT ",
            ceiling_columns!(),
            " FROM audit_key_ceilings WHERE COALESCE(chain, '') = $1 \
             ORDER BY kid, signer_kid LIMIT $2"
        ),
        &[&chain.as_str(), &CEILING_ROWS_MAX],
    )?;
    full_read(&rows, Some(chain.as_str()));
    Ok(lowest_verified(
        &ceilings_in(&rows)?,
        Some(chain.as_str()),
        keys,
    ))
}

/// The stored key ceilings of each chain of `chains`, verified or not, in one statement; at
/// most `most` of one chain. A chain with more is left out: its rows are to be read on their own
/// ([`verified_chain_ceilings`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn ceilings_of_chains(
    tx: &mut Tx<'_>,
    chains: &[&attenuo_core::TenantId],
    most: i64,
) -> Result<BTreeMap<attenuo_core::TenantId, Vec<KeyCeiling>>, AuditError> {
    let names: Vec<&str> = chains.iter().map(|t| t.as_str()).collect();
    let rows = tx.query(
        concat!(
            "SELECT k.* FROM unnest($1::text[]) AS c(name) CROSS JOIN LATERAL (SELECT ",
            ceiling_columns!(),
            " FROM audit_key_ceilings WHERE COALESCE(chain, '') = c.name \
             ORDER BY kid, signer_kid LIMIT $2) k"
        ),
        &[&names, &most.saturating_add(1)],
    )?;
    let mut out: BTreeMap<_, _> = chains.iter().map(|t| ((*t).clone(), Vec::new())).collect();
    for row in &rows {
        let name: Option<String> = get(row, 6)?;
        let of = name.and_then(|n| chains.iter().find(|t| t.as_str() == n));
        let Some(tenant) = of else {
            return Err(AuditError::Storage(
                "a key ceiling of a chain that was not asked for".into(),
            ));
        };
        let Some(kept) = out.get_mut(*tenant) else {
            continue;
        };
        if i64::try_from(kept.len()).is_ok_and(|n| n < most) {
            kept.push(ceiling_of(row)?);
        } else {
            out.remove(*tenant);
        }
    }
    Ok(out)
}

fn ceilings_in(rows: &[tokio_postgres::Row]) -> Result<Vec<KeyCeiling>, AuditError> {
    rows.iter().map(ceiling_of).collect()
}

/// Log a read of the key ceilings of `chain` (`None`: the default chain) that reached
/// [`CEILING_ROWS_MAX`]: rows past it were not read.
fn full_read(rows: &[tokio_postgres::Row], chain: Option<&str>) {
    if i64::try_from(rows.len()).is_ok_and(|n| n >= CEILING_ROWS_MAX) {
        tracing::warn!(
            chain = chain.unwrap_or("default"),
            rows = CEILING_ROWS_MAX,
            "the key ceilings of the chain fill a read: rows past it are not read, and the keys \
             they would cap are not trusted (rows that do not verify were inserted outside \
             attenuo)"
        );
    }
}

/// The rows of `rows` that verify as rows of `chain` under `keys`, as `kid` to (public key,
/// lowest ceiling); on the default chain 0 only when there is no other.
pub(super) fn lowest_verified(
    rows: &[KeyCeiling],
    chain: Option<&str>,
    keys: &CheckpointKeys,
) -> BTreeMap<String, (Vec<u8>, u64)> {
    let mut out: BTreeMap<String, (Vec<u8>, u64)> = BTreeMap::new();
    for c in rows {
        if c.verify_in(chain, keys).is_err() {
            continue;
        }
        match out.get_mut(&c.kid) {
            // Rows of one kid all carry the key the kid is the digest of.
            Some((_, ceiling)) => {
                *ceiling = match (chain, *ceiling, c.ceiling) {
                    (None, 0, other) | (None, other, 0) => other,
                    (_, one, other) => one.min(other),
                }
            }
            None => {
                out.insert(c.kid.clone(), (c.public_key.clone(), c.ceiling));
            }
        }
    }
    out
}

/// Whether this build may lead on a schema at `version` (its version and the newest step's
/// `compatible_from`) whose `audit_meta` holds `meta` (see [`ClusterStore::check_versions`]).
fn versions_verdict(
    version: Option<(u32, u32)>,
    meta: &BTreeMap<String, String>,
    reader: u32,
) -> Result<(), AuditError> {
    use super::migrations::{runs_on, POSTGRES_SCHEMA_VERSION};
    let Some((found, compatible_from)) = version else {
        return Err(AuditError::Storage(
            "the Postgres schema has no version: this node does not lead on it".into(),
        ));
    };
    if !runs_on(POSTGRES_SCHEMA_VERSION, found, compatible_from) {
        if found > POSTGRES_SCHEMA_VERSION {
            return Err(AuditError::SchemaTooNew {
                found,
                supported: POSTGRES_SCHEMA_VERSION,
            });
        }
        return Err(AuditError::Storage(format!(
            "the Postgres schema is at version {found}, this build needs \
             {POSTGRES_SCHEMA_VERSION}: this node does not lead on it"
        )));
    }
    super::log::format_verdict(meta, reader)
}

impl ClusterStore {
    /// The cluster tables of `config`, for the node `node_id` (its lease's id), with the
    /// node's `fence`. A new random nonce binds this process to its row.
    ///
    /// # Errors
    ///
    /// As [`PostgresLeaseStore::open`]; no randomness.
    pub fn open(config: &PostgresConfig, fence: &Fence, node_id: &str) -> Result<Self, AuditError> {
        use aws_lc_rs::rand::SecureRandom;
        let mut nonce = [0u8; 32];
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| AuditError::Storage("could not generate a node nonce".into()))?;
        let mut config = config.clone();
        config.pool_size = config.pool_size.clamp(1, 2);
        let store = PostgresLeaseStore::open_for_key_rows(&config, fence)?;
        let budget_keys = store.cached_budget_keys();
        Ok(Self {
            store,
            node_id: node_id.to_owned(),
            nonce,
            records: None,
            budget_keys: budget_keys.into_iter().collect(),
        })
    }

    /// [`PostgresLeaseStore::end_restored_sign_ins`] on this node's store, for the takeover.
    ///
    /// # Errors
    ///
    /// As that method.
    pub fn end_restored_sign_ins(
        &self,
        now: time::OffsetDateTime,
        needed: bool,
        within: std::time::Duration,
    ) -> Result<super::SignInsAtTakeover, AuditError> {
        self.store.end_restored_sign_ins(now, needed, within)
    }

    /// [`PostgresLeaseStore::forget_ended_sign_ins`] on this node's store.
    ///
    /// # Errors
    ///
    /// As that method.
    pub fn forget_ended_sign_ins(&self) -> Result<(), AuditError> {
        self.store.forget_ended_sign_ins()
    }

    /// Tests: [`PostgresLeaseStore::withhold_from_place_for_tests`] on this node's store.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn withhold_from_place_for_tests(&self, cluster: bool, timeline: bool) {
        self.store.withhold_from_place_for_tests(cluster, timeline);
    }

    /// Compare `budget_meta` at a takeover with the keys `leases` read at its open, and not
    /// with this store's own: the node charges caps, run limits and windows through
    /// `leases`, which opens after this store, so an import between the two opens would
    /// otherwise go unseen (or be seen where there is nothing wrong). Replaces this store's
    /// own keys; [`ClusterStore::with_records`] adds the audit log's.
    #[must_use]
    pub fn with_lease_store(mut self, leases: &PostgresLeaseStore) -> Self {
        self.budget_keys = leases
            .cached_budget_keys()
            .into_iter()
            .chain(self.budget_keys_of_records())
            .collect();
        self
    }

    /// The budget keys of the audit log given to [`ClusterStore::with_records`], if any:
    /// its change units charge with them.
    fn budget_keys_of_records(&self) -> Option<super::BudgetKeys> {
        self.records
            .as_deref()
            .and_then(|a| a.inner.store.cached_budget_keys())
    }

    /// Open the change units of [`ClusterStore::begin_change`] on `audit`, the node's audit
    /// log on the same database.
    #[must_use]
    pub fn with_records(mut self, audit: std::sync::Arc<PostgresAudit>) -> Self {
        if let Some(keys) = audit.inner.store.cached_budget_keys() {
            self.budget_keys.push(keys);
        }
        self.records = Some(audit);
        self
    }

    /// The audit log given to [`ClusterStore::with_records`], if any.
    pub fn audit(&self) -> Option<&std::sync::Arc<PostgresAudit>> {
        self.records.as_ref()
    }

    /// A change unit of the audit log given to [`ClusterStore::with_records`] that also
    /// writes this node's rows of the digests in force and of the key ceilings: those rows
    /// and the unit's records commit in one transaction, or none of them does (plan PR
    /// 7b-2c).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when no audit log was given.
    pub fn begin_change(&self) -> Result<ClusterChange<'_>, AuditError> {
        let audit = self.records.as_deref().ok_or_else(|| {
            AuditError::Storage("the cluster tables have no audit log for change units".into())
        })?;
        Ok(ClusterChange::new(audit, &self.node_id))
    }

    /// A change unit of the chain of `tenant` ([`RecordedChangesIn::begin_change`](crate::RecordedChangesIn::begin_change),
    /// on the audit log given to [`ClusterStore::with_records`]) that also writes this node's
    /// rows of the digests in force and of that chain's key ceilings, as
    /// [`begin_change`](Self::begin_change) does for the default chain: the rows and the
    /// unit's records commit in one transaction, or none of them does. Its records go to the
    /// chain of `tenant` (a tenant's chain or the platform chain), in a transaction of that
    /// tenant; the default tenant's unit is [`begin_change`](Self::begin_change)'s.
    /// `cluster_in_force` and `audit_key_ceilings` have no row-level security, so the
    /// tenant's scope does not hide them; a key ceiling written in the unit is a row of the
    /// unit's chain, signed over bytes that name it, and the guard caps it at that chain's
    /// head.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when no audit log was given.
    pub fn begin_change_in(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Result<ClusterChange<'_>, AuditError> {
        if tenant.is_default() {
            return self.begin_change();
        }
        let audit = self.records.as_deref().ok_or_else(|| {
            AuditError::Storage("the cluster tables have no audit log for change units".into())
        })?;
        Ok(ClusterChange::new_in(audit, &self.node_id, tenant))
    }

    /// The row of the name `tenant` after a retire whose commit gave no answer
    /// ([`ClusterChange::retire_name`]): its state and the id of the record that retired it,
    /// `None` with no row. The read locks the row, so it waits for the transaction of the
    /// retire to end when that one is still open.
    ///
    /// # Errors
    ///
    /// The wait for the row reached the lock timeout: the outcome is still open. The fence's
    /// refusals; a store fault.
    pub fn name_settled(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Result<Option<(crate::NameState, Option<String>)>, AuditError> {
        super::names::settled(&self.store, tenant)
    }

    /// The takeover's schema and record-format gates (ADR-0037 sections 2 and 9; plan PR
    /// 7b-2b): a fenced read, at the node's epoch, of the schema's version and the newest
    /// step's `compatible_from`, the entry hash construction and `min_reader_version`. A node
    /// that takes over checks them again, since `attenuo store migrate` or
    /// `attenuo store activate-format` may have run while it waited as a standby. Then the
    /// budget keys in `budget_meta`, which `attenuo store import` replaces, must still be the
    /// ones this node's stores read at open. Sealed keys that were sealed again are taken up:
    /// no key is given out until they were opened and compared
    /// ([`RunLimitKeys::open`](crate::RunLimitKeys::open)).
    ///
    /// # Errors
    ///
    /// [`AuditError::SchemaTooNew`] for a schema newer than this build runs on;
    /// [`AuditError::Storage`] for an older schema, another entry hash construction, a
    /// `min_reader_version` above [`super::READER_VERSION`] (or missing), or budget keys that
    /// changed since open; the fence's refusals; a store fault.
    pub fn check_versions(&self) -> Result<(), AuditError> {
        let (version, meta) = self.store.fenced_snapshot(|tx| {
            let version = super::migrations::current(tx)?;
            Ok((version, super::log::format_meta(tx)?))
        })?;
        versions_verdict(version, &meta, crate::log::reader_for(&self.store.schema))?;
        // The budget keys this node's stores read at open: an import may have replaced them
        // while the node waited as a standby.
        self.store.check_budget_keys(&self.budget_keys)
    }

    /// Tests: the store handle this cluster store writes through (its hooks).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn store_for_tests(&self) -> &PostgresLeaseStore {
        &self.store
    }

    /// This node's id.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Write this node's row: its `role` (`leader`, `standby` or `unknown`), the `epoch` it
    /// last saw and its `report`. Not fenced: every node reports.
    ///
    /// # Errors
    ///
    /// A store fault, or a refusal of the function (a report too long, another process's
    /// row).
    pub fn report(
        &self,
        role: &str,
        epoch: u64,
        report: &serde_json::Value,
    ) -> Result<(), AuditError> {
        let epoch = big(epoch, "epoch")?;
        let text = report.to_string();
        let nonce = self.nonce.to_vec();
        self.store.unfenced_write(|tx| {
            tx.query_one(
                "SELECT cluster_node_report($1, $2, $3, $4, $5)",
                &[&self.node_id, &nonce, &role, &epoch, &text],
            )?;
            Ok(())
        })
    }

    /// The nodes' rows, the newest report first, at most 64. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn nodes(&self) -> Result<Vec<NodeRow>, AuditError> {
        self.store.snapshot(|tx| {
            let rows = tx.query(
                concat!(node_columns!(), " ORDER BY last_seen DESC LIMIT $1"),
                &[&NODE_ROWS_MAX],
            )?;
            rows.iter().map(node_row).collect()
        })
    }

    /// The row of the node the leader lease names (also when the lease has run out), however
    /// many rows there are; `None` when it names none or that node has no row. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn lease_holder_node(&self) -> Result<Option<NodeRow>, AuditError> {
        self.store.snapshot(|tx| {
            let row = tx.query_opt(
                concat!(
                    node_columns!(),
                    " WHERE node_id = (SELECT l.node_id FROM cluster_lease l WHERE l.id = 1)"
                ),
                &[],
            )?;
            row.as_ref().map(node_row).transpose()
        })
    }

    /// The leader lease, read without a lock or the fence.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn lease(&self) -> Result<LeaseView, AuditError> {
        self.store.snapshot(|tx| {
            let r = tx.query_one(
                concat!(
                    "SELECT node_id, epoch, CASE WHEN isfinite(lease_until) THEN ",
                    utc!("lease_until"),
                    " END, lease_until < now() FROM cluster_lease WHERE id = 1"
                ),
                &[],
            )?;
            Ok(LeaseView {
                holder: get(&r, 0)?,
                epoch: u64::try_from(get::<i64>(&r, 1)?).unwrap_or(0),
                until: get(&r, 2)?,
                expired: get(&r, 3)?,
            })
        })
    }

    /// The newest record of the digests in force (the highest epoch, then seq), whether or
    /// not it verifies, with the rows of its entries, both in one snapshot; `None` when none was
    /// ever recorded. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn newest_in_force(&self) -> Result<Option<InForceRecord>, AuditError> {
        self.store.snapshot(|tx| {
            tx.query_opt(
                concat!(
                    "SELECT epoch, seq, node_id, digests, kid, signature, ",
                    utc!("recorded_at"),
                    " FROM cluster_in_force ORDER BY epoch DESC, seq DESC LIMIT 1"
                ),
                &[],
            )?
            .map(|r| {
                let entries = in_force_entries(tx)?;
                Ok(InForceRecord {
                    epoch: u64::try_from(get::<i64>(&r, 0)?).unwrap_or(0),
                    seq: u64::try_from(get::<i64>(&r, 1)?).unwrap_or(0),
                    node_id: get(&r, 2)?,
                    digests: get(&r, 3)?,
                    kid: get(&r, 4)?,
                    signature: get(&r, 5)?,
                    recorded_at: get(&r, 6)?,
                    entries,
                })
            })
            .transpose()
        })
    }

    /// Record `digests` as the digests in force at `epoch`, signed by `signer`: a fenced
    /// write, made only while this node acts at `epoch` (and, with admission, in a scope
    /// admitted there). The seq is the next one of the epoch; a seq taken meanwhile is tried
    /// again, up to five times. The signature is made outside the transaction.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaderFenced`] when the node does not act at `epoch`; digests that are too
    /// large ([`InForceDigests::check_size`], asked before the signer); a signer that gave no
    /// signature; a store fault.
    pub fn record_in_force(
        &self,
        epoch: u64,
        digests: &InForceDigests,
        signer: &DetachedSigner,
    ) -> Result<InForceRecord, AuditError> {
        let e = big(epoch, "epoch")?;
        for _ in 0..5 {
            let seq = self.store.snapshot(|tx| next_in_force_seq(tx, e))?;
            let mut record = signed_in_force(epoch, seq, &self.node_id, digests, signer)?;
            let at = self.store.write(|tx| insert_in_force(tx, e, &record))?;
            if let Some(at) = at {
                record.recorded_at = Some(at);
                return Ok(record);
            }
        }
        Err(AuditError::Storage(
            "the digests in force were not recorded: another row took their seq five times".into(),
        ))
    }

    /// Every stored key ceiling of the default chain, whether or not it verifies, at most
    /// 4096. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn key_ceilings(&self) -> Result<Vec<KeyCeiling>, AuditError> {
        self.store.snapshot(|tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    ceiling_columns!(),
                    " FROM audit_key_ceilings WHERE chain IS NULL ORDER BY kid, signer_kid, \
                     ceiling DESC LIMIT $1"
                ),
                &[&CEILING_ROWS_MAX],
            )?
            .iter()
            .map(ceiling_of)
            .collect()
        })
    }

    /// Every stored key ceiling of the chain of `tenant` (a tenant's chain or the platform
    /// chain; the default tenant's are [`key_ceilings`](Self::key_ceilings)), whether or not
    /// it verifies, at most 4096. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn chain_key_ceilings(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Result<Vec<KeyCeiling>, AuditError> {
        if tenant.is_default() {
            return self.key_ceilings();
        }
        self.store.snapshot(|tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    ceiling_columns!(),
                    " FROM audit_key_ceilings WHERE chain = $1 ORDER BY kid, signer_kid \
                     LIMIT $2"
                ),
                &[&tenant.as_str(), &CEILING_ROWS_MAX],
            )?
            .iter()
            .map(ceiling_of)
            .collect()
        })
    }

    /// Store `ceiling` for the dropped key `kid` (raw public key `public_key`), signed by
    /// `signer`, unless a row of that key and signer is there already. One above 0 is stored
    /// beside a row of 0, which only says when the key was dropped. A fenced write: only the
    /// leader stores a ceiling.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaderFenced`] when the node does not lead; a signer that gave no
    /// signature; [`AuditError::Storage`] for a row that has its place, that the signer did not
    /// make and that has none beside it that verifies; a store fault.
    pub fn record_key_ceiling(
        &self,
        kid: &str,
        public_key: &[u8],
        ceiling: u64,
        signer: &DetachedSigner,
    ) -> Result<CeilingWrite, AuditError> {
        let row = signed_ceiling(None, kid, public_key, ceiling, signer)?;
        let signer_key = signer.public_key();
        self.store.write(|tx| insert_ceiling(tx, &row, &signer_key))
    }

    /// Store `ceiling`, a seq of the chain of `tenant` (a tenant's chain or the platform
    /// chain), for the key `kid` that chain's keys dropped (raw public key `public_key`), signed
    /// by `signer`, a key of that chain, over bytes that name the chain, unless a row of that
    /// chain, key and signer is there already. A fenced write in a transaction of that tenant,
    /// which sees the chain's head: the guard caps the ceiling at it. The default tenant's
    /// ceilings are [`record_key_ceiling`](Self::record_key_ceiling)'s.
    ///
    /// # Errors
    ///
    /// As [`record_key_ceiling`](Self::record_key_ceiling); [`AuditError::ChainNotServed`] for
    /// the default tenant; the guard's refusal of a chain with no head.
    pub fn record_chain_key_ceiling(
        &self,
        tenant: &attenuo_core::TenantId,
        kid: &str,
        public_key: &[u8],
        ceiling: u64,
        signer: &DetachedSigner,
    ) -> Result<CeilingWrite, AuditError> {
        if tenant.is_default() {
            return Err(AuditError::ChainNotServed(
                "the default chain's key ceilings are stored with record_key_ceiling".into(),
            ));
        }
        let row = signed_ceiling(Some(tenant), kid, public_key, ceiling, signer)?;
        let signer_key = signer.public_key();
        self.store
            .tenant_write(tenant, |tx| insert_ceiling(tx, &row, &signer_key))
    }
}

/// The next seq of the digests in force at `epoch` (`e`), as seen now on `tx`.
pub(super) fn next_in_force_seq(tx: &mut Tx<'_>, e: i64) -> Result<i64, AuditError> {
    get(
        &tx.query_one(
            "SELECT COALESCE(max(seq), 0) + 1 FROM cluster_in_force WHERE epoch = $1",
            &[&e],
        )?,
        0,
    )
}

/// The record of `digests` in force at `epoch`, seq `seq`, signed by `signer`, before it is
/// stored.
pub(super) fn signed_in_force(
    epoch: u64,
    seq: i64,
    node_id: &str,
    digests: &InForceDigests,
    signer: &DetachedSigner,
) -> Result<InForceRecord, AuditError> {
    digests.check_size().map_err(AuditError::Storage)?;
    let mut record = InForceRecord {
        epoch,
        seq: u64::try_from(seq).unwrap_or(0),
        node_id: node_id.to_owned(),
        digests: digests.signed.clone(),
        kid: signer.kid(),
        signature: String::new(),
        recorded_at: None,
        entries: Some(digests.entries.clone()),
    };
    record.signature = signer
        .sign(IN_FORCE_CONTEXT, &record.signing_payload())
        .map_err(|e| AuditError::Storage(format!("signing the digests in force: {e}")))?;
    Ok(record)
}

/// The rows of `cluster_in_force_entries` as `tx` sees them; `None` when there are more than
/// [`IN_FORCE_ENTRIES_MAX`].
fn in_force_entries(tx: &mut Tx<'_>) -> Result<Option<BTreeMap<String, String>>, AuditError> {
    let past = i64::try_from(IN_FORCE_ENTRIES_MAX).unwrap_or(i64::MAX - 1) + 1;
    let rows = tx.query(
        "SELECT name, digest FROM cluster_in_force_entries ORDER BY name LIMIT $1",
        &[&past],
    )?;
    if rows.len() > IN_FORCE_ENTRIES_MAX {
        return Ok(None);
    }
    rows.iter()
        .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
        .collect::<Result<_, AuditError>>()
        .map(Some)
}

/// Make the rows of `cluster_in_force_entries` those of `record`, just inserted on `tx`: a row
/// it does not name goes, and only a row that is missing or differs is written. The rows are
/// compared as they are, so one that was changed by hand is put right.
fn put_in_force_entries(
    tx: &mut Tx<'_>,
    e: i64,
    seq: i64,
    entries: &BTreeMap<String, String>,
) -> Result<(), AuditError> {
    let names: Vec<&str> = entries.keys().map(String::as_str).collect();
    let digests: Vec<&str> = entries.values().map(String::as_str).collect();
    tx.execute(
        "DELETE FROM cluster_in_force_entries old WHERE NOT EXISTS \
         (SELECT 1 FROM unnest($1::text[]) AS now (name) WHERE now.name = old.name)",
        &[&names],
    )?;
    for (names, digests) in names
        .chunks(IN_FORCE_ENTRIES_AT_ONCE)
        .zip(digests.chunks(IN_FORCE_ENTRIES_AT_ONCE))
    {
        tx.execute(
            "INSERT INTO cluster_in_force_entries AS old (name, digest, epoch, seq) \
             SELECT now.name, now.digest, $3, $4 \
             FROM unnest($1::text[], $2::text[]) AS now (name, digest) \
             LEFT JOIN cluster_in_force_entries here ON here.name = now.name \
             WHERE here.digest IS DISTINCT FROM now.digest \
             ON CONFLICT (name) DO UPDATE \
             SET digest = EXCLUDED.digest, epoch = EXCLUDED.epoch, seq = EXCLUDED.seq",
            &[&names, &digests, &e, &seq],
        )?;
    }
    Ok(())
}

/// Insert `record` at `epoch` (`e`) on `tx`, a write made only at that epoch, and make the rows
/// of the entries its own: its time, or `None`, with nothing written, when its seq was taken.
pub(super) fn insert_in_force(
    tx: &mut Tx<'_>,
    e: i64,
    record: &InForceRecord,
) -> Result<Option<String>, AuditError> {
    if tx.epoch != Some(e) {
        return Err(AuditError::LeaderFenced {
            epoch: tx.epoch.and_then(|x| u64::try_from(x).ok()),
        });
    }
    let seq = big(record.seq, "seq")?;
    let at: Option<String> = tx
        .query_opt(
            concat!(
                "INSERT INTO cluster_in_force \
             (epoch, seq, node_id, digests, kid, signature, recorded_at) \
             VALUES ($1, $2, $3, $4, $5, $6, now()) \
             ON CONFLICT (epoch, seq) DO NOTHING RETURNING ",
                utc!("recorded_at")
            ),
            &[
                &e,
                &seq,
                &record.node_id,
                &record.digests,
                &record.kid,
                &record.signature,
            ],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    if at.is_some() {
        let entries = record.entries.as_ref().ok_or_else(|| {
            AuditError::Storage("a record of the digests in force without its entries".into())
        })?;
        put_in_force_entries(tx, e, seq, entries)?;
    }
    Ok(at)
}

/// A key ceiling row of `kid` in the chain of `chain` (`None`: the default chain), signed by
/// `signer`, before it is stored.
pub(super) fn signed_ceiling(
    chain: Option<&attenuo_core::TenantId>,
    kid: &str,
    public_key: &[u8],
    ceiling: u64,
    signer: &DetachedSigner,
) -> Result<KeyCeiling, AuditError> {
    let mut row = KeyCeiling {
        chain: chain
            .filter(|t| !t.is_default())
            .map(|t| t.as_str().to_owned()),
        kid: kid.to_owned(),
        signer_kid: signer.kid(),
        public_key: public_key.to_vec(),
        ceiling,
        signature: String::new(),
        recorded_at: None,
    };
    let (context, payload) = row.signed_bytes();
    row.signature = signer
        .sign(context, &payload)
        .map_err(|e| AuditError::Storage(format!("signing a key ceiling: {e}")))?;
    Ok(row)
}

/// Insert `row` on `tx` unless a row of that chain, key and signer is there already. On the
/// default chain a row of 0 bounds nothing ([`verified_ceilings`]), so a row above 0 is stored
/// beside it, and a 0 is not stored beside one above 0.
///
/// Only a row that signer made (`signer_public_key`) answers. One whose signature does not
/// verify under it as a row of that chain, or that names another public key, was put there by
/// someone else (a database credential) or capped by the guard. Readers pass such a row over,
/// and so does this: it is logged. When it has the place of `row`, a 0 that verifies answers;
/// with none that is an error naming the key, the signer and the ceiling of the row to delete
/// (finding B4).
pub(super) fn insert_ceiling(
    tx: &mut Tx<'_>,
    row: &KeyCeiling,
    signer_public_key: &[u8],
) -> Result<CeilingWrite, AuditError> {
    let c = big(row.ceiling, "ceiling")?;
    let there = rows_there(tx, row, signer_public_key)?;
    for planted in &there.planted {
        tracing::warn!(
            key = %row.kid,
            signer = %row.signer_kid,
            ceiling = planted.ceiling,
            "audit_key_ceilings holds a row of this key and signer that does not verify under \
             that signer (inserted outside attenuo, or capped at the head of the audit log): it \
             counts for nothing. Delete the row with this ceiling, and no other row of the key"
        );
    }
    if let Some(found) = there.signed {
        if answers(&found, row) {
            return Ok(CeilingWrite::Present(found));
        }
        // The guard would cap the row at a lower head, and a capped row never verifies.
        let head: i64 = get(
            &tx.query_one("SELECT head_seq FROM audit_head_row()", &[])?,
            0,
        )?;
        if c > head {
            tracing::warn!(
                key = %row.kid,
                wanted = row.ceiling,
                head,
                "the audit log ends below what this dropped key signed: its ceiling is not \
                 stored, and the 0 of its earlier drop stays"
            );
            return Ok(CeilingWrite::Present(found));
        }
    }
    let inserted = tx.query_opt(
        "INSERT INTO audit_key_ceilings \
         (kid, signer_kid, public_key, ceiling, signature, recorded_at, chain) \
         VALUES ($1, $2, $3, $4, $5, now(), $6) \
         ON CONFLICT ((COALESCE(chain, '')), kid, signer_kid, (chain IS NULL AND ceiling = 0)) \
         DO NOTHING RETURNING ceiling",
        &[
            &row.kid,
            &row.signer_kid,
            &row.public_key,
            &c,
            &row.signature,
            &row.chain,
        ],
    )?;
    if let Some(r) = inserted {
        return Ok(CeilingWrite::Inserted(
            u64::try_from(get::<i64>(&r, 0)?).unwrap_or(0),
        ));
    }
    // A row has the place: a planted one, or one stored since the read above.
    let there = rows_there(tx, row, signer_public_key)?;
    if let Some(found) = there.signed {
        // Also a 0 beside a planted row: the key is trusted for less, and the reload goes on.
        return Ok(CeilingWrite::Present(found));
    }
    let planted: Vec<String> = there
        .planted
        .iter()
        .map(|r| r.ceiling.to_string())
        .collect();
    Err(AuditError::Storage(format!(
        "audit_key_ceilings holds a row for key {} signed by {} that does not verify under that \
         signer (inserted outside attenuo, or capped at the head of the audit log): the ceiling \
         was not stored. Delete the row with the ceiling {}, and no other row of the key, \
         then reload the keys again",
        row.kid,
        row.signer_kid,
        planted.join(" and ")
    )))
}

/// Whether `found`, a row that verifies, stands for `row` of the same chain, key and signer:
/// all but a 0 of the default chain, which leaves room for a ceiling above it.
fn answers(found: &KeyCeiling, row: &KeyCeiling) -> bool {
    found.ceiling > 0 || row.ceiling == 0 || row.chain.is_some()
}

/// The rows of one chain, key and signer.
struct RowsThere {
    /// Of those that signer made, the highest: one of 0 only when it is alone.
    signed: Option<KeyCeiling>,
    /// Those it did not make.
    planted: Vec<KeyCeiling>,
}

/// The rows of the chain, key and signer of `row`: two at most, by the unique index.
fn rows_there(
    tx: &mut Tx<'_>,
    row: &KeyCeiling,
    signer_public_key: &[u8],
) -> Result<RowsThere, AuditError> {
    let rows = tx.query(
        concat!(
            "SELECT ",
            ceiling_columns!(),
            " FROM audit_key_ceilings WHERE COALESCE(chain, '') = COALESCE($3, '') \
             AND kid = $1 AND signer_kid = $2 ORDER BY ceiling DESC"
        ),
        &[&row.kid, &row.signer_kid, &row.chain],
    )?;
    let mut there = RowsThere {
        signed: None,
        planted: Vec::new(),
    };
    for r in &rows {
        let found = ceiling_of(r)?;
        let (context, payload) = found.signed_bytes();
        let signed = found.chain == row.chain
            && found.public_key == row.public_key
            && attenuo_token::verify_detached(
                signer_public_key,
                context,
                &payload,
                &found.signature,
            );
        if !signed {
            there.planted.push(found);
        } else if there.signed.is_none() {
            there.signed = Some(found);
        }
    }
    Ok(there)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(hash: &str, min: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("entry_hash".to_owned(), hash.to_owned()),
            ("min_reader_version".to_owned(), min.to_owned()),
        ])
    }

    /// The takeover's gates: the schema version as at open, then the record format.
    #[test]
    fn a_takeover_leads_only_on_a_schema_and_format_this_build_runs_on() {
        use super::super::migrations::POSTGRES_SCHEMA_VERSION as V;
        const R: u32 = super::super::READER_VERSION;
        let ok = meta(crate::log::ENTRY_HASH_VERSION, "1");
        assert!(versions_verdict(Some((V, V)), &ok, R).is_ok());
        // A schema tenancy was turned on for: this build leads on it, one that reads record
        // format 1 only does not.
        let marked = meta(
            crate::log::ENTRY_HASH_VERSION,
            &attenuo_core::RECORD_FORMAT_TENANCY.to_string(),
        );
        assert!(versions_verdict(Some((V, V)), &marked, R).is_ok());
        assert!(
            versions_verdict(Some((V, V)), &marked, attenuo_core::RECORD_FORMAT_FIRST).is_err()
        );
        // A newer schema that still runs this build, and one that does not.
        assert!(versions_verdict(Some((V + 1, V)), &ok, R).is_ok());
        assert!(matches!(
            versions_verdict(Some((V + 1, V + 1)), &ok, R),
            Err(AuditError::SchemaTooNew { .. })
        ));
        assert!(versions_verdict(Some((V - 1, V - 1)), &ok, R).is_err());
        assert!(versions_verdict(None, &ok, R).is_err());
        // Another entry hash construction, a newer reader version, none at all.
        assert!(versions_verdict(Some((V, V)), &meta("attenuo-audit-entry-v9", "1"), R).is_err());
        let newer = (super::super::READER_VERSION + 1).to_string();
        assert!(versions_verdict(
            Some((V, V)),
            &meta(crate::log::ENTRY_HASH_VERSION, &newer),
            R
        )
        .is_err());
        assert!(versions_verdict(Some((V, V)), &BTreeMap::new(), R).is_err());
    }
}
