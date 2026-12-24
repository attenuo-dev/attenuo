//! The key bundle, format `attenuo-key-bundle-v1` (ADR-0040 section 8, plan PR 8): every key
//! row of one tenant in one JSON object, for an auditor who opens the tenant's exports offline.
//!
//! ```text
//! {"format":"attenuo-key-bundle-v1","tenant":"team-a","exported_at":"...","keys":[
//!   {"key_id":"..","purpose":"dek","kek_backend":"vault","kek_ref":"..","kek_version":1,
//!    "wrapped":"..","commitment":"..","state":"active","node":"..","epoch":3,
//!    "created_at":".."}]}
//! ```
//!
//! - `tenant` is the chain's name: `default`, a tenant's name, or `platform`.
//! - `keys` is in the order the stores give the rows: by `created_at`, then by `key_id`.
//! - `wrapped` is the key as the KEK's backend wrapped it, base64url without padding.
//! - `node` and `epoch` are there when the row has them, `retired_at` when the key is retired.
//!   A member that is not there is left out, never `null`.
//!
//! **No plaintext key.** The bundle holds what the rows hold, and a row holds the key only
//! wrapped under the tenant's KEK. There is no member for a key, and the reader refuses a
//! member it does not know. Whoever holds a bundle and no use of the KEK can open nothing.
//!
//! **What a bundle proves: nothing.** It is not signed, and the rows it was made from are not
//! in the hash chain. Its `commitment` says what the store's row says. A reader checks each key
//! against the commitment in the tenant's audit chain ([`crate::open_check`]).
//!
//! The reader ([`KeyBundle::parse`]) is strict: a member twice, an unknown member, a key id
//! twice, keys out of order, a row that is not of the stored form, base64 or a time written
//! another way than the writer writes it, and a bundle over the bounds are each refused. What
//! it read is then written again and compared, member by member, so a value the writer would
//! write another way, or leave out, is refused whichever it is. The writer holds to the same
//! bounds, so it never writes a bundle the reader refuses.

use std::collections::BTreeSet;

use attenuo_core::TenantId;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::chains::stored_chain_tenant;
use crate::key_rows::{sort_rows, KeyRow, KeyRowPurpose, KeyRowState};
use crate::seal::decode_b64;
use crate::strict_json::strict_json;

/// Value of a bundle's `format`.
pub const KEY_BUNDLE_FORMAT: &str = "attenuo-key-bundle-v1";

/// The most keys one bundle holds.
pub const MAX_BUNDLE_KEYS: usize = 100_000;

/// The longest bundle, in bytes of JSON.
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

/// Why a bundle was not read or not written. The text quotes no wrapped key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyBundleError(String);

fn bad(why: impl Into<String>) -> KeyBundleError {
    KeyBundleError(why.into())
}

/// Every key row of one tenant, each key wrapped (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundle {
    tenant: TenantId,
    exported_at: OffsetDateTime,
    keys: Vec<KeyRow>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBundle {
    format: String,
    tenant: String,
    exported_at: String,
    keys: Vec<WireKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKey {
    key_id: String,
    purpose: String,
    kek_backend: String,
    kek_ref: String,
    kek_version: u32,
    wrapped: String,
    commitment: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at: Option<String>,
}

fn write_time(at: OffsetDateTime) -> Result<String, KeyBundleError> {
    at.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| bad("a time of the bundle cannot be written"))
}

/// A time as [`write_time`] writes it, and no other way of writing it.
fn read_time(what: &str, text: &str) -> Result<OffsetDateTime, KeyBundleError> {
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .filter(|at| write_time(*at).is_ok_and(|again| again == text))
        .ok_or_else(|| bad(format!("{what} is not an RFC 3339 time in UTC")))
}

impl WireKey {
    fn of(row: &KeyRow) -> Result<Self, KeyBundleError> {
        Ok(Self {
            key_id: row.id.clone(),
            purpose: row.purpose.as_str().to_owned(),
            kek_backend: row.kek_backend.clone(),
            kek_ref: row.kek_ref.clone(),
            kek_version: row.kek_version,
            wrapped: URL_SAFE_NO_PAD.encode(&row.wrapped),
            commitment: row.commitment.clone(),
            state: row.state.as_str().to_owned(),
            node: row.claimed_by.clone(),
            epoch: row.claimed_epoch,
            created_at: write_time(row.created_at)?,
            retired_at: row.retired_at.map(write_time).transpose()?,
        })
    }

    /// The row, checked as a store checks a row it writes. `n` is the key's place, from 1.
    fn row(self, n: usize) -> Result<KeyRow, KeyBundleError> {
        let at = |why: String| bad(format!("key {n} of the bundle: {why}"));
        let row = KeyRow {
            purpose: KeyRowPurpose::parse(&self.purpose)
                .map_err(|_| at("its purpose is not dek or index".into()))?,
            state: KeyRowState::parse(&self.state)
                .map_err(|_| at("its state is not spare, active or retired".into()))?,
            wrapped: decode_b64(&self.wrapped).ok_or_else(|| {
                at(
                    "its wrapped key is not base64url without padding, or not the one way to \
                    write it"
                        .into(),
                )
            })?,
            created_at: read_time("`created_at`", &self.created_at)
                .map_err(|e| at(e.to_string()))?,
            retired_at: self
                .retired_at
                .map(|t| read_time("`retired_at`", &t))
                .transpose()
                .map_err(|e| at(e.to_string()))?,
            id: self.key_id,
            kek_backend: self.kek_backend,
            kek_ref: self.kek_ref,
            kek_version: self.kek_version,
            commitment: self.commitment,
            claimed_by: self.node,
            claimed_epoch: self.epoch,
        };
        row.check().map_err(|e| at(e.to_string()))?;
        Ok(row)
    }
}

/// The tenant called `name`, `default` and `platform` included.
fn tenant_named(name: &str) -> Result<TenantId, KeyBundleError> {
    if name == attenuo_core::tenant::DEFAULT_TENANT {
        return Ok(TenantId::default_tenant());
    }
    stored_chain_tenant(name).map_err(|e| bad(format!("the bundle's `tenant`: {e}")))
}

/// serde reads a struct from an array too, with the members by position. A bundle has one form.
fn is_object(what: &str, v: Option<&Value>) -> Result<(), KeyBundleError> {
    match v {
        Some(v) if !v.is_object() => Err(bad(format!("{what} is not a JSON object"))),
        _ => Ok(()),
    }
}

impl KeyBundle {
    /// The bundle of `tenant`'s key rows, taken at `exported_at`. `rows` in any order.
    ///
    /// # Errors
    ///
    /// More than [`MAX_BUNDLE_KEYS`] rows, one id twice, or a row not of the stored form.
    pub fn new(
        tenant: TenantId,
        exported_at: OffsetDateTime,
        mut rows: Vec<KeyRow>,
    ) -> Result<Self, KeyBundleError> {
        sort_rows(&mut rows);
        for row in &rows {
            row.check().map_err(|e| bad(e.to_string()))?;
        }
        Self::checked(tenant, exported_at, rows)
    }

    /// The bounds and rules over all keys, for the writer and the reader alike.
    fn checked(
        tenant: TenantId,
        exported_at: OffsetDateTime,
        keys: Vec<KeyRow>,
    ) -> Result<Self, KeyBundleError> {
        if keys.len() > MAX_BUNDLE_KEYS {
            return Err(bad(format!(
                "a bundle holds at most {MAX_BUNDLE_KEYS} keys, and this one has {}",
                keys.len()
            )));
        }
        let mut ids = BTreeSet::new();
        for row in &keys {
            if !ids.insert(row.id.as_str()) {
                return Err(bad(format!("the key id `{}` is there twice", row.id)));
            }
        }
        let ordered = keys
            .windows(2)
            .all(|w| (w[0].created_at, &w[0].id) < (w[1].created_at, &w[1].id));
        if !ordered {
            return Err(bad(
                "the keys are not in the order of their `created_at` and `key_id`",
            ));
        }
        Ok(Self {
            tenant,
            exported_at,
            keys,
        })
    }

    /// The tenant whose keys these are: the chain's name.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// When the bundle was made.
    pub fn exported_at(&self) -> OffsetDateTime {
        self.exported_at
    }

    /// The keys, by `created_at` and then id.
    pub fn keys(&self) -> &[KeyRow] {
        &self.keys
    }

    /// The bundle as one line of JSON, with a line feed at its end.
    ///
    /// # Errors
    ///
    /// A bundle longer than [`MAX_BUNDLE_BYTES`], or a time that cannot be written.
    pub fn to_json(&self) -> Result<String, KeyBundleError> {
        let mut text = serde_json::to_string(&self.wire()?)
            .map_err(|_| bad("the bundle cannot be written as JSON"))?;
        text.push('\n');
        in_bounds(text.len())?;
        Ok(text)
    }

    fn wire(&self) -> Result<WireBundle, KeyBundleError> {
        Ok(WireBundle {
            format: KEY_BUNDLE_FORMAT.to_owned(),
            tenant: self.tenant.as_str().to_owned(),
            exported_at: write_time(self.exported_at)?,
            keys: self
                .keys
                .iter()
                .map(WireKey::of)
                .collect::<Result<_, _>>()?,
        })
    }

    /// Read a bundle, strictly (see the module docs).
    ///
    /// # Errors
    ///
    /// What is wrong with it. The text names a member or a key by its place, and quotes no
    /// wrapped key.
    pub fn parse(text: &str) -> Result<Self, KeyBundleError> {
        in_bounds(text.len())?;
        let value =
            strict_json(text).map_err(|e| bad(format!("not JSON with each member once: {e}")))?;
        is_object("the bundle", Some(&value))?;
        // Before the members: a bundle of another version is named as one, not as a list of
        // members this version does not know.
        match value.get("format").and_then(Value::as_str) {
            Some(KEY_BUNDLE_FORMAT) => {}
            _ => {
                return Err(bad(format!(
                    "its `format` is not `{KEY_BUNDLE_FORMAT}`: not a key bundle this version \
                     reads"
                )))
            }
        }
        for key in value
            .get("keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            is_object("a key of the bundle", Some(key))?;
        }
        let wire = WireBundle::deserialize(&value).map_err(|e| bad(e.to_string()))?;
        let tenant = tenant_named(&wire.tenant)?;
        let exported_at = read_time("`exported_at`", &wire.exported_at)?;
        let keys = wire
            .keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| k.row(i + 1))
            .collect::<Result<_, _>>()?;
        let bundle = Self::checked(tenant, exported_at, keys)?;
        let again = serde_json::to_value(bundle.wire()?)
            .map_err(|_| bad("the bundle cannot be written as JSON"))?;
        if again != value {
            return Err(bad(
                "it is not written as a server writes a bundle: a member with no value is left \
                 out there, never `null`",
            ));
        }
        Ok(bundle)
    }
}

fn in_bounds(len: usize) -> Result<(), KeyBundleError> {
    if len > MAX_BUNDLE_BYTES {
        return Err(bad(format!(
            "a bundle is at most {MAX_BUNDLE_BYTES} bytes long, and this one has {len}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::Duration;

    use super::*;

    fn at(days: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000 + days)
    }

    fn row(id: &str, days: i64) -> KeyRow {
        KeyRow {
            id: id.into(),
            purpose: KeyRowPurpose::Dek,
            kek_backend: "vault".into(),
            kek_ref: "transit/keys/kek".into(),
            kek_version: 2,
            // Its base64 has bits left over in its last digit, and digits of the URL alphabet.
            wrapped: vec![0xfb; 61],
            commitment: "ab".repeat(32),
            state: KeyRowState::Active,
            claimed_by: Some(format!("node-a/{}", "0".repeat(32))),
            claimed_epoch: Some(3),
            created_at: at(days),
            retired_at: None,
        }
    }

    fn bundle() -> KeyBundle {
        let index = KeyRow {
            purpose: KeyRowPurpose::Index,
            claimed_by: None,
            claimed_epoch: None,
            ..row("ix-1", 0)
        };
        let retired = KeyRow {
            state: KeyRowState::Retired,
            retired_at: Some(at(5)),
            ..row("dek-1", 1)
        };
        let rows = vec![row("dek-2", 2), index, retired];
        KeyBundle::new(TenantId::parse("team-a").unwrap(), at(9), rows).unwrap()
    }

    fn value() -> Value {
        serde_json::from_str(&bundle().to_json().unwrap()).unwrap()
    }

    fn refused(v: &Value) -> String {
        KeyBundle::parse(&v.to_string()).unwrap_err().to_string()
    }

    #[test]
    fn a_bundle_reads_back_as_it_was_written() {
        let b = bundle();
        let ids: Vec<_> = b.keys().iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, ["ix-1", "dek-1", "dek-2"], "by created_at");
        let text = b.to_json().unwrap();
        assert_eq!(KeyBundle::parse(&text).unwrap(), b);
        // The members, in full: what a row holds and nothing more.
        let v = value();
        assert_eq!(
            v["keys"][1],
            json!({
                "key_id": "dek-1", "purpose": "dek", "kek_backend": "vault",
                "kek_ref": "transit/keys/kek", "kek_version": 2,
                "wrapped": URL_SAFE_NO_PAD.encode([0xfb; 61]), "commitment": "ab".repeat(32),
                "state": "retired", "node": format!("node-a/{}", "0".repeat(32)), "epoch": 3,
                "created_at": "2024-10-05T00:00:00Z", "retired_at": "2024-10-09T00:00:00Z",
            })
        );
        assert!(v["keys"][0].get("node").is_none());
        assert!(v["keys"][0].get("epoch").is_none());
        assert!(v["keys"][0].get("retired_at").is_none());
        for name in ["default", "platform"] {
            let mut other = v.clone();
            other["tenant"] = json!(name);
            let b = KeyBundle::parse(&other.to_string()).unwrap();
            assert_eq!(b.tenant().as_str(), name);
        }
    }

    /// Each change alone makes the reader refuse the bundle, and for its own reason.
    #[test]
    fn the_reader_is_strict() {
        type Edit = fn(&mut Value);
        let cases: &[(&str, Edit)] = &[
            ("`format` is not", |v| {
                v["format"] = json!("attenuo-key-bundle-v2")
            }),
            ("`format` is not", |v| v["format"] = Value::Null),
            ("unknown field `key`", |v| v["keys"][0]["key"] = json!("x")),
            ("unknown field `chain`", |v| v["chain"] = json!("x")),
            ("missing field `commitment`", |v| {
                v["keys"][0].as_object_mut().unwrap().remove("commitment");
            }),
            ("`tenant`", |v| v["tenant"] = json!("Team A")),
            // A member the writer leaves out has no other way of being absent.
            ("never `null`", |v| v["keys"][0]["node"] = Value::Null),
            ("never `null`", |v| v["keys"][0]["epoch"] = Value::Null),
            ("never `null`", |v| v["keys"][2]["retired_at"] = Value::Null),
            ("`exported_at`", |v| v["exported_at"] = json!("yesterday")),
            ("`exported_at`", |v| {
                v["exported_at"] = json!("2024-10-13T01:00:00+01:00");
            }),
            ("`created_at`", |v| {
                v["keys"][0]["created_at"] = json!("2024-10-04T00:00:00.000Z");
            }),
            ("purpose", |v| v["keys"][0]["purpose"] = json!("kek")),
            ("state", |v| v["keys"][0]["state"] = json!("lost")),
            ("key 2 of the bundle: its wrapped key", |v| {
                // The same bytes for a lenient reader: bits left over in the last digit.
                let w = v["keys"][1]["wrapped"].as_str().unwrap().to_owned();
                let last = if w.ends_with('w') { "x" } else { "z" };
                v["keys"][1]["wrapped"] = json!(format!("{}{last}", &w[..w.len() - 1]));
            }),
            ("its wrapped key", |v| {
                let w = v["keys"][0]["wrapped"].as_str().unwrap().to_owned();
                v["keys"][0]["wrapped"] = json!(format!("{w}=="));
            }),
            ("its wrapped key", |v| {
                let w = v["keys"][0]["wrapped"].as_str().unwrap().to_owned();
                v["keys"][0]["wrapped"] = json!(w.replace('-', "+"));
            }),
            ("wrapped key", |v| v["keys"][0]["wrapped"] = json!("")),
            ("commitment", |v| v["keys"][0]["commitment"] = json!("AB")),
            ("KEK version", |v| v["keys"][0]["kek_version"] = json!(0)),
            ("retired_at", |v| v["keys"][0]["state"] = json!("retired")),
            ("there twice", |v| v["keys"][2]["key_id"] = json!("dek-1")),
            ("not in the order", |v| {
                v["keys"].as_array_mut().unwrap().swap(0, 1);
            }),
            ("not a JSON object", |v| {
                let members = v["keys"][0].as_object().unwrap().values().cloned();
                v["keys"][0] = Value::Array(members.collect());
            }),
        ];
        for (n, (want, edit)) in cases.iter().enumerate() {
            let mut v = value();
            edit(&mut v);
            let e = refused(&v);
            assert!(e.contains(want), "case {n}: {want}: {e}");
        }
    }

    #[test]
    fn a_member_twice_and_text_after_the_object_are_refused() {
        let text = bundle().to_json().unwrap();
        let twice = text.replacen('{', "{\"tenant\":\"default\",", 1);
        let e = KeyBundle::parse(&twice).unwrap_err().to_string();
        assert!(e.contains("each member once"), "{e}");
        let more = format!("{text}{{}}");
        KeyBundle::parse(&more).unwrap_err();
        let list = KeyBundle::parse("[\"attenuo-key-bundle-v1\"]").unwrap_err();
        assert!(list.to_string().contains("not a JSON object"), "{list}");
    }

    #[test]
    fn the_writer_and_the_reader_hold_to_the_bounds() {
        let tenant = TenantId::default_tenant;
        let many = |n: usize| (0..n).map(|i| row(&format!("k{i}"), 0)).collect::<Vec<_>>();
        KeyBundle::new(tenant(), at(0), many(MAX_BUNDLE_KEYS)).unwrap();
        let e = KeyBundle::new(tenant(), at(0), many(MAX_BUNDLE_KEYS + 1)).unwrap_err();
        assert!(e.to_string().contains("at most 100000 keys"), "{e}");
        // Within the count and over the length: refused, not cut short.
        let mut rows = many(7_000);
        for r in &mut rows {
            r.wrapped = vec![1; 8192];
        }
        let b = KeyBundle::new(tenant(), at(0), rows).unwrap();
        let e = b.to_json().unwrap_err().to_string();
        assert!(e.contains("bytes long"), "{e}");
        let e = KeyBundle::parse(&" ".repeat(MAX_BUNDLE_BYTES + 1)).unwrap_err();
        assert!(e.to_string().contains("bytes long"), "{e}");
        // The same id twice, and a row no store holds.
        let e = KeyBundle::new(tenant(), at(0), vec![row("a", 0), row("a", 1)]).unwrap_err();
        assert!(e.to_string().contains("twice"), "{e}");
        let odd = KeyRow {
            kek_version: 0,
            ..row("a", 0)
        };
        KeyBundle::new(tenant(), at(0), vec![odd]).unwrap_err();
    }

    #[test]
    fn neither_the_debug_form_nor_an_error_quotes_a_wrapped_key() {
        let b = bundle();
        let wrapped = URL_SAFE_NO_PAD.encode(&b.keys()[0].wrapped);
        assert!(!format!("{b:?}").contains(&wrapped));
        let mut v = value();
        v["keys"][0]["wrapped"] = json!(format!("{wrapped}="));
        assert!(!refused(&v).contains(&wrapped));
    }
}
