//! The digests of a tenant's files.
//!
//! In memory each file has its SHA-256 ([`FileDigests`]): a load, a reload and a build compare
//! files by it. Everything that leaves the process takes [`Shown`] instead: the answers of the
//! admin API, the digests of the cluster ([`crate::cluster_status`]) in memory, on disk and in
//! the store, the arguments of the audit records, and the confirmation of a retired name. There
//! a file that holds a secret has the HMAC-SHA256 of [`TenantFileKey::shown`] under the store's
//! key, and any other file its SHA-256. The one digest of all of a tenant's files is made over
//! what is shown, so it says no more than that does.
//!
//! Which files hold a secret is said by the list of the path fields
//! ([`crate::tenancy::spec`]), one entry at a time. No type here prints a SHA-256 in its
//! `Debug`.

use attenuo_audit::TenantFileKey;
use attenuo_core::TenantId;
use serde_json::{json, Value};
use sha2::Digest as _;

/// The SHA-256 of a file's content. Its `Debug` shows nothing of it, and it has no other form
/// as text: what is shown of a file is [`FileDigests::shown`].
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ContentSha256([u8; 32]);

impl ContentSha256 {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self(sha2::Sha256::digest(bytes).into())
    }

    /// The bytes, to compare or to hash further in this process only.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for ContentSha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContentSha256(..)")
    }
}

/// One file a tenant's digest covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDigest {
    /// Its name, as `tenant.toml` writes it ([`crate::tenancy::paths::name_of`]).
    pub(crate) name: String,
    pub(crate) sha256: ContentSha256,
    /// Whether a field that names it says it holds a secret.
    pub(crate) secret: bool,
}

impl FileDigest {
    /// Its SHA-256 in hex, which may be shown: `None` for a file that holds a secret.
    pub(crate) fn shown_sha256(&self) -> Option<String> {
        (!self.secret).then(|| hex::encode(self.sha256.0))
    }
}

/// The files a tenant's digest covers, `tenant.toml` first, then by name, each once. Two are
/// the same when the names, the contents and which of them hold a secret are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDigests(Vec<FileDigest>);

impl FileDigests {
    pub(crate) fn new(files: Vec<FileDigest>) -> Self {
        Self(files)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &FileDigest> {
        self.0.iter()
    }

    /// The file `name`.
    pub(crate) fn get(&self, name: &str) -> Option<&FileDigest> {
        self.0.iter().find(|f| f.name == name)
    }

    /// Whether every file but `name` is the same in both.
    pub(crate) fn same_but(&self, other: &Self, name: &str) -> bool {
        let rest = |files: &'_ Self| -> Vec<FileDigest> {
            files.iter().filter(|f| f.name != name).cloned().collect()
        };
        rest(self) == rest(other)
    }

    /// What is shown of these files, those of `tenant`, on the store whose key is `key`.
    pub(crate) fn shown(&self, key: &TenantFileKey, tenant: &TenantId) -> Shown {
        let files = self
            .iter()
            .map(|f| ShownFile {
                name: f.name.clone(),
                value: f.shown_sha256().map_or_else(
                    || ShownValue::Secret(key.shown(tenant, &f.name, &f.sha256.0)),
                    ShownValue::Sha256,
                ),
            })
            .collect();
        Shown { files }
    }
}

/// What is shown of a tenant's files ([module docs](self)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    files: Vec<ShownFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShownFile {
    name: String,
    value: ShownValue,
}

/// The value of one file, in lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShownValue {
    /// Its SHA-256.
    Sha256(String),
    /// Of a file that holds a secret: the HMAC-SHA256 under the store's key.
    Secret(String),
}

impl Shown {
    /// The digest of the tenant's files: the SHA-256 (hex) of `attenuo-tenant-v2`, then a line
    /// `<length of name>:<name> <kind> <value>` per file in their order, the kind `sha256` or
    /// `hmac-sha256`. The length makes a name that holds a space or a line break unambiguous.
    pub(crate) fn digest(&self) -> String {
        let mut h = sha2::Sha256::new();
        h.update(b"attenuo-tenant-v2\n");
        for f in &self.files {
            let (kind, value) = match &f.value {
                ShownValue::Sha256(v) => ("sha256", v),
                ShownValue::Secret(v) => ("hmac-sha256", v),
            };
            h.update(format!("{}:{} {kind} {value}\n", f.name.len(), f.name).as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// The files as `GET /admin/tenants` lists them: `{name, sha256}`, and `{name, secret:
    /// true, hmac_sha256}` for a file that holds a secret.
    pub(crate) fn files_json(&self) -> Vec<Value> {
        self.files
            .iter()
            .map(|f| match &f.value {
                ShownValue::Sha256(v) => json!({ "name": f.name, "sha256": v }),
                ShownValue::Secret(v) => {
                    json!({ "name": f.name, "secret": true, "hmac_sha256": v })
                }
            })
            .collect()
    }
}
