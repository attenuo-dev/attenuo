//! A digest of a table's rows that does not depend on the backend (ADR-0037 section 12, step
//! 5), for `attenuo store import`: the SQLite source and the Postgres copy are read in the
//! same order, and each value is hashed with a tag for its type, so a row that holds the same
//! values on both sides hashes the same, and anything else (a value changed, a row missing or
//! added, a `NULL` where text was, a row out of order) does not.
//!
//! `TableDigest` of `compact.rs` is not reused: it hashes SQLite's rowids and storage types,
//! which Postgres does not have.
//!
//! The encoding, in this order: the text `attenuo-store-digest-v1` and the table's name, each
//! as its length (8 bytes, big-endian) then its bytes; then per row the byte `R` and the
//! number of values (4 bytes, big-endian); then per value one tag byte and its bytes: `N` for
//! `NULL`; `I` and the 8 bytes, big-endian, of an integer; `T` for text and `B` for bytes, each
//! followed by the length (8 bytes, big-endian) and the bytes. A boolean is the integer 0 or 1
//! (SQLite has no boolean type). The digest is the SHA-256 of all of it, in lower-case hex.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// One value of a row, as both backends can hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// `NULL`.
    Null,
    /// A 64-bit integer (a boolean as 0 or 1).
    Int(i64),
    /// UTF-8 text.
    Text(String),
    /// Bytes (`BLOB`, `bytea`).
    Blob(Vec<u8>),
}

impl Value {
    /// The bytes the value holds, for the import's memory bound: 8 for an integer.
    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::Int(_) => 8,
            Self::Text(t) => t.len(),
            Self::Blob(b) => b.len(),
        }
    }
}

/// The rows of one table and their digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableDigest {
    /// The table.
    pub table: String,
    /// How many rows were hashed.
    pub rows: u64,
    /// Lower-case hex SHA-256 of the rows (see the module docs).
    pub sha256: String,
}

/// Hashes the rows of one table, one at a time.
pub(crate) struct Digester {
    table: String,
    hash: Sha256,
    rows: u64,
}

fn put(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

impl Digester {
    pub(crate) fn new(table: &str) -> Self {
        let mut hash = Sha256::new();
        put(&mut hash, b"attenuo-store-digest-v1");
        put(&mut hash, table.as_bytes());
        Self {
            table: table.to_owned(),
            hash,
            rows: 0,
        }
    }

    /// Hash one row.
    pub(crate) fn row(&mut self, values: &[Value]) {
        let h = &mut self.hash;
        h.update(b"R");
        h.update(
            u32::try_from(values.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for v in values {
            match v {
                Value::Null => h.update(b"N"),
                Value::Int(i) => {
                    h.update(b"I");
                    h.update(i.to_be_bytes());
                }
                Value::Text(t) => {
                    h.update(b"T");
                    put(h, t.as_bytes());
                }
                Value::Blob(b) => {
                    h.update(b"B");
                    put(h, b);
                }
            }
        }
        self.rows += 1;
    }

    pub(crate) fn finish(self) -> TableDigest {
        TableDigest {
            table: self.table,
            rows: self.rows,
            sha256: hex::encode(self.hash.finalize()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(table: &str, rows: &[Vec<Value>]) -> String {
        let mut d = Digester::new(table);
        for r in rows {
            d.row(r);
        }
        d.finish().sha256
    }

    /// The type tag, the order of rows, the split between values and the table name all
    /// change the digest.
    #[test]
    fn what_changes_the_digest() {
        let base = vec![vec![Value::Int(1), Value::Text("ab".into())]];
        let d = digest("t", &base);
        assert_eq!(d, digest("t", &base));
        assert_ne!(d, digest("u", &base));
        assert_ne!(
            d,
            digest("t", &[vec![Value::Int(1), Value::Blob(b"ab".to_vec())]])
        );
        assert_ne!(
            d,
            digest("t", &[vec![Value::Int(1), Value::Text("a".into())]])
        );
        assert_ne!(
            digest(
                "t",
                &[vec![Value::Text("a".into()), Value::Text("b".into())]]
            ),
            digest(
                "t",
                &[vec![Value::Text("ab".into()), Value::Text(String::new())]]
            )
        );
        assert_ne!(
            digest("t", &[vec![Value::Null]]),
            digest("t", &[vec![Value::Text(String::new())]])
        );
        let two = vec![vec![Value::Int(1)], vec![Value::Int(2)]];
        let swapped = vec![vec![Value::Int(2)], vec![Value::Int(1)]];
        assert_ne!(digest("t", &two), digest("t", &swapped));
        assert_ne!(
            digest("t", &two),
            digest("t", &[vec![Value::Int(1), Value::Int(2)]])
        );
        assert_ne!(digest("t", &[]), digest("t", &[vec![]]));
    }
}
