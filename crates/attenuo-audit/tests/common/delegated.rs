//! Rows of `delegated_keys` for the tests of SQLite and of Postgres: rows of real
//! certificates, made at run time, and the values that the schemas of both refuse.

use attenuo_audit::DelegatedKeyRow;
use attenuo_core::TenantId;
use attenuo_token::{DelegatedKey, Issuer};
use time::{Duration, OffsetDateTime};

/// The row of a new key that `issuer` certifies for `tenant`: it signs for an hour from `from`
/// on and verifies for two hours.
pub fn row(issuer: &Issuer, tenant: &TenantId, from: OffsetDateTime) -> DelegatedKeyRow {
    let certificate = issuer
        .certify(
            &DelegatedKey::generate().unwrap(),
            tenant.as_str(),
            "node-a",
            from,
            from + Duration::hours(1),
            from + Duration::hours(2),
        )
        .unwrap();
    DelegatedKeyRow::new(tenant, &certificate, None, from).unwrap()
}

/// A row the schema takes, as SQL literals. Its certificate is any JSON object: that it is a
/// certificate is checked by the store and not by the schema.
const GOOD: [(&str, &str); 11] = [
    ("tenant", "'acme'"),
    ("kid", "'k1'"),
    ("node", "'node-a'"),
    ("epoch", "3"),
    ("certified_by", "'authority'"),
    ("not_before", "100"),
    ("not_after", "200"),
    ("verify_until", "300"),
    ("certificate", "'{}'"),
    ("created_at", "'2026-12-10T00:00:00Z'"),
    ("withdrawn_at", "NULL"),
];

/// The insert of the row [`GOOD`] with the values of `changes` in place of its own.
pub fn insert_sql(changes: &[(&str, &str)]) -> String {
    let columns: Vec<&str> = GOOD.iter().map(|(c, _)| *c).collect();
    let values: Vec<&str> = GOOD
        .iter()
        .map(|(c, v)| changes.iter().find(|(n, _)| n == c).map_or(*v, |(_, v)| *v))
        .collect();
    for (c, _) in changes {
        assert!(columns.contains(c), "{c}");
    }
    format!(
        "INSERT INTO delegated_keys ({}) VALUES ({})",
        columns.join(", "),
        values.join(", ")
    )
}

/// Another value of each column but `withdrawn_at`, for an update that must be refused.
pub const OTHER_VALUES: [(&str, &str); 10] = [
    ("tenant", "'zeta'"),
    ("kid", "'k9'"),
    ("node", "'node-b'"),
    ("epoch", "NULL"),
    ("certified_by", "'other'"),
    ("not_before", "99"),
    ("not_after", "201"),
    ("verify_until", "301"),
    ("certificate", "'{\"a\":1}'"),
    ("created_at", "'2026-12-10T00:00:01Z'"),
];

/// Changes of the row that the schema takes: the widest values of each form.
pub fn taken() -> Vec<Vec<(&'static str, String)>> {
    let wide = |c: &'static str, v: String| vec![(c, format!("'{v}'"))];
    vec![
        wide("tenant", format!("a{}", "-9".repeat(19) + "z")),
        wide("tenant", "default".into()),
        wide("kid", "aZ09-_".to_string() + &"x".repeat(58)),
        wide("node", "n".repeat(64) + "/" + &"f".repeat(32)),
        wide("node", "!~".into()),
        wide("certified_by", "x".repeat(64)),
        wide(
            "certificate",
            format!("{{\"a\":\"{}\"}}", "x".repeat(4096 - 8)),
        ),
        wide("created_at", "2026-12-10T23:59:59.123456789Z".into()),
        wide("withdrawn_at", "2026-12-10T00:00:00+15:59".into()),
        wide("withdrawn_at", "2026-12-10T00:00:00.123456789-15:59".into()),
        vec![("epoch", "NULL".into())],
        vec![("epoch", i64::MAX.to_string())],
        vec![("not_before", "0".into())],
        vec![("verify_until", "200".into())],
        vec![("verify_until", "253402300799".into())],
    ]
}

/// Changes of the row that the schema refuses, each a column and an SQL literal. Every other
/// column keeps a good value, so one check stands behind each.
pub fn refused() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for name in ["", "Acme", "1a", "a_b", "platform"] {
        out.push(("tenant", format!("'{name}'")));
    }
    out.push(("tenant", format!("'{}'", "a".repeat(41))));
    for column in ["kid", "certified_by"] {
        for id in ["", "a b", "a/b"] {
            out.push((column, format!("'{id}'")));
        }
        out.push((column, format!("'{}'", "x".repeat(65))));
    }
    for node in ["", "node a", "n\u{f6}de"] {
        out.push(("node", format!("'{node}'")));
    }
    out.push(("node", format!("'{}'", "n".repeat(98))));
    out.push(("epoch", "-1".into()));
    out.push(("not_before", "-1".into()));
    out.push(("not_after", "100".into()));
    out.push(("verify_until", "199".into()));
    out.push(("verify_until", "253402300800".into()));
    for text in ["", "x", "[]", "1", "null", "{\"a\":1"] {
        out.push(("certificate", format!("'{text}'")));
    }
    out.push((
        "certificate",
        format!("'{{\"a\":\"{}\"}}'", "x".repeat(4096 - 7)),
    ));
    // In bytes, not in characters.
    out.push((
        "certificate",
        format!("'{{\"a\":\"{}\"}}'", "\u{f6}".repeat(2100)),
    ));
    for column in ["created_at", "withdrawn_at"] {
        for at in [
            "",
            "yesterday",
            "2026-12-10",
            "2026-12-10T00:00:00",
            "2026-12-10T24:00:00Z",
            "2026-02-30T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2026-12-10T00:00:00+99:99",
            "2026-12-10T00:00:00.1234567890Z",
            "2026-12-10T00:00:00.1234567890+00:00",
            "2026-12-10 00:00:00Z",
            "2026-12-10T00:60:00Z",
            "2026-12-10T00:00:00.1x2Z",
            "2026-12-10T00:00:00.1x2+01:00",
            "2026-12-10T00:00:00+16:00",
            "2026-12-10T00:00:00.5+16:00",
        ] {
            out.push((column, format!("'{at}'")));
        }
    }
    for (column, _) in GOOD {
        if !["epoch", "withdrawn_at"].contains(&column) {
            out.push((column, "NULL".into()));
        }
    }
    out
}
