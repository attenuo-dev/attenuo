//! Rows of `key_history` for the tests of SQLite and of Postgres: rows of keys that are no
//! secret, and the values that the schemas of both refuse.

use attenuo_audit::{KeyHistoryEvent, KeyHistoryRow, KEY_SOURCE_FILE};
use attenuo_token::Issuer;

/// The row `n` of an audit key made of the byte `key`.
pub fn row(n: u64, key: u8) -> KeyHistoryRow {
    KeyHistoryRow::new(
        n,
        KeyHistoryEvent::Audit,
        [key; 32],
        KEY_SOURCE_FILE,
        1_796_120_000,
        None,
        false,
    )
    .unwrap()
}

/// The row `n` of an issuer key, with every column set that a writer sets.
pub fn tokens_row(n: u64, key: u8) -> KeyHistoryRow {
    KeyHistoryRow::new(
        n,
        KeyHistoryEvent::TokensDirect,
        [key; 32],
        "vault",
        1_796_120_007,
        Some(3600),
        true,
    )
    .unwrap()
}

/// 32 bytes as the literal of each store's bytes column.
pub fn bytes_sql(postgres: bool, byte: u8, len: usize) -> String {
    let hex = format!("{byte:02x}").repeat(len);
    if postgres {
        format!("'\\x{hex}'::bytea")
    } else {
        format!("x'{hex}'")
    }
}

/// The `kid` of the key made of the byte `key`, as an SQL literal.
pub fn kid_sql(key: u8) -> String {
    format!("'{}'", Issuer::public_key_id([key; 32]))
}

/// The insert of a row the schema takes, with the values of `changes` in place of its own.
pub fn insert_sql(postgres: bool, changes: &[(&str, &str)]) -> String {
    let key = bytes_sql(postgres, 7, 32);
    let kid = kid_sql(7);
    let good: [(&str, &str); 10] = [
        ("tenant", "'acme'"),
        ("n", "1"),
        ("event", "'tokens_direct'"),
        ("kid", &kid),
        ("public_key", &key),
        ("source", "'vault'"),
        ("at", "100"),
        ("longest", "3600"),
        ("first_known", if postgres { "false" } else { "0" }),
        ("epoch", "3"),
    ];
    for (c, _) in changes {
        assert!(good.iter().any(|(g, _)| g == c), "{c}");
    }
    let values: Vec<&str> = good
        .iter()
        .map(|(c, v)| changes.iter().find(|(n, _)| n == c).map_or(*v, |(_, v)| *v))
        .collect();
    format!(
        "INSERT INTO key_history (tenant, n, event, kid, public_key, source, at, longest, \
         first_known, epoch) VALUES ({})",
        values.join(", ")
    )
}

/// Another value of each column, for an update that must be refused.
pub fn other_values(postgres: bool) -> Vec<(&'static str, String)> {
    vec![
        ("tenant", "'zeta'".into()),
        ("n", "2".into()),
        ("event", "'tokens_delegated'".into()),
        ("kid", "'k9'".into()),
        ("public_key", bytes_sql(postgres, 8, 32)),
        ("source", "'file'".into()),
        ("at", "101".into()),
        ("longest", "3601".into()),
        ("first_known", if postgres { "true" } else { "1" }.into()),
        ("epoch", "NULL".into()),
        // A change to the value it has is refused too.
        ("at", "100".into()),
    ]
}

/// Changes of the row that the schema takes, each for a tenant of its own: the widest values of
/// each form. The schema of Postgres holds the `kid` to its key; that of SQLite holds it to its
/// form only, so there the widest one is taken too.
pub fn taken(postgres: bool) -> Vec<Vec<(&'static str, String)>> {
    let text = |c: &'static str, v: String| vec![(c, format!("'{v}'"))];
    let none = |event: &str| {
        vec![
            ("event", format!("'{event}'")),
            ("longest", "NULL".to_owned()),
        ]
    };
    let mut all = vec![
        text("tenant", format!("a{}", "-9".repeat(19) + "z")),
        text("tenant", "default".into()),
        text("tenant", "platform".into()),
        text("event", "tokens_delegated".into()),
        none("audit"),
        none("audit_before"),
        none("audit_dropped"),
        text("source", "file".into()),
        text("source", "a_new_1".to_string() + &"z".repeat(25)),
        vec![("at", "0".into())],
        vec![("at", "253402300799".into())],
        vec![("longest", "1".into())],
        vec![("longest", "253402300799".into())],
        vec![("epoch", "NULL".into())],
        vec![("epoch", "0".into())],
        vec![("epoch", i64::MAX.to_string())],
        [none("audit"), text("source", "file".into())].concat(),
    ];
    if !postgres {
        all.push(text("kid", "aZ09-_".to_string() + &"x".repeat(58)));
    }
    all
}

/// The two events that a key file cannot have, each as the changes of a row that the schema
/// refuses for its source alone.
pub fn refused_of_a_file() -> [[(&'static str, &'static str); 3]; 2] {
    ["'audit_before'", "'audit_dropped'"]
        .map(|event| [("event", event), ("longest", "NULL"), ("source", "'file'")])
}

/// Words that are no event, as SQL literals. A row with one is refused without a `longest` too,
/// so by the list of the events.
pub const UNKNOWN_EVENTS: [&str; 4] = ["''", "'Audit'", "'audit '", "'audit_paused'"];

/// Changes of the row that the schema refuses, each a column and an SQL literal. Every other
/// column keeps a good value, so one check stands behind each.
pub fn refused(postgres: bool) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for name in ["", "Acme", "1a", "a_b"] {
        out.push(("tenant", format!("'{name}'")));
    }
    out.push(("tenant", format!("'{}'", "a".repeat(41))));
    for n in ["0", "-1", "2", "10001"] {
        out.push(("n", n.into()));
    }
    // An event without a `longest`, in a row that has one. See also [`UNKNOWN_EVENTS`].
    out.push(("event", "'audit'".into()));
    for id in ["", "a b", "a/b"] {
        out.push(("kid", format!("'{id}'")));
    }
    out.push(("kid", format!("'{}'", "x".repeat(65))));
    for len in [0, 31, 33] {
        out.push(("public_key", bytes_sql(postgres, 7, len)));
    }
    for source in ["", "Vault", "aws-kms", "a b", "v\u{f6}lt"] {
        out.push(("source", format!("'{source}'")));
    }
    out.push(("source", format!("'{}'", "x".repeat(33))));
    for (column, value) in [
        ("at", "-1"),
        ("at", "253402300800"),
        ("longest", "0"),
        ("longest", "253402300800"),
        ("longest", "NULL"),
        ("epoch", "-1"),
    ] {
        out.push((column, value.into()));
    }
    for column in [
        "tenant",
        "n",
        "event",
        "kid",
        "public_key",
        "source",
        "at",
        "first_known",
    ] {
        out.push((column, "NULL".into()));
    }
    out
}

/// The SQL that `docs/design/server.md` gives to shorten a full history on one of the stores,
/// from the line that names it to the end of the block.
pub fn repair_of(design: &str, postgres: bool) -> String {
    let store = if postgres { "Postgres" } else { "SQLite" };
    let start = format!("-- Shorten a full key history, {store}.");
    let from = design.find(&start).expect("the design has the repair");
    let block = design[from..].split_once("```").expect("the block ends").0;
    block.to_owned()
}
