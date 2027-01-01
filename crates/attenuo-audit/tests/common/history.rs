//! Rows of `key_history` for the tests of SQLite and of Postgres: rows of keys that are no
//! secret, and the values that the schemas of both refuse.

use attenuo_audit::{KeyHistoryEvent, KeyHistoryRow, KEY_SOURCE_FILE};
use attenuo_core::TenantId;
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

/// `docs/design/server.md`, whose section "Repairing the key history" the tests run.
pub fn design() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/design/server.md");
    std::fs::read_to_string(path).unwrap()
}

/// The scripts of that section. Each stands there for both stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repair {
    Shorten,
    FromBackup,
    OneRow,
}

impl Repair {
    pub const ALL: [Self; 3] = [Self::Shorten, Self::FromBackup, Self::OneRow];

    /// The script as it stands in the design, from the line that names it to the end of its
    /// block, for `tenant`: the only thing in it that is changed, in the one place it stands in.
    pub fn script(self, postgres: bool, tenant: &str) -> String {
        let title = match self {
            Self::Shorten => "Shorten a full key history",
            Self::FromBackup => "Take a key history from a backup",
            Self::OneRow => "Take one row out of a key history or correct it",
        };
        let store = if postgres { "Postgres" } else { "SQLite" };
        let start = format!("-- {title}, {store}.");
        let design = design();
        assert_eq!(design.matches(&start).count(), 1, "{start}");
        let from = design.find(&start).unwrap();
        let script = design[from..].split_once("```").expect("the block ends").0;
        assert_eq!(script.matches("acme").count(), 1, "{script}");
        script.replace("'acme'", &format!("'{tenant}'"))
    }
}

/// The script of [`Repair::OneRow`] changed as the text beside it says, so that it corrects the
/// row: without its `DELETE FROM key_history_kept`, and with the `UPDATE` that is a comment.
pub fn correcting(script: &str) -> String {
    let lines: Vec<&str> = script
        .lines()
        .filter(|l| !l.starts_with("DELETE FROM key_history_kept"))
        .map(|l| match l.strip_prefix("-- ") {
            Some(update) if update.starts_with("UPDATE") => update,
            _ => l,
        })
        .collect();
    assert_eq!(lines.len(), script.lines().count() - 1);
    assert_ne!(lines[..], script.lines().collect::<Vec<_>>()[1..]);
    lines.join("\n") + "\n"
}

/// The line of the section that runs `psql` and holds `text`.
pub fn psql_line(text: &str) -> String {
    let design = design();
    let lines: Vec<&str> = design
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("PGOPTIONS=") && l.contains(text))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
    lines[0].to_owned()
}

/// The statements of a script, one by one, each with the comments above it. A line that ends
/// with `;` ends one, but for those within a trigger or a block; a line of `psql` is one.
pub fn statements(script: &str) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut within = false;
    for line in script.lines() {
        let comment = line.starts_with("--");
        within |= line.starts_with("CREATE TRIGGER") || line.starts_with("DO ");
        let last = all.last_mut().unwrap();
        last.push_str(line);
        last.push('\n');
        within &= !line.starts_with("END");
        if !comment && !within && (line.ends_with(';') || line.starts_with('\\')) {
            all.push(String::new());
        }
    }
    assert_eq!(
        all.pop().as_deref(),
        Some(""),
        "the script ends a statement"
    );
    all
}

/// The tenant `name`, also one of the two that no configuration may name.
pub fn tenant_id(name: &str) -> TenantId {
    match name {
        "default" => TenantId::default_tenant(),
        "platform" => TenantId::platform(),
        _ => TenantId::parse(name).unwrap(),
    }
}

/// A row of the table as a test reads it: the tenant, the number, and every other column as one
/// text.
pub type Stored = (String, u64, String);

/// `rows` after a repair of `tenant` that keeps those of its rows for which `keep` holds, by
/// their numbers: they are numbered from 1 again and no other column of them changes, and the
/// rows of every other tenant are as they were.
pub fn repaired(rows: &[Stored], tenant: &str, keep: impl Fn(u64) -> bool) -> Vec<Stored> {
    let mut next = 0;
    rows.iter()
        .filter(|(t, n, _)| t != tenant || keep(*n))
        .map(|(t, n, rest)| {
            if t != tenant {
                return (t.clone(), *n, rest.clone());
            }
            next += 1;
            (t.clone(), next, rest.clone())
        })
        .collect()
}

/// The rows of each tenant and its highest number, as a repair prints them.
pub fn printed(rows: &[Stored]) -> std::collections::BTreeSet<String> {
    let mut all = std::collections::BTreeMap::<&str, (usize, u64)>::new();
    for (tenant, n, _) in rows {
        let of = all.entry(tenant).or_default();
        *of = (of.0 + 1, of.1.max(*n));
    }
    all.iter()
        .map(|(t, (count, highest))| format!("{t}|{count}|{highest}"))
        .collect()
}

/// The insert of the rows `numbers` of `tenant`. The time of every second row is before that of
/// the row in front of it, as after a clock was set back: the order is that of the numbers. All
/// are rows of the audit key 1 but those of [`OLD_ROWS`].
pub fn history_sql(postgres: bool, tenant: &str, numbers: impl Iterator<Item = u64>) -> String {
    use std::fmt::Write as _;
    let mut kids = std::collections::BTreeMap::new();
    let numbers: Vec<u64> = numbers.collect();
    let mut sql = String::new();
    for part in numbers.chunks(500) {
        sql.push_str("INSERT INTO key_history VALUES ");
        for (i, n) in part.iter().enumerate() {
            let old = OLD_ROWS.iter().find(|r| r.0 == *n);
            let (event, key) = old.map_or(("audit", 1), |r| (r.1, r.2));
            let longest = if event.starts_with("tokens") {
                "900"
            } else {
                "NULL"
            };
            let first = match (postgres, *n == 1) {
                (true, first) => first.to_string(),
                (false, first) => u8::from(first).to_string(),
            };
            let kid = kids.entry(key).or_insert_with(|| kid_sql(key));
            let key = bytes_sql(postgres, key, 32);
            let at = n ^ 1;
            let comma = if i == 0 { "" } else { ", " };
            write!(
                sql,
                "{comma}('{tenant}', {n}, '{event}', {kid}, {key}, 'vault', {at}, {longest}, \
                 {first}, 3)"
            )
            .unwrap();
        }
        sql.push_str("; ");
    }
    sql
}

/// The rows of a long history that are not of the audit key 1: the number, the event, the key and
/// whether a history that is shortened needs the row when it is older than the newest 1,000. The
/// keys 20 to 24 and 26 are named by [`log_names_sql`], the key 25 is not.
const OLD_ROWS: [(u64, &str, u8, bool); 17] = [
    (100, "audit", 20, false),
    (150, "audit_before", 20, true),
    (200, "audit", 20, true),
    (249, "audit_dropped", 20, false),
    (250, "audit_dropped", 20, true),
    (301, "audit", 21, true),
    (302, "audit", 22, true),
    (303, "audit", 23, true),
    (304, "audit", 24, true),
    (400, "audit", 25, false),
    (401, "audit_dropped", 25, false),
    (500, "tokens_direct", 40, false),
    (510, "tokens_direct", 41, true),
    (511, "tokens_delegated", 41, false),
    (600, "tokens_delegated", 41, true),
    // The last row of this one is among the newest of 10,000.
    (700, "audit", 26, false),
    (9_500, "audit", 26, true),
];

/// Whether a history of the numbers 1 to `rows` keeps the row `n` when it is shortened.
pub fn kept(rows: u64, n: u64) -> bool {
    n + 1_000 > rows || OLD_ROWS.iter().any(|r| r.0 == n && r.3)
}

/// Checkpoints and prune anchors that name keys, one key in each table and one in the chain of
/// another tenant, which may have no key of its own. The guards of the tables must be off.
pub fn log_names_sql() -> String {
    let of = |tenant: &str, seq: u64, key: u8, anchor: bool| {
        let kid = kid_sql(key).replace('\'', "");
        let table = match (tenant.is_empty(), anchor) {
            (true, false) => "checkpoints",
            (true, true) => "audit_anchors",
            (false, false) => "tenant_checkpoints",
            (false, true) => "tenant_audit_anchors",
        };
        let hash = "0".repeat(64);
        let mut columns = vec![
            ("at", "2026-12-25T00:00:00Z".to_owned()),
            ("kid", kid),
            ("signature", "s".into()),
        ];
        if !tenant.is_empty() {
            columns.push(("tenant", tenant.into()));
        }
        if anchor {
            columns.extend([
                ("through_seq", seq.to_string()),
                ("through_hash", hash.clone()),
                ("prune_seq", (seq + 1).to_string()),
                ("prune_entry_hash", hash),
                ("state", "done".into()),
            ]);
        } else {
            columns.extend([("seq", seq.to_string()), ("head_hash", hash)]);
        }
        let names: Vec<&str> = columns.iter().map(|(c, _)| *c).collect();
        let values: Vec<String> = columns.iter().map(|(_, v)| format!("'{v}'")).collect();
        format!(
            "INSERT INTO {table} ({}) VALUES ({}); ",
            names.join(", "),
            values.join(", ")
        )
    };
    [
        of("acme", 5, 20, false),
        of("acme", 3, 21, true),
        of("", 5, 22, false),
        of("", 3, 23, true),
        of("zeta", 5, 24, false),
        of("", 6, 26, false),
    ]
    .concat()
}
