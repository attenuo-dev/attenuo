//! `store enable-tenancy` from its command line on: the flags parsed as the shipped command
//! parses them, then the command's own function, which `store_cmd` keeps shut in this release.
//! On a SQLite file, and with the `postgres` feature and `ATTENUO_TEST_POSTGRES_URL` on a
//! schema.

use std::path::{Path, PathBuf};

use attenuo_audit::{AuditSink as _, SqliteAudit};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, ToolCall,
};
use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command, StoreCmd};

const NOW: OffsetDateTime = time::macros::datetime!(2026-12-01 10:00 UTC);

fn args(argv: &[&str]) -> EnableTenancyArgs {
    let cli = Cli::try_parse_from(["attenuo", "store", "enable-tenancy"].iter().chain(argv))
        .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Command::Store(StoreCmd::EnableTenancy(args)) = cli.command else {
        panic!("another command");
    };
    args
}

fn record(i: usize) -> DecisionRecord {
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let chain = DelegationChain::root(
        user,
        AgentId::new("agent:coder"),
        CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
        NOW,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "create_issue", json!({"title": i.to_string()}));
    DecisionRecord::new(NOW, Decision::Allow, "policy_allow", &chain, &call, vec![])
}

/// A stopped server's file with `n` records.
fn file(dir: &Path, n: usize) -> PathBuf {
    let path = dir.join("audit.sqlite");
    let log = SqliteAudit::open(&path).unwrap();
    for i in 0..n {
        log.append(record(i)).unwrap();
    }
    path
}

fn on(db: &Path, more: &[&str]) -> EnableTenancyArgs {
    let mut argv = vec!["--db", db.to_str().unwrap(), "--operator", "ops"];
    argv.extend(more);
    args(&argv)
}

/// A real run.
const REAL: &[&str] = &["--acknowledge-no-way-back"];
const DRY: &[&str] = &["--dry-run"];

fn text(a: &Answer) -> String {
    a.lines.join("\n")
}

#[track_caller]
fn refusal(a: &Answer, code: &str) {
    assert_eq!(a.outcome, Outcome::No, "{a:?}");
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["refused"]["code"], code, "{a:?}");
    assert!(a.json["refused"]["detail"].is_string());
    let t = text(a);
    assert!(
        t.starts_with(&format!("store enable-tenancy refused ({code}): ")),
        "{t}"
    );
    assert!(t.contains("nothing was written to"), "{t}");
}

/// The members of `v`, sorted: the shape `docs/reference/cli.md` gives.
fn members(v: &Value) -> Vec<&str> {
    let mut m: Vec<&str> = v
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {v}"))
        .keys()
        .map(String::as_str)
        .collect();
    m.sort_unstable();
    m
}

#[track_caller]
fn report_shape(v: &Value, marked: bool) {
    assert_eq!(
        members(v),
        [
            "checks_passed",
            "dry_run",
            "marker",
            "next_steps",
            "ok",
            "records",
            "state",
            "store",
            "written"
        ]
    );
    assert_eq!(v["ok"], true);
    if !marked {
        assert!(v["marker"].is_null() && v["records"].is_null(), "{v}");
        return;
    }
    assert_eq!(
        members(&v["marker"]),
        [
            "at",
            "default_head_seq",
            "digests_in_force",
            "min_reader_version",
            "min_reader_version_before",
            "operator",
            "sha256"
        ]
    );
    assert_eq!(members(&v["records"]), ["default", "platform"]);
    assert_eq!(members(&v["records"]["default"]), ["id", "written"]);
    assert_eq!(members(&v["records"]["platform"]), ["id", "kid", "written"]);
}

/// A dry run, a real run and a second run on a file: each report's status, shape and values,
/// and the file's bytes, which only the real run changes.
#[test]
fn a_file_is_checked_marked_once_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let db = file(dir.path(), 3);
    let before = std::fs::read(&db).unwrap();

    let dry = answer(&on(&db, DRY), NOW).unwrap();
    assert_eq!(dry.outcome, Outcome::Ok);
    assert_eq!(
        std::fs::read(&db).unwrap(),
        before,
        "a dry run writes nothing"
    );
    report_shape(&dry.json, false);
    assert_eq!(dry.json["dry_run"], true);
    assert_eq!(dry.json["written"], false);
    assert_eq!(dry.json["state"], "not_enabled");
    assert_eq!(
        dry.json["store"],
        json!({"kind": "sqlite", "path": db.to_str().unwrap()})
    );
    let every_check = json!([
        "network_filesystem",
        "in_use",
        "schema_not_current",
        "latched",
        "tenant_rows",
        "chain_broken"
    ]);
    assert_eq!(dry.json["checks_passed"], every_check);
    let t = text(&dry);
    assert!(
        t.starts_with("dry run: every check passed; nothing was written"),
        "{t}"
    );
    assert!(
        t.contains("its audit log verifies by hash from the last prune on"),
        "{t}"
    );
    assert!(t.contains("--acknowledge-no-way-back"), "{t}");

    let real = answer(&on(&db, REAL), NOW).unwrap();
    assert_eq!(real.outcome, Outcome::Ok);
    report_shape(&real.json, true);
    assert_eq!(real.json["dry_run"], false);
    assert_eq!(real.json["written"], true);
    assert_eq!(real.json["state"], "pending");
    assert_eq!(real.json["checks_passed"], every_check);
    let marker = &real.json["marker"];
    assert_eq!(marker["operator"], "ops");
    assert_eq!(marker["at"], "2026-12-01T10:00:00Z");
    assert_eq!(marker["min_reader_version_before"], 1);
    assert_eq!(marker["min_reader_version"], 2);
    assert_eq!(marker["default_head_seq"], 3);
    assert!(marker["digests_in_force"].is_null());
    let records = &real.json["records"];
    assert_eq!(records["platform"]["written"], false);
    assert_eq!(records["default"]["written"], false);
    assert!(records["platform"]["kid"].is_null());
    let t = text(&real);
    for part in [
        "is marked for tenancy (state pending)",
        records["platform"]["id"].as_str().unwrap(),
        records["default"]["id"].as_str().unwrap(),
        marker["sha256"].as_str().unwrap(),
        "[tenancy] enabled = true",
        "back up the platform key",
        "the only way back",
    ] {
        assert!(t.contains(part), "{part}: {t}");
    }

    // What the report says is what the file holds.
    attenuo_audit::read_as_tenancy_build_for_tests(db.to_str().unwrap());
    let log = SqliteAudit::open(&db).unwrap();
    let TenancyState::Pending(p) = attenuo_audit::AuditTenancy::tenancy_state(&log).unwrap() else {
        panic!("not pending");
    };
    assert_eq!(marker["sha256"], p.marker_digest);
    assert_eq!(
        records["platform"]["id"],
        p.marker.platform_record_id.to_string()
    );
    assert_eq!(
        records["default"]["id"],
        p.marker.default_record_id.to_string()
    );
    drop(log);

    // Again: the same marker, nothing written, the checks a marked store is held to.
    let marked = std::fs::read(&db).unwrap();
    for more in [REAL, DRY] {
        let again = answer(&on(&db, more), NOW).unwrap();
        assert_eq!(again.outcome, Outcome::Ok);
        report_shape(&again.json, true);
        assert_eq!(again.json["written"], false);
        assert_eq!(again.json["state"], "pending");
        assert_eq!(again.json["marker"], *marker);
        assert_eq!(again.json["records"], *records);
        assert_eq!(
            again.json["checks_passed"],
            json!(["network_filesystem", "in_use", "schema_not_current"])
        );
        assert_eq!(again.json["dry_run"], more == DRY);
        let t = text(&again);
        assert!(t.contains("was marked for tenancy already"), "{t}");
        assert!(t.contains("nothing was written"), "{t}");
    }
    assert_eq!(std::fs::read(&db).unwrap(), marked);
}

/// A real run says it knows there is no way back, or is refused before the store is opened:
/// the store here does not exist.
#[test]
fn a_real_run_needs_its_acknowledgement() {
    let a = answer(&on(Path::new("/nonexistent/audit.sqlite"), &[]), NOW).unwrap();
    refusal(&a, "not_acknowledged");
    assert!(text(&a).contains("--acknowledge-no-way-back"));
    let dir = tempfile::tempdir().unwrap();
    let db = file(dir.path(), 1);
    let before = std::fs::read(&db).unwrap();
    refusal(&answer(&on(&db, &[]), NOW).unwrap(), "not_acknowledged");
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

/// Each refusal of the checks on a file: exit status 2, its code, and the file as it was.
#[test]
fn a_file_the_checks_refuse_is_left_as_it_was() {
    let raw = |db: &Path, sql: &str| {
        rusqlite::Connection::open(db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    let cases: [(&str, &str); 5] = [
        ("schema_not_current", "PRAGMA user_version = 3"),
        (
            "latched",
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{}')",
        ),
        (
            "tenant_rows",
            "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash) \
             VALUES ('acme', 2, 1, printf('%064d', 0))",
        ),
        (
            "chain_broken",
            "UPDATE audit SET prev_hash = entry_hash WHERE seq = 2",
        ),
        (
            "tenancy_marker_mismatch",
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'x')",
        ),
    ];
    for (code, sql) in cases {
        let dir = tempfile::tempdir().unwrap();
        let db = file(dir.path(), 3);
        raw(&db, sql);
        let before = std::fs::read(&db).unwrap();
        for more in [DRY, REAL] {
            refusal(&answer(&on(&db, more), NOW).unwrap(), code);
        }
        assert_eq!(std::fs::read(&db).unwrap(), before, "{code}");
    }
    let dir = tempfile::tempdir().unwrap();
    let db = file(dir.path(), 1);
    let held = attenuo_audit::WriterFence::acquire(&db).unwrap();
    for more in [DRY, REAL] {
        refusal(&answer(&on(&db, more), NOW).unwrap(), "in_use");
    }
    drop(held);
    let mut bad = on(&db, REAL);
    bad.operator = "Not Allowed".into();
    refusal(&answer(&bad, NOW).unwrap(), "operator_invalid");
}

/// Any other error is exit status 1 and names the store: no such file, a directory, a file
/// that is no database.
#[test]
fn another_error_names_the_store_and_is_no_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let text_file = dir.path().join("notes.txt");
    std::fs::write(
        &text_file,
        "not a database, only some text of a file\n".repeat(200),
    )
    .unwrap();
    for path in [
        dir.path().join("missing.sqlite"),
        dir.path().into(),
        text_file,
    ] {
        let e = answer(&on(&path, REAL), NOW).unwrap_err();
        let t = format!("{e:#}");
        assert!(t.starts_with("turning tenancy on for "), "{t}");
        assert!(t.contains(path.to_str().unwrap()), "{t}");
    }
}

fn sqlite() -> AnyStore {
    AnyStore::Sqlite("audit.sqlite".into())
}

/// Every status the step can end in is the command's: 2, 4 and 1.
#[test]
fn each_error_of_the_step_has_its_exit_status() {
    let refused = EnableCommandError::Refused {
        code: "session_moved",
        detail: "connect directly, or through a pooler in session mode".into(),
    };
    let a = failed(&sqlite(), refused).unwrap();
    refusal(&a, "session_moved");
    assert!(text(&a).contains("a pooler in session mode"));

    let e = EnableCommandError::NotConfirmed("the answer was lost".into());
    let a = failed(&sqlite(), e).unwrap();
    assert_eq!(a.outcome, Outcome::Exit(4));
    assert_eq!(members(&a.json), ["not_confirmed", "ok"]);
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["not_confirmed"], "the answer was lost");
    let t = text(&a);
    assert!(t.contains("run this command again"), "{t}");

    let e = EnableCommandError::Failed(AuditError::Poisoned);
    assert!(failed(&sqlite(), e).is_err());
}

/// Text of the store is escaped and cut wherever it is printed: a refusal's detail, a commit
/// not confirmed, another error, the file's name and a stored key id.
#[test]
fn text_of_the_store_is_printed_escaped_and_cut() {
    let hostile = format!("x\u{1b}[2K\u{7}\u{202e}y{}", "é".repeat(5000));
    let raw = ['\u{1b}', '\u{7}', '\u{202e}'];
    let check = |t: &str| {
        assert!(!t.contains(raw), "{t:?}");
        assert!(t.chars().count() < 2500, "{} characters", t.chars().count());
        assert!(t.contains("x\\u{1b}[2K"), "{t}");
    };
    let refused = EnableCommandError::Refused {
        code: "in_use",
        detail: hostile.clone(),
    };
    let a = failed(&sqlite(), refused).unwrap();
    check(&text(&a));
    check(a.json["refused"]["detail"].as_str().unwrap());
    let a = failed(&sqlite(), EnableCommandError::NotConfirmed(hostile.clone())).unwrap();
    check(&text(&a));
    check(a.json["not_confirmed"].as_str().unwrap());
    let e = EnableCommandError::Failed(AuditError::Storage(hostile.clone()));
    check(&format!("{:#}", failed(&sqlite(), e).unwrap_err()));

    let named = AnyStore::Sqlite("x\u{1b}[2Ky.sqlite".into());
    let t = text(&reported(&named, &EnableReport::DryRun, true));
    assert!(!t.contains(raw) && t.contains("x\\u{1b}[2Ky.sqlite"), "{t}");

    let a = reported(
        &sqlite(),
        &EnableReport::Already(Box::new(enabled(&hostile))),
        false,
    );
    check(a.json["records"]["platform"]["kid"].as_str().unwrap());
    assert!(!text(&a).contains(raw));
}

/// An enabled store whose platform chain's first record names the key `kid`.
fn enabled(kid: &str) -> TenancyState {
    let marker = TenancyMarker::new("ops", NOW).unwrap();
    let mut first = record(0);
    first.tenancy = Some(attenuo_core::TenancyInfo {
        step: attenuo_core::TenancyStep::PlatformStart,
        platform_genesis: "0".repeat(64),
        platform_kid: kid.into(),
        default_head_seq: Some(0),
        default_head_hash: Some("0".repeat(64)),
        platform_first_hash: None,
        marker: marker_digest(&marker.to_text()),
    });
    let log = attenuo_audit::MemoryAudit::new();
    log.append(record(1)).unwrap();
    let mut entry = log.head().unwrap().unwrap();
    entry.record = first;
    TenancyState::Enabled(TenancyProgress {
        marker_digest: marker_digest(&marker.to_text()),
        marker,
        platform_record: Some(entry),
        platform_done: true,
        default_done: true,
    })
}

/// A store a server finished: both records, the platform key's id, and only the key's backup
/// left to do.
#[test]
fn an_enabled_store_is_reported_with_its_platform_key() {
    let a = reported(
        &sqlite(),
        &EnableReport::Already(Box::new(enabled("key-1"))),
        false,
    );
    assert_eq!(a.outcome, Outcome::Ok);
    report_shape(&a.json, true);
    assert_eq!(a.json["state"], "enabled");
    assert_eq!(a.json["written"], false);
    assert_eq!(a.json["records"]["platform"]["written"], true);
    assert_eq!(a.json["records"]["default"]["written"], true);
    assert_eq!(a.json["records"]["platform"]["kid"], "key-1");
    assert_eq!(a.json["next_steps"].as_array().unwrap().len(), 1);
    let t = text(&a);
    assert!(
        t.starts_with("tenancy is on for audit.sqlite already"),
        "{t}"
    );
    assert!(t.contains("platform key:    kid key-1"), "{t}");
    assert!(!t.contains("in force:"), "{t}");
    assert!(t.contains("back up the platform key"), "{t}");
}

/// On Postgres the marker names the newest record of the digests in force, and the next steps
/// say that every node reads one platform key.
#[test]
fn a_schema_is_reported_with_its_digests_in_force() {
    let a = args(&[
        "--url",
        "postgres://u@h/d",
        "--schema",
        "s1",
        "--operator",
        "ops",
    ]);
    let store = a.store.store().unwrap();
    let mut marker = TenancyMarker::new("ops", NOW).unwrap();
    marker.pre_enable_in_force = Some(attenuo_audit::InForceMark { epoch: 4, seq: 2 });
    let a = reported(&store, &EnableReport::Marked(marker), false);
    report_shape(&a.json, true);
    assert_eq!(a.json["store"], json!({"kind": "postgres", "schema": "s1"}));
    assert_eq!(
        a.json["marker"]["digests_in_force"],
        json!({"epoch": 4, "seq": 2})
    );
    assert_eq!(
        a.json["checks_passed"],
        json!([
            "not_owner",
            "in_use",
            "schema_not_current",
            "import_pending",
            "tenant_rows",
            "prune_unfinished",
            "chain_broken"
        ])
    );
    let t = text(&a);
    assert!(t.starts_with("the schema s1 is marked for tenancy"), "{t}");
    assert!(t.contains("digests of epoch 4, seq 2"), "{t}");
    // Only a lease shows that a node runs.
    assert!(t.contains("no node leads it"), "{t}");
    assert!(!t.contains("no server runs"), "{t}");
}

/// The next steps in an order that can be followed: the config and a key in Vault come before
/// the first start, which makes a key kept in files; that key is saved next, and only then
/// given to the other nodes of a cluster.
#[test]
fn the_next_steps_can_be_done_in_their_order() {
    let schema = args(&["--url", "postgres://u@h/d", "--operator", "ops"]);
    let marker = || EnableReport::Marked(TenancyMarker::new("ops", NOW).unwrap());
    let order = |store: &AnyStore, parts: &[&str]| {
        let steps = next_steps(store, &marker());
        assert_eq!(steps.len(), parts.len(), "{steps:#?}");
        for (step, part) in steps.iter().zip(parts) {
            assert!(step.contains(part), "{part}: {steps:#?}");
        }
    };
    order(
        &sqlite(),
        &[
            "[tenancy] enabled = true",
            "make the platform chain's key in Vault",
            "start the server",
            "back up the platform key",
            "keep the backup made before",
        ],
    );
    order(
        &schema.store.store().unwrap(),
        &[
            "[tenancy] enabled = true",
            "make the platform chain's key in Vault",
            "start one node and wait until it leads",
            "back up the platform key",
            "give every other node the same platform key, then start it",
            "keep the backup made before",
        ],
    );
    // What the start will ask for is said while there is still a way back.
    for store in [sqlite(), schema.store.store().unwrap()] {
        let dry = next_steps(&store, &EnableReport::DryRun).join("\n");
        for part in ["back the store up", "egress_allow", "public_url"] {
            assert!(dry.contains(part), "{part}: {dry}");
        }
        assert_eq!(
            dry.contains("no node can take the lead"),
            matches!(store, AnyStore::Postgres(_))
        );
    }
}

/// Flags that say two different things are a usage error.
#[test]
fn flags_that_disagree_are_refused() {
    let parses = |more: &[&str]| {
        let base = ["attenuo", "store", "enable-tenancy", "--operator", "ops"];
        Cli::try_parse_from(base.iter().chain(more)).is_ok()
    };
    assert!(parses(&["--db", "a", "--dry-run"]));
    assert!(!parses(&[
        "--db",
        "a",
        "--dry-run",
        "--acknowledge-no-way-back"
    ]));
    let url = ["--url", "postgres://u@h/d", "--password-file", "x"];
    assert!(parses(&url));
    assert!(!parses(&[&url[..], &["--password-env", "X"]].concat()));
}

/// Every connection flag of `--url` reaches the store's config; the flags are refused
/// without it.
#[test]
fn the_connection_flags_belong_to_the_url() {
    let a = args(&[
        "--url",
        "postgres://u@h/d",
        "--schema",
        "s1",
        "--password-file",
        "pw",
        "--ca-file",
        "ca.pem",
        "--client-cert",
        "c.pem",
        "--client-key",
        "k.pem",
        "--operator",
        "ops",
    ]);
    let Some(AnyStore::Postgres(pg)) = a.store.store() else {
        panic!("not Postgres");
    };
    assert_eq!(
        (pg.url.as_str(), pg.schema.as_str()),
        ("postgres://u@h/d", "s1")
    );
    assert_eq!(pg.password_file.as_deref(), Some(Path::new("pw")));
    assert_eq!(pg.password_env, None);
    assert_eq!(pg.ca_file.as_deref(), Some(Path::new("ca.pem")));
    assert_eq!(pg.client_cert.as_deref(), Some(Path::new("c.pem")));
    assert_eq!(pg.client_key.as_deref(), Some(Path::new("k.pem")));
    let sqlite = [
        "attenuo",
        "store",
        "enable-tenancy",
        "--db",
        "a",
        "--operator",
        "ops",
    ];
    assert!(Cli::try_parse_from(sqlite).is_ok());
    for flags in [
        &["--schema", "x"][..],
        &["--password-file", "x"],
        &["--password-env", "x"],
        &["--ca-file", "x"],
        &["--ca-file", "x", "--client-cert", "x", "--client-key", "x"],
    ] {
        let e = Cli::try_parse_from(sqlite.iter().chain(flags));
        assert!(e.is_err(), "{flags:?} with --db");
    }
}

/// A build without Postgres support says so for `--url`, as an error: exit status 1.
#[cfg(not(feature = "postgres"))]
#[test]
fn a_url_needs_a_build_with_postgres() {
    let a = args(&[
        "--url",
        "postgres://u@h/d",
        "--operator",
        "ops",
        "--dry-run",
    ]);
    let e = answer(&a, NOW).unwrap_err().to_string();
    assert!(e.contains("built without Postgres support"), "{e}");
}

#[cfg(feature = "postgres")]
pub(crate) mod postgres;
