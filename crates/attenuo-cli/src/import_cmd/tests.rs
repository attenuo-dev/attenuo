//! `tenant import` from its command line on: the flags parsed as the shipped command parses
//! them, then the command's own function, everything but the printing. Into a SQLite file, and
//! with the `postgres` feature and `ATTENUO_TEST_POSTGRES_URL` into a schema.

use std::path::PathBuf;

use attenuo_audit::tenant_import::{import_progress, ImportPins, ImportProgress};
use attenuo_audit::{
    AuditError, AuditLog as _, AuditSink as _, AuditStore, EnablePoint, LeaseRegistry as _,
    SqliteAudit, SqliteLeaseStore, READER_VERSION,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, ToolCall,
};
use attenuo_token::{Issuer, IssuerConfig};
use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command, TenantCmd};

const NOW: OffsetDateTime = time::macros::datetime!(2026-12-01 10:00 UTC);

fn parse(argv: &[&str]) -> TenantImportArgs {
    let cli = Cli::try_parse_from(["attenuo", "tenant", "import"].iter().chain(argv))
        .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Command::Tenant(TenantCmd::Import(args)) = cli.command else {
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

fn key() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

/// The JWK Set of `key`, public part only.
fn jwks_of(key: &Issuer) -> String {
    use base64::Engine as _;
    let pem = key.public_key_pem();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[der.len() - 32..]);
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": key.key_id(), "x": x}]}).to_string()
}

fn gamma() -> TenantId {
    TenantId::parse("gamma").unwrap()
}

/// The place of one test: a stopped single-tenant server's file, the config and key files of
/// the target's servers, and the target.
struct Place {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    source_key: Issuer,
    issuer: Issuer,
    platform: Issuer,
    acme: Issuer,
    /// The flags that name the target.
    target: Vec<String>,
}

impl Place {
    /// The files, for a target named by `target` that the config's lines `store` name too.
    fn new(target: impl FnOnce(&Path) -> Vec<String>, store: impl FnOnce(&Path) -> String) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let place = Self {
            target: target(&root),
            source_key: key(),
            issuer: key(),
            platform: key(),
            acme: key(),
            root,
            _tmp: tmp,
        };
        for (dir, k) in [("platform", &place.platform), ("acme", &place.acme)] {
            let dir = place.root.join("keys").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            #[cfg(unix)]
            for d in [&dir, &place.root.join("keys")] {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            std::fs::write(dir.join("signing.pem"), k.private_key_pem()).unwrap();
        }
        std::fs::write(
            place.root.join("issuer.pem"),
            place.issuer.private_key_pem(),
        )
        .unwrap();
        std::fs::create_dir_all(place.root.join("tenants/acme")).unwrap();
        std::fs::write(place.root.join("tenants/acme/tenant.toml"), "").unwrap();
        let config = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\n{}\n\
             [tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
             egress_allow = [\"mcp.example.com\"]\n",
            place.root.join("issuer.pem").display().to_string(),
            store(&place.root),
            place.root.join("tenants").display().to_string(),
            place.root.join("keys").display().to_string(),
        );
        std::fs::write(place.root.join("attenuo.toml"), config).unwrap();
        place.source("source.sqlite", &place.source_key);
        std::fs::write(
            place.root.join("source.jwks.json"),
            jwks_of(&place.source_key),
        )
        .unwrap();
        place
    }

    /// A stopped single-tenant server's file `name`, signed by `signer`: four records, the
    /// head signed.
    fn source(&self, name: &str, signer: &Issuer) -> PathBuf {
        let path = self.root.join(name);
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(signer.detached_signer(), 2);
        for i in 0..4 {
            log.append(record(i)).unwrap();
            log.settle_checkpoints().unwrap();
        }
        log.checkpoint_signed(NOW).unwrap();
        log.settle_checkpoints().unwrap();
        drop(log);
        drop(SqliteLeaseStore::open(&path).unwrap());
        path
    }

    /// Turn tenancy on in `log`, the target's store, as the command and the first start do.
    fn enable(&self, log: &dyn AuditStore) {
        let platform = TenantId::platform();
        log.chain_set_signer(&platform, Some(self.platform.detached_signer()))
            .unwrap();
        let mut none = |_: EnablePoint| Ok::<(), AuditError>(());
        let kid = self.platform.key_id();
        attenuo_audit::complete_enable(log, &kid, NOW, false, &mut none).unwrap();
    }

    fn at(&self, name: &str) -> String {
        self.root.join(name).display().to_string()
    }

    /// The command's arguments, `more` after them; a flag of `more` that is there already
    /// takes its place.
    fn args(&self, more: &[&str]) -> TenantImportArgs {
        let mut argv: Vec<String> = [
            ("--from", self.at("source.sqlite")),
            ("--as", "gamma".into()),
            ("--jwks", self.at("source.jwks.json")),
            ("--config", self.at("attenuo.toml")),
            ("--operator", "ops".into()),
        ]
        .into_iter()
        .filter(|(flag, _)| !more.contains(flag))
        .flat_map(|(flag, value)| [flag.to_owned(), value])
        .collect();
        argv.extend(self.target.iter().cloned());
        argv.extend(more.iter().map(|s| (*s).to_owned()));
        parse(&argv.iter().map(String::as_str).collect::<Vec<_>>())
    }

    fn run(&self, more: &[&str]) -> Answer {
        self.run_in(&[], more)
    }

    /// The command with the variables `env` in its environment.
    fn run_in(&self, env: &[(&str, &str)], more: &[&str]) -> Answer {
        self.try_run(env, more).unwrap_or_else(|e| panic!("{e:#}"))
    }

    fn try_run(&self, env: &[(&str, &str)], more: &[&str]) -> Result<Answer> {
        let env = env.iter().map(|(k, v)| (k.into(), v.into()));
        let later = NOW + time::Duration::hours(1);
        answer(&self.args(more), env, later)
    }

    /// Every file under the place but the target's own, with its bytes.
    fn files(&self) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.insert(p.clone(), std::fs::read(&p).unwrap());
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(&self.root, &mut out);
        out.retain(|p, _| {
            let name = p.file_name().unwrap().to_string_lossy();
            !name.starts_with("target.sqlite")
                && !name.contains(".sqlite-")
                && !name.ends_with(".lock")
        });
        out
    }

    /// The config's `[tenancy.imports]` as a start reads it, with `lines` pasted at its end.
    fn pins(&self, lines: &[String]) -> anyhow::Result<ImportPins> {
        let mut text = std::fs::read_to_string(self.root.join("attenuo.toml")).unwrap();
        for l in lines {
            text.push_str(l);
            text.push('\n');
        }
        Config::from_toml(&text)?.tenancy.unwrap().import_pins()
    }
}

/// A SQLite target with tenancy on, `gamma` not in it.
fn sqlite() -> Place {
    let place = Place::new(
        |root| {
            let db = root.join("target.sqlite").display().to_string();
            vec!["--db".into(), db]
        },
        |root| {
            let db = root.join("target.sqlite").display().to_string();
            format!("[audit]\nsqlite_path = {db:?}")
        },
    );
    let db = place.root.join("target.sqlite");
    let log = SqliteAudit::open(&db).unwrap();
    log.append(record(9)).unwrap();
    drop(log);
    let ask = attenuo_audit::EnableCommand {
        operator: "ops".into(),
        dry_run: false,
        at: NOW,
    };
    attenuo_audit::sqlite::enable_tenancy(&db, &ask).unwrap();
    place.enable(&open(&place));
    place
}

fn open(place: &Place) -> SqliteAudit {
    let db = place.root.join("target.sqlite");
    SqliteAudit::open(db)
        .unwrap()
        .with_checkpointing(place.issuer.detached_signer(), 1000)
}

/// What the SQLite target holds: its bytes, with nothing in a side file.
fn target_bytes(place: &Place) -> Vec<u8> {
    let db = place.root.join("target.sqlite");
    rusqlite::Connection::open(&db)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    std::fs::read(db).unwrap()
}

fn text(a: &Answer) -> String {
    a.lines.join("\n")
}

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
fn refusal(a: &Answer, code: &str) {
    assert_eq!(a.outcome, Outcome::No, "{a:?}");
    assert_eq!(members(&a.json), ["ok", "refused"]);
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["refused"]["code"], code, "{a:?}");
    assert!(a.json["refused"]["detail"].is_string());
    let t = text(a);
    assert!(
        t.starts_with(&format!("tenant import refused ({code}): ")),
        "{t}"
    );
    assert!(t.contains("nothing was written to"), "{t}");
}

/// The shape `docs/reference/cli.md` gives of a report.
#[track_caller]
fn report_shape(v: &Value, kept: bool) {
    assert_eq!(
        members(v),
        [
            "config",
            "config_lines",
            "config_note",
            "delegated_keys",
            "dry_run",
            "marker",
            "next_steps",
            "ok",
            "source",
            "source_chain",
            "state",
            "store",
            "tables",
            "tenant",
            "tokens_note",
            "warnings",
            "written"
        ]
    );
    assert_eq!(v["ok"], true);
    assert_eq!(v["tenant"], "gamma");
    assert_eq!(members(&v["config"]), ["keys", "overrides", "path"]);
    assert_eq!(members(&v["delegated_keys"]), ["path", "rows"]);
    assert_eq!(
        members(&v["source_chain"]),
        [
            "anchors",
            "checkpoints",
            "entries",
            "head_hash",
            "head_seq",
            "key_history_left",
            "kids",
            "pruned_through"
        ]
    );
    assert_eq!(members(&v["tables"][0]), ["rows", "sha256", "table"]);
    let pins = v["config_lines"].as_array().unwrap();
    if !kept {
        assert!(v["marker"].is_null() && pins.is_empty(), "{v}");
        return;
    }
    assert_eq!(
        members(&v["marker"]),
        [
            "at",
            "operator",
            "platform_record_id",
            "sha256",
            "tenant_record_id"
        ]
    );
    assert_eq!(pins.len(), 2);
}

/// What a dry run, a real run and a second run answer, on either store: `state` reads what the
/// target holds.
fn checked_imported_once_and_reported<S: PartialEq + std::fmt::Debug>(
    place: &Place,
    store: &Value,
    state: impl Fn() -> S,
) -> Answer {
    let (files, before) = (place.files(), state());
    let dry = place.run(&["--dry-run"]);
    assert_eq!(dry.outcome, Outcome::Ok, "{dry:?}");
    assert_eq!(state(), before, "a dry run writes nothing");
    report_shape(&dry.json, false);
    assert_eq!(dry.json["store"], *store);
    assert_eq!(dry.json["state"], "not_imported");
    assert_eq!(dry.json["dry_run"], true);
    assert_eq!(dry.json["written"], false);
    assert_eq!(dry.json["source_chain"]["entries"], 4);
    assert_eq!(dry.json["source_chain"]["head_seq"], 4);
    assert_eq!(dry.json["source_chain"]["key_history_left"], 0);
    assert_eq!(
        dry.json["source_chain"]["kids"],
        json!([place.source_key.key_id()])
    );
    assert_eq!(dry.json["config"]["keys"], 3);
    assert_eq!(dry.json["warnings"], json!([]));
    assert_eq!(dry.json["delegated_keys"], json!({"rows": 0, "path": null}));
    let t = text(&dry);
    assert!(
        t.starts_with("dry run: every check and the copy passed"),
        "{t}"
    );
    assert!(t.contains("run this again without --dry-run"), "{t}");
    assert!(!t.contains("not copied:"), "{t}");
    let last = dry.lines.last().unwrap();
    assert!(
        last.starts_with("the [tenancy.imports.gamma] lines are known only after the import"),
        "{last}"
    );
    assert_eq!(dry.json["config_note"], *last);

    let real = place.run(&[]);
    assert_eq!(real.outcome, Outcome::Ok, "{real:?}");
    report_shape(&real.json, true);
    assert_eq!(real.json["state"], "imported");
    assert_eq!(real.json["written"], true);
    assert_eq!(real.json["source_chain"], dry.json["source_chain"]);
    assert_eq!(real.json["tables"], dry.json["tables"]);
    let marker = &real.json["marker"];
    assert_eq!(marker["operator"], "ops");
    assert_eq!(marker["at"], "2026-12-01T11:00:00Z");
    let t = text(&real);
    for part in [
        "imported ",
        "as tenant gamma",
        "4 record(s) from the first on",
        &place.source_key.key_id(),
        marker["tenant_record_id"].as_str().unwrap(),
        marker["platform_record_id"].as_str().unwrap(),
        "agents must get new tokens from /t/gamma/token",
        "A server reads them only when it starts",
    ] {
        assert!(t.contains(part), "{part}: {t}");
    }
    // The output ends with the lines to paste, bare, and the JSON has the same lines.
    let lines: Vec<&str> = real.json["config_lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "[tenancy.imports.gamma]".to_owned(),
            format!("marker = \"sha256:{}\"", marker["sha256"].as_str().unwrap())
        ]
    );
    let n = real.lines.len();
    assert_eq!(real.lines[n - 2..], lines);
    assert_eq!(real.json["config_note"], real.lines[n - 3]);

    let after = state();
    assert_ne!(after, before);
    for (more, dry_run) in [(&[][..], false), (&["--dry-run"], true)] {
        let again = place.run(more);
        assert_eq!(again.outcome, Outcome::Ok);
        report_shape(&again.json, true);
        assert_eq!(again.json["state"], "already_imported");
        assert_eq!(again.json["written"], false);
        assert_eq!(again.json["dry_run"], dry_run);
        for same in ["marker", "config_lines", "tables", "source_chain"] {
            assert_eq!(again.json[same], real.json[same], "{same}");
        }
        assert!(text(&again).contains("already; nothing was written"));
        assert_eq!(again.lines[again.lines.len() - 2..], lines);
    }
    assert_eq!(state(), after);
    assert_eq!(place.files(), files, "no other file changes");
    real
}

/// The lines printed are the pin a server takes: pasted into the config, a start reads them and
/// finds the import of `store` under them, with its two records still to write. Without them,
/// or with a digit changed, the import is refused.
fn the_lines_printed_pin_the_import(place: &Place, real: &Answer, store: &dyn AuditStore) {
    let lines = real.lines[real.lines.len() - 2..].to_vec();
    let judged = |pins: &ImportPins| import_progress(store, pins, &gamma(), None);
    match judged(&place.pins(&lines).unwrap()).unwrap() {
        ImportProgress::Pending { marker, .. } => {
            assert_eq!(real.json["marker"]["sha256"], marker.digest());
        }
        other => panic!("not pending: {other:?}"),
    }
    let code = |pins: &ImportPins| match judged(pins).unwrap_err() {
        AuditError::Tenancy { code, .. } => code,
        other => panic!("{other}"),
    };
    assert_eq!(
        code(&place.pins(&[]).unwrap()),
        attenuo_audit::tenant_import::TENANT_IMPORT_UNPINNED
    );
    let digit = lines[1].chars().rev().nth(1).unwrap();
    let other = if digit == '0' { "1\"" } else { "0\"" };
    let mut changed = lines.clone();
    changed[1].truncate(lines[1].len() - 2);
    changed[1].push_str(other);
    assert_eq!(
        code(&place.pins(&changed).unwrap()),
        attenuo_audit::tenant_import::TENANT_IMPORT_MISMATCH
    );
    // A line cut short is no pin at all.
    changed[1] = format!("{}\"", &lines[1][..lines[1].len() - 4]);
    assert!(place.pins(&changed).is_err());
}

#[test]
fn a_file_is_imported_once_and_its_lines_pin_it() {
    let place = sqlite();
    let store = json!({"kind": "sqlite", "path": place.at("target.sqlite")});
    let real = checked_imported_once_and_reported(&place, &store, || target_bytes(&place));
    the_lines_printed_pin_the_import(&place, &real, &open(&place));
}

/// A key of the source that only the config of the target's servers names (no chain of the
/// target was ever signed by it) is refused, and so is every config and key file the command
/// cannot read whole: exit status 2, and nothing written.
#[test]
fn the_keys_of_the_targets_servers_are_read_from_their_config() {
    let place = sqlite();
    let before = target_bytes(&place);
    let refuses = |more: &[&str], code: &str, parts: &[&str]| {
        for dry in [&[][..], &["--dry-run"]] {
            let a = place.run(&[more, dry].concat());
            refusal(&a, code);
            for part in parts {
                assert!(text(&a).contains(part), "{part}: {}", text(&a));
            }
        }
        assert_eq!(target_bytes(&place), before, "{code}");
    };
    let shared = place.source("shared.sqlite", &place.acme);
    let jwks = place.root.join("shared.jwks.json");
    std::fs::write(&jwks, jwks_of(&place.acme)).unwrap();
    refuses(
        &[
            "--from",
            shared.to_str().unwrap(),
            "--jwks",
            jwks.to_str().unwrap(),
        ],
        codes::KEY_SHARED,
        &[&place.acme.key_id(), "tenant `acme`"],
    );

    // Configs that are not one of the target's servers.
    let good = std::fs::read_to_string(place.root.join("attenuo.toml")).unwrap();
    let written = |name: &str, text: &str| {
        std::fs::write(place.root.join(name), text).unwrap();
        place.at(name)
    };
    let missing = place.at("missing.toml");
    refuses(&["--config", &missing], CONFIG_INVALID, &["missing.toml"]);
    let secret = "do-not-show-this";
    let broken = written("broken.toml", &format!("{good}\n[server\nx = \"{secret}\""));
    refuses(&["--config", &broken], CONFIG_INVALID, &["broken.toml"]);
    assert!(!text(&place.run(&["--config", &broken])).contains(secret));
    let off = written(
        "off.toml",
        &good.replace("enabled = true", "enabled = false"),
    );
    refuses(&["--config", &off], CONFIG_INVALID, &["enabled = true"]);
    let schema = written(
        "schema.toml",
        &(good.clone() + "[store]\nbackend = \"postgres\"\nurl = \"postgres://u@h/d\"\n"),
    );
    refuses(&["--config", &schema], CONFIG_INVALID, &["is Postgres"]);

    // Keys that cannot be read.
    let platform = place.root.join("keys/platform/signing.pem");
    let pem = std::fs::read(&platform).unwrap();
    std::fs::remove_file(&platform).unwrap();
    refuses(
        &[],
        KEYS_UNREADABLE,
        &["the platform chain", "as the server's account"],
    );
    assert!(!platform.exists(), "no key is made");
    std::fs::write(&platform, pem).unwrap();
    assert_eq!(place.run(&["--dry-run"]).outcome, Outcome::Ok);
}

/// The variables of the process that set a key of the config count, as at a server's start.
/// The report names them and never shows what they hold. Other variables are not read.
#[test]
fn overrides_are_read_and_named() {
    let place = sqlite();
    let other = key();
    std::fs::write(place.root.join("other.pem"), other.private_key_pem()).unwrap();
    let path = place.at("other.pem");
    let env = [
        ("ATTENUO__ISSUER__PRIVATE_KEY_PEM_PATH", path.as_str()),
        ("HOME", "/root"),
    ];
    let a = place.run_in(&env, &["--dry-run"]);
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    assert_eq!(a.json["config"]["overrides"], json!([env[0].0]));
    assert_eq!(a.json["config"]["path"], place.at("attenuo.toml"));
    let t = text(&a);
    assert!(t.contains(env[0].0), "{t}");
    assert!(!t.contains("other.pem") && !a.json.to_string().contains("other.pem"));
    assert!(text(&place.run(&["--dry-run"])).contains("no environment override"));

    // The key the variable names is one of the target's.
    let source = place.source("other.sqlite", &other);
    let jwks = place.root.join("other.jwks.json");
    std::fs::write(&jwks, jwks_of(&other)).unwrap();
    let from = [
        "--from",
        source.to_str().unwrap(),
        "--jwks",
        jwks.to_str().unwrap(),
    ];
    refusal(&place.run_in(&env, &from), codes::KEY_SHARED);
    assert_eq!(
        place.run(&[&from[..], &["--dry-run"]].concat()).outcome,
        Outcome::Ok
    );

    // One that names no key of the config is refused by name, without its value.
    let bad = [("ATTENUO__ISSUER__NO_SUCH_KEY", "a-value")];
    let a = place.run_in(&bad, &["--dry-run"]);
    refusal(&a, CONFIG_INVALID);
    assert!(
        text(&a).contains(bad[0].0) && !text(&a).contains(bad[0].1),
        "{a:?}"
    );
}

/// A config whose store is another file than the target is right for a file under another path
/// (a mount in a container) and wrong for another deployment's: said, not refused.
#[test]
fn a_config_of_another_file_is_a_warning() {
    let place = sqlite();
    let config = place.root.join("attenuo.toml");
    let good = std::fs::read_to_string(&config).unwrap();
    let other = good.replace("target.sqlite", "elsewhere.sqlite");
    std::fs::write(&config, other).unwrap();
    let a = place.run(&["--dry-run"]);
    assert_eq!(a.outcome, Outcome::Ok);
    let w = a.json["warnings"][0].as_str().unwrap();
    assert!(
        w.contains("[audit] sqlite_path") && w.contains("elsewhere.sqlite"),
        "{w}"
    );
    assert!(text(&a).contains(w));
    // The same file under another name is the same file.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&place.root, place.root.join("link")).unwrap();
        let named = good.replace("target.sqlite", "link/target.sqlite");
        std::fs::write(&config, named).unwrap();
        assert_eq!(place.run(&["--dry-run"]).json["warnings"], json!([]));
    }
}

/// The saved `/.well-known/attenuo-audit-keys.json` of the source is taken as its keys, and its
/// `authorities` vouch for no checkpoint.
#[test]
fn a_saved_audit_keys_document_is_taken_as_the_source_keys() {
    let place = sqlite();
    let file = place.root.join("source.jwks.json");
    let keys: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let keys = &keys["keys"];
    let strangers: Value = serde_json::from_str(&jwks_of(&key())).unwrap();
    let document = |keys: &Value, authorities: &Value| {
        json!({"format": "attenuo-audit-keys-v1", "keys": keys, "authorities": authorities})
            .to_string()
    };
    std::fs::write(&file, document(&strangers["keys"], keys)).unwrap();
    refusal(&place.run(&["--dry-run"]), codes::KEYS_MISSING);
    std::fs::write(&file, document(keys, &json!([]))).unwrap();
    assert_eq!(place.run(&["--dry-run"]).outcome, Outcome::Ok);
}

/// Each refusal of the flags and of the source: exit status 2, its code, and the target as it
/// was.
#[test]
fn what_the_checks_refuse_changes_nothing() {
    let place = sqlite();
    let before = target_bytes(&place);
    let refuses = |more: &[&str], code: &str| {
        for dry in [&[][..], &["--dry-run"]] {
            refusal(&place.run(&[more, dry].concat()), code);
        }
        assert_eq!(target_bytes(&place), before, "{code}");
    };
    for name in ["default", "platform", "Gamma"] {
        refuses(&["--as", name], codes::BAD_NAME);
    }
    refuses(&["--operator", "Not Allowed"], codes::OPERATOR_INVALID);
    refuses(&["--max-rows", "3"], codes::TOO_LARGE);
    refuses(&["--jwks", &place.at("missing.json")], codes::JWKS_INVALID);
    let written = |name: &str, bytes: &[u8]| {
        std::fs::write(place.root.join(name), bytes).unwrap();
        place.at(name)
    };
    refuses(&["--jwks", &written("a", b"not json")], codes::JWKS_INVALID);
    // The keys twice: a reader that takes the last ones finds nothing wrong.
    let source = std::fs::read_to_string(place.root.join("source.jwks.json")).unwrap();
    let twice = source.replacen('{', r#"{"keys":[],"#, 1);
    refuses(
        &["--jwks", &written("twice", twice.as_bytes())],
        codes::JWKS_INVALID,
    );
    refuses(&["--jwks", &written("b", b"[]")], codes::JWKS_INVALID);
    let large = format!("{{\"keys\":[]{}}}", " ".repeat(1024 * 1024));
    let large = written("c", large.as_bytes());
    refuses(&["--jwks", &large], codes::JWKS_INVALID);
    assert!(text(&place.run(&["--jwks", &large])).contains("larger than"));
    let strangers = written("d", jwks_of(&key()).as_bytes());
    refuses(&["--jwks", &strangers], codes::KEYS_MISSING);

    // A row of the source changed by hand: its chain verifies no more.
    let forged = place.source("forged.sqlite", &place.source_key);
    rusqlite::Connection::open(&forged)
        .unwrap()
        .execute_batch(
            "DROP TRIGGER IF EXISTS audit_no_update; \
             UPDATE audit SET entry_hash = printf('%064d', 1) WHERE seq = 2",
        )
        .unwrap();
    refuses(
        &["--from", forged.to_str().unwrap()],
        codes::SOURCE_UNVERIFIED,
    );

    refuses(&["--from", place.root.to_str().unwrap()], "not_a_file");

    // A lease that has not ended, and a server on the source or on the target.
    let live = place.source("live.sqlite", &place.source_key);
    let leases = SqliteLeaseStore::open(&live).unwrap();
    let ends = OffsetDateTime::now_utc() + time::Duration::days(3650);
    leases.register(&LeaseId::new("l9"), None, ends).unwrap();
    drop(leases);
    refuses(&["--from", live.to_str().unwrap()], codes::LIVE_LEASES);
    for held in ["source.sqlite", "target.sqlite"] {
        let held = attenuo_audit::WriterFence::acquire(&place.root.join(held)).unwrap();
        refuses(&[], codes::IN_USE);
        drop(held);
    }

    // A target without tenancy.
    let plain = place.root.join("plain.sqlite");
    drop(SqliteAudit::open(&plain).unwrap());
    let mut args = place.args(&[]);
    args.target.db = Some(plain);
    let none = std::iter::empty::<(OsString, OsString)>();
    let later = NOW + time::Duration::hours(1);
    let a = answer(&args, none, later).unwrap();
    refusal(&a, codes::TARGET_NOT_ENABLED);
}

/// A source with the certificate of a delegated token key needs a file for it. The report says
/// how many there are and where they went, and the same command run again takes the file it
/// wrote.
#[test]
fn the_certificates_of_delegated_keys_go_to_the_file_named() {
    let place = sqlite();
    rusqlite::Connection::open(place.root.join("source.sqlite"))
        .unwrap()
        .execute_batch(
            "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, not_after, \
             verify_until, certificate, created_at) VALUES ('default', 'k1', 'single', 'k0', 1, \
             2, 3, '{}', '2026-12-01T09:00:00Z')",
        )
        .unwrap();
    let before = target_bytes(&place);
    let refused = place.run(&[]);
    refusal(&refused, codes::DELEGATED_KEYS);
    assert!(text(&refused).contains("--delegated-keys-out"));
    assert_eq!(target_bytes(&place), before);

    let out = place.at("token-keys.jsonl");
    let named = ["--delegated-keys-out", out.as_str()];
    let dry = place.run(&[&named[..], &["--dry-run"]].concat());
    report_shape(&dry.json, false);
    assert_eq!(dry.json["delegated_keys"], json!({"rows": 1, "path": null}));
    assert!(text(&dry).contains("1 certificate(s) of delegated token keys, not copied; "));
    assert!(!Path::new(&out).exists());
    for state in ["imported", "already_imported"] {
        let real = place.run(&named);
        report_shape(&real.json, true);
        assert_eq!(real.json["state"], state);
        assert_eq!(real.json["delegated_keys"], json!({"rows": 1, "path": out}));
        let said = format!("they are in {out}, to be kept with the audit log");
        assert!(text(&real).contains(&said), "{real:?}");
        let line: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(line["kid"], "k1");
    }
}

/// A name that is taken is refused: `gamma` holds another source's import.
#[test]
fn another_source_under_an_imported_name_is_refused() {
    let place = sqlite();
    assert_eq!(place.run(&[]).outcome, Outcome::Ok);
    let before = target_bytes(&place);
    let (second, jwks) = (key(), place.root.join("second.json"));
    let source = place.source("second.sqlite", &second);
    std::fs::write(&jwks, jwks_of(&second)).unwrap();
    let from = [
        "--from",
        source.to_str().unwrap(),
        "--jwks",
        jwks.to_str().unwrap(),
    ];
    refusal(&place.run(&from), codes::TENANT_EXISTS);
    assert_eq!(target_bytes(&place), before);
}

/// A target whose records need a newer build than this one is refused, and is not changed.
#[test]
fn a_target_of_a_newer_format_is_refused() {
    let place = sqlite();
    rusqlite::Connection::open(place.root.join("target.sqlite"))
        .unwrap()
        .execute(
            "UPDATE audit_meta SET value = ?1 WHERE key = 'min_reader_version'",
            [(READER_VERSION + 1).to_string()],
        )
        .unwrap();
    let before = target_bytes(&place);
    refusal(&place.run(&[]), codes::SCHEMA_NOT_CURRENT);
    assert_eq!(target_bytes(&place), before);
}

/// Any other error is exit status 1, before anything is written, and names both stores.
#[test]
fn another_error_names_the_stores_and_is_no_refusal() {
    let place = sqlite();
    let before = target_bytes(&place);
    let missing = place.at("missing.sqlite");
    let e = format!(
        "{:#}",
        place.try_run(&[], &["--from", &missing]).unwrap_err()
    );
    assert!(e.starts_with(&format!("importing {missing} into ")), "{e}");
    assert!(e.contains("target.sqlite"), "{e}");
    assert_eq!(target_bytes(&place), before);
}

/// A failure after the copy began is exit status 3, says it was rolled back, and is; a commit
/// that fails is exit status 4 and says to run the command again, which then imports.
#[test]
fn a_failure_while_writing_has_its_own_status() {
    let place = sqlite();
    let raw = |sql: &str| {
        rusqlite::Connection::open(place.root.join("target.sqlite"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    raw("CREATE TRIGGER late BEFORE INSERT ON audit_meta \
         WHEN NEW.key LIKE 'tenant_import:%' \
         BEGIN SELECT RAISE(ABORT, 'the disk is full'); END");
    let before = target_bytes(&place);
    let a = place.run(&[]);
    assert_eq!(a.outcome, Outcome::Exit(3), "{a:?}");
    assert_eq!(members(&a.json), ["failed", "ok"]);
    assert_eq!(a.json["ok"], false);
    let t = text(&a);
    assert!(
        t.contains("the disk is full") && t.contains("rolled back"),
        "{t}"
    );
    assert_eq!(target_bytes(&place), before);

    raw(
        "DROP TRIGGER late; CREATE TABLE parent (id INTEGER PRIMARY KEY); \
         CREATE TABLE child (id INTEGER REFERENCES parent (id) DEFERRABLE INITIALLY DEFERRED); \
         CREATE TRIGGER fail_commit AFTER INSERT ON audit_meta \
         BEGIN INSERT INTO child (id) VALUES (1); END",
    );
    let a = place.run(&[]);
    assert_eq!(a.outcome, Outcome::Exit(4), "{a:?}");
    assert_eq!(members(&a.json), ["not_confirmed", "ok"]);
    let t = text(&a);
    assert!(t.contains("run this command again"), "{t}");
    assert!(t.contains("Start no server"), "{t}");
    raw("DROP TRIGGER fail_commit");
    assert_eq!(place.run(&[]).json["written"], true);
}

/// Text of the source, of the store and of the flags is escaped and cut wherever it is
/// printed.
#[test]
fn text_from_elsewhere_is_printed_escaped_and_cut() {
    let hostile = format!("x\u{1b}[2K\u{7}\u{202e}y{}", "é".repeat(5000));
    let raw = ['\u{1b}', '\u{7}', '\u{202e}'];
    let check = |t: &str| {
        assert!(!t.contains(raw), "{t:?}");
        assert!(t.chars().count() < 3000, "{} characters", t.chars().count());
        assert!(t.contains("x\\u{1b}[2K"), "{t}");
    };
    let args = parse(&[
        "--from",
        "s",
        "--as",
        "gamma",
        "--jwks",
        "k",
        "--config",
        "c",
        "--db",
        "t",
        "--operator",
        "ops",
    ]);
    let target = args.target.store().unwrap();
    let stored = || AuditError::Storage(hostile.clone());
    let a = failed(&args, &target, TenantImportError::Failed(stored())).unwrap();
    check(&text(&a));
    check(a.json["failed"].as_str().unwrap());
    let e = TenantImportError::NotConfirmed(hostile.clone());
    let a = failed(&args, &target, e).unwrap();
    check(&text(&a));
    check(a.json["not_confirmed"].as_str().unwrap());
    let e = failed(&args, &target, TenantImportError::Error(stored())).unwrap_err();
    check(&format!("{e:#}"));
    let e = TenantImportError::Refused {
        code: codes::KEYS_MISSING,
        detail: hostile.clone(),
    };
    let a = failed(&args, &target, e).unwrap();
    check(&text(&a));
    check(a.json["refused"]["detail"].as_str().unwrap());

    let named = parse(&[
        "--from",
        "x\u{1b}[2Ky",
        "--as",
        "gamma",
        "--jwks",
        "k",
        "--config",
        "x\u{1b}[2Kc",
        "--db",
        "x\u{1b}[2Kt",
        "--operator",
        "ops",
    ]);
    let target = named.target.store().unwrap();
    let servers = Servers {
        kids: Default::default(),
        platform_kids: Default::default(),
        in_vault: false,
        overrides: Vec::new(),
        warnings: Vec::new(),
    };
    let mut marker: TenantImportMarker = serde_json::from_value(json!({
        "state": "done",
        "source_head_seq": 4,
        "source_head_hash": "0".repeat(64),
        "source_digest": "0".repeat(64),
        "source_kids": [],
        "source_jwks": {"keys": []},
        "operator": "ops",
        "at": "2026-12-01T10:00:00Z",
        "tenant_record_id": "00000000-0000-4000-8000-000000000001",
        "platform_record_id": "00000000-0000-4000-8000-000000000002",
    }))
    .unwrap();
    marker.source_kids = vec![hostile];
    let rows = ImportedRows {
        entries: 1,
        checkpoints: 1,
        anchors: 0,
        pruned_through: Some(7),
        tables: Vec::new(),
        delegated_keys: 0,
        key_history_left: 3,
    };
    let report = TenantImportReport::Imported(Box::new(marker), rows);
    let a = reported(&named, &target, &gamma(), &servers, &report);
    let t = text(&a);
    assert!(!t.contains(raw), "{t:?}");
    for part in [
        "x\\u{1b}[2Ky",
        "x\\u{1b}[2Kt",
        "x\\u{1b}[2Kc",
        "after seq 7",
    ] {
        assert!(t.contains(part), "{part}: {t}");
    }
    check(a.json["source_chain"]["kids"][0].as_str().unwrap());
    // What the import leaves behind is said, by its number.
    assert!(
        t.contains("not copied:      3 row(s) of the source's key history (key_history)"),
        "{t}"
    );
    assert_eq!(a.json["source_chain"]["key_history_left"], 3);
}

/// The next steps in an order that can be followed. On SQLite the one start writes the
/// import's records, so the key and the files come before it. On Postgres the nodes start
/// first, since files added while none runs change what the next leader compares. What the
/// platform's config names (the lines, and a pin of a key in Vault) is read at a start only,
/// so it comes before the start on both.
#[test]
fn the_next_steps_can_be_done_in_their_order() {
    let base = [
        "--from", "s", "--as", "gamma", "--jwks", "k", "--config", "c",
    ];
    let on = |target: &[&str]| {
        let argv = [&base[..], target, &["--operator", "ops"]].concat();
        parse(&argv).target.store().unwrap()
    };
    let (file, schema) = (on(&["--db", "t"]), on(&["--url", "postgres://u@h/d"]));
    let vault = "pin it in [tenancy.vault.tenants.gamma]";
    let order = |store: &AnyStore, in_vault: bool, parts: &[&str]| {
        let steps = next_steps(store, &gamma(), true, in_vault);
        assert_eq!(steps.len(), parts.len(), "{steps:#?}");
        for (step, part) in steps.iter().zip(parts) {
            assert!(step.contains(part), "{part}: {steps:#?}");
        }
        // A node that does not lead refuses the reload.
        for step in steps.iter().filter(|s| s.contains("/admin/tenants/reload")) {
            assert!(step.starts_with("reload the tenants on the node that leads"));
            assert!(step.contains("The other nodes refuse a reload"), "{step}");
        }
        assert_eq!(steps.join("\n").contains("vault"), in_vault, "{steps:#?}");
        // Nothing that is read at a start only comes after the start.
        let start = steps
            .iter()
            .position(|s| s.starts_with("start the "))
            .unwrap();
        for late in &steps[start..] {
            assert!(!late.contains("config"), "{late}");
        }
    };
    let lines = "add the config lines";
    order(
        &file,
        false,
        &[
            lines,
            "the server makes one",
            "tenant.toml",
            "start the server",
            "new tokens",
        ],
    );
    order(
        &file,
        true,
        &[
            lines,
            vault,
            "tenant.toml",
            "start the server",
            "new tokens",
        ],
    );
    let (start, reload) = ("start the nodes", "POST /admin/tenants/reload");
    let files = "The same files on every node";
    order(
        &schema,
        false,
        &[
            lines,
            start,
            "the same Ed25519 private key",
            files,
            reload,
            "new tokens",
        ],
    );
    order(
        &schema,
        true,
        &[lines, vault, start, files, reload, "new tokens"],
    );
    for store in [file, schema] {
        let dry = next_steps(&store, &gamma(), false, false).join("\n");
        assert!(dry.contains("back the target up"), "{dry}");
        assert!(dry.contains("without --dry-run"), "{dry}");
    }
}

/// The config is held to the target by the key its platform chain was started with: one of
/// other servers is refused, whatever its paths say, before and after the import.
#[test]
fn a_config_of_another_deployment_is_refused() {
    let place = sqlite();
    let before = target_bytes(&place);
    let platform = place.root.join("keys/platform/signing.pem");
    let own = std::fs::read(&platform).unwrap();
    std::fs::write(&platform, key().private_key_pem()).unwrap();
    for dry in [&[][..], &["--dry-run"]] {
        let a = place.run(dry);
        refusal(&a, codes::CONFIG_MISMATCH);
        assert!(text(&a).contains(&place.platform.key_id()), "{a:?}");
    }
    assert_eq!(target_bytes(&place), before);
    std::fs::write(&platform, &own).unwrap();
    assert_eq!(place.run(&[]).json["written"], true);
    std::fs::write(&platform, key().private_key_pem()).unwrap();
    refusal(&place.run(&[]), codes::CONFIG_MISMATCH);
}

/// A key of the source that a tenant got after the import, the imported one or another: run
/// again, the command still answers with the lines, and says whose key it is.
#[test]
fn a_source_key_given_to_a_tenant_since_is_a_warning() {
    for name in ["gamma", "acme"] {
        a_source_key_in_the_directory_of(name);
    }
}

fn a_source_key_in_the_directory_of(name: &str) {
    let place = sqlite();
    let first = place.run(&[]);
    assert!(text(&first).contains("none of them signed the source"));
    let dir = place.root.join("keys").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("signing.pem"), place.source_key.private_key_pem()).unwrap();
    let again = place.run(&[]);
    assert_eq!(again.outcome, Outcome::Ok);
    assert_eq!(again.json["config_lines"], first.json["config_lines"]);
    let w = again.json["warnings"][0].as_str().unwrap();
    assert!(
        w.contains(&place.source_key.key_id()) && w.contains(&format!("tenant `{name}`")),
        "{w}"
    );
    let t = text(&again);
    assert!(t.contains(w), "{t}");
    assert!(!t.contains("none of them signed the source"), "{t}");
}

/// The flags: each is needed, one target, and no flag for a batch.
#[test]
fn the_flags_are_checked() {
    let full = [
        "attenuo",
        "tenant",
        "import",
        "--from",
        "s",
        "--as",
        "gamma",
        "--jwks",
        "k",
        "--config",
        "c",
        "--db",
        "t",
        "--operator",
        "ops",
    ];
    assert!(Cli::try_parse_from(full).is_ok());
    for at in (3..full.len()).step_by(2) {
        let mut argv = full.to_vec();
        argv.drain(at..at + 2);
        assert!(Cli::try_parse_from(&argv).is_err(), "{argv:?}");
    }
    for more in [
        &["--url", "postgres://u@h/d"][..],
        &["--batch-rows", "10"],
        &["--max-rows", "0"],
    ] {
        let argv = full.iter().chain(more);
        assert!(Cli::try_parse_from(argv).is_err(), "{more:?}");
    }
}

/// A build without Postgres support says so for `--url`, as an error: exit status 1.
#[cfg(not(feature = "postgres"))]
#[test]
fn a_url_needs_a_build_with_postgres() {
    let place = Place::new(
        |_| vec!["--url".into(), "postgres://u@h/d".into()],
        |_| "[store]\nbackend = \"postgres\"\nurl = \"postgres://u@h/d\"\n".into(),
    );
    let e = place.try_run(&[], &["--dry-run"]).unwrap_err().to_string();
    assert!(e.contains("built without Postgres support"), "{e}");
}

#[cfg(feature = "postgres")]
mod postgres;
