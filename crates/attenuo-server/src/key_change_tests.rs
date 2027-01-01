//! A start on SQLite whose signing key is not the one the log was signed with: the default
//! tenant's chain refuses it, a tenant's holds the tenant, and the ways a key may go.

use std::path::PathBuf;
use std::sync::Arc;

use attenuo_audit::{AuditChainsIn as _, AuditLog as _, AuditSink as _, AuditStore, TenantScoped};
use attenuo_core::{Decision, TenantId};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use super::{CONFIG_SUBJECT, DROP_TOOL, TENANT_AUDIT_KEY_REPLACED};
use crate::config::Config;
use crate::issuer_keys::IssuerKeys;
use crate::state::AppState;
use crate::tenancy::platform::platform_tests::{logged, pending_sqlite_for_tests};

/// A server's files, its config written anew for each start.
struct Bed {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    /// The bearer of `[admin] token`.
    admin: String,
    /// More of `[issuer]`.
    issuer: String,
    /// More of `[tenancy]`; `None`: tenancy is off.
    tenancy: Option<String>,
    every: u64,
}

struct Server {
    app: axum::Router,
    state: Arc<AppState>,
    admin: String,
}

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn new_key() -> (String, String) {
    let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    (key.key_id(), key.private_key_pem().to_string())
}

impl Bed {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["tenants", "keys", "store"] {
            std::fs::create_dir(root.join(d)).unwrap();
        }
        Self {
            _tmp: tmp,
            root,
            admin: uuid::Uuid::new_v4().simple().to_string().repeat(2),
            issuer: String::new(),
            tenancy: None,
            every: 1000,
        }
    }

    /// Tenancy on, with the enabled tenants `names`.
    fn with_tenants(names: &[&str]) -> Self {
        let mut bed = Self::new();
        pending_sqlite_for_tests(&mut Config::default(), &bed.root.join("store"));
        bed.tenancy = Some(String::new());
        for name in names {
            bed.tenant(name, true);
        }
        bed
    }

    fn tenant(&self, name: &str, enabled: bool) {
        let dir = self.root.join("tenants").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tenant.toml"), format!("enabled = {enabled}\n")).unwrap();
    }

    /// A new key in the file `name`; its kid.
    fn key(&self, name: &str) -> String {
        let (kid, pem) = new_key();
        std::fs::write(self.root.join(name), pem).unwrap();
        kid
    }

    fn at(&self, name: &str) -> String {
        self.root.join(name).display().to_string()
    }

    /// The tenant's signing key replaced by a new one, its old file at `kept` below its key
    /// directory when there is one. The new kid.
    fn replace_tenant_key(&self, name: &str, kept: Option<&str>) -> String {
        let dir = self.root.join("keys").join(name);
        let file = dir.join("signing.pem");
        if let Some(kept) = kept {
            let to = dir.join(kept);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            private(to.parent().unwrap(), 0o700);
            std::fs::copy(&file, &to).unwrap();
            private(&to, 0o600);
        }
        let (kid, pem) = new_key();
        std::fs::write(&file, pem).unwrap();
        kid
    }

    fn write_config(&self) -> PathBuf {
        let tenancy = self.tenancy.as_ref().map_or_else(String::new, |more| {
            format!(
                "[tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
                 egress_allow = [\"*.example\"]\n{more}\n",
                self.at("tenants"),
                self.at("keys"),
            )
        });
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n\
             [audit]\nsqlite_path = {:?}\ncheckpoint_every = {}\n\
             [issuer]\nissuer = \"https://attenuo.example\"\n{}\n{tenancy}",
            self.admin,
            self.at("store/audit.db"),
            self.every,
            self.issuer,
        );
        let path = self.root.join("attenuo.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn try_start(&self) -> anyhow::Result<Server> {
        let config = Config::load(&self.write_config())?;
        let state = Arc::new(AppState::from_config(&config)?);
        Ok(Server {
            app: crate::router(Arc::clone(&state), Vec::new(), &config),
            state,
            admin: self.admin.clone(),
        })
    }

    fn start(&self) -> Server {
        self.try_start().expect("the server starts")
    }

    /// Why the start is refused.
    fn refused(&self) -> String {
        match self.try_start() {
            Ok(_) => panic!("the server starts"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// The signing key in the file `name`, with `more` lines of `[issuer]`.
    fn signs_with(&mut self, name: &str, more: &str) {
        self.issuer = format!("private_key_pem_path = {:?}\n{more}", self.at(name));
    }

    /// What the file holds: rows and checkpoints of every chain.
    fn rows(&self) -> Vec<i64> {
        let c = self.db();
        ["audit", "checkpoints", "tenant_audit", "tenant_checkpoints"]
            .iter()
            .map(|t| {
                c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
                    .unwrap()
            })
            .collect()
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.root.join("store/audit.db")).unwrap()
    }
}

fn private(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _ = (path, mode);
}

impl Server {
    fn audit(&self) -> &dyn AuditStore {
        &**self.state.unscoped_audit()
    }

    /// `n` records in the chain of `of`.
    fn records(&self, of: &TenantId, n: usize) {
        for i in 0..n {
            let record = crate::routes::admin_record_by(
                "urn:attenuo:admin".into(),
                "admin.test.activity",
                Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                json!({ "i": i }),
                self.state.now(),
            );
            super::append_to(self.audit(), of, record).unwrap();
        }
    }

    /// `n` records and a checkpoint of the head, as a clean stop leaves them.
    fn used(&self, of: &TenantId, n: usize) {
        self.records(of, n);
        super::sign_head(self.audit(), of).unwrap();
        assert_eq!(self.newest(of).0, self.head(of));
    }

    fn head(&self, of: &TenantId) -> u64 {
        if of.is_default() {
            self.audit().head().unwrap().map_or(0, |e| e.seq)
        } else {
            self.audit().chain_head(of).unwrap().map_or(0, |e| e.seq)
        }
    }

    /// The seq and the kid of the newest checkpoint.
    fn newest(&self, of: &TenantId) -> (u64, String) {
        let page = if of.is_default() {
            self.audit().checkpoints_before(u64::MAX, 1).unwrap()
        } else {
            self.audit()
                .chain_checkpoints_before(of, u64::MAX, 1)
                .unwrap()
        };
        (page[0].seq, page[0].kid.clone())
    }

    /// The seqs of the records of [`DROP_TOOL`], with their subjects.
    fn drops(&self, of: &TenantId) -> Vec<(u64, String)> {
        let all = if of.is_default() {
            self.audit().range(1, 10_000).unwrap()
        } else {
            self.audit().chain_range(of, 1, 10_000).unwrap()
        };
        all.into_iter()
            .filter(|e| e.record.tool == DROP_TOOL)
            .map(|e| (e.seq, e.record.originating_subject))
            .collect()
    }

    async fn post(&self, path: &str, body: &str) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header("authorization", format!("Bearer {}", self.admin))
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 22)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn serves(&self, name: &str) -> bool {
        self.state.tenants().routable(&tenant(name)).is_some()
    }

    /// The code and the text of the hold of the tenant `name`.
    fn hold(&self, name: &str) -> (&'static str, String) {
        let keys = self.state.tenants().keyring();
        let why = keys[name].keys().expect_err("held");
        (why.code(), why.to_string())
    }
}

/// The default tenant.
fn default() -> TenantId {
    TenantId::default_tenant()
}

/// A log signed by the key `old`, with its head signed, and the config naming the key `new`.
fn replaced() -> (Bed, String, String) {
    let mut bed = Bed::new();
    let (old, new) = (bed.key("old.pem"), bed.key("new.pem"));
    bed.signs_with("old.pem", "");
    bed.start().used(&default(), 3);
    bed.signs_with("new.pem", "");
    (bed, old, new)
}

#[test]
fn a_start_refuses_a_key_the_newest_checkpoint_does_not_verify_under() {
    let (mut bed, old, new) = replaced();
    let before = bed.rows();
    let said = bed.refused();
    assert!(
        said.contains(&format!("at seq 3, names kid `{old}`")),
        "{said}"
    );
    assert!(
        said.contains(&format!("the signing key is kid `{new}`")),
        "{said}"
    );
    assert!(said.contains("[issuer] previous_audit_key_paths"), "{said}");
    assert!(said.contains("[issuer] dropped_audit_kids"), "{said}");
    assert_eq!(bed.rows(), before, "nothing is written or signed");
    // The old key among the retired ones, of either list, and the start says that it changed.
    for list in ["previous_audit_key_paths", "previous_key_paths"] {
        let old_file = bed.at("old.pem");
        bed.signs_with("new.pem", &format!("{list} = [{old_file:?}]"));
        let (server, log) = logged(|| bed.start());
        assert!(server.drops(&default()).is_empty());
        assert!(log.contains("the signing key changed since"), "{log}");
        assert!(log.contains(&old) && log.contains(&new), "{log}");
        assert!(!log.contains(&bed.admin));
    }
    // And the old key itself.
    bed.signs_with("old.pem", "");
    let (_, log) = logged(|| bed.start());
    assert!(!log.contains("the signing key changed since"), "{log}");
}

/// The key is asked for before the access of a restored backup is ended: a refused start leaves
/// the mark for the start that takes the key.
#[test]
fn a_start_refused_for_its_key_ends_no_access_of_a_restored_backup() {
    use attenuo_audit::BackupMarkAsk::{EndAccess, Show};
    let (mut bed, old, _) = replaced();
    let db = bed.root.join("store/audit.db");
    bed.db()
        .execute_batch(
            "INSERT INTO leases (tenant, id, expires_at) \
             VALUES ('default', 'l', '2100-01-01T00:00:00Z')",
        )
        .unwrap();
    let live = |bed: &Bed| -> i64 {
        let count = "SELECT count(*) FROM leases WHERE revoked_at IS NULL";
        bed.db().query_row(count, [], |r| r.get(0)).unwrap()
    };
    let mark = attenuo_audit::backup_mark(&db, EndAccess).unwrap().mark;
    assert!(mark.is_some());
    bed.refused();
    assert_eq!(live(&bed), 1);
    assert_eq!(attenuo_audit::backup_mark(&db, Show).unwrap().mark, mark);
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    drop(bed.start());
    assert_eq!(live(&bed), 0);
    assert_eq!(attenuo_audit::backup_mark(&db, Show).unwrap().mark, None);
}

#[test]
fn a_log_with_no_checkpoint_takes_any_key() {
    let mut bed = Bed::new();
    bed.key("old.pem");
    bed.key("new.pem");
    bed.signs_with("old.pem", "");
    bed.start().records(&default(), 3);
    bed.signs_with("new.pem", "");
    let _ = bed.start();
}

#[test]
fn a_start_takes_a_key_for_a_listed_kid_and_records_it() {
    let (mut bed, old, new) = replaced();
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    {
        let (server, log) = logged(|| bed.start());
        // The head had a checkpoint of the old key: the record is what the new key signs.
        assert_eq!(
            server.drops(&default()),
            [(4, CONFIG_SUBJECT.to_owned())],
            "one record"
        );
        assert_eq!(server.newest(&default()), (4, new.clone()));
        assert!(log.contains("dropped_audit_kids lists"), "{log}");
        let record = server.audit().head().unwrap().unwrap().record;
        let arguments = json!({
            "dropped_kid": old,
            "newest_checkpoint_seq": 3,
            "setting": "[issuer] dropped_audit_kids",
            "signing_kid": new,
        });
        let call = attenuo_core::ToolCall::new("attenuo", DROP_TOOL, arguments);
        assert_eq!(record.arguments_digest, call.arguments_digest());
        assert!(server.audit().verify_chain().unwrap().ok);
    }
    // With the entry kept, nothing more is written; the entry's key is named as left out.
    {
        let (server, log) = logged(|| bed.start());
        assert_eq!(server.drops(&default()).len(), 1);
        assert!(
            log.contains("the check of the keys leaves them out"),
            "{log}"
        );
        assert!(!log.contains("`audit verify` reports them"), "{log}");
    }
    // Without it the start passes too, and says that the log holds rows of an unknown key.
    bed.signs_with("new.pem", "");
    let (server, log) = logged(|| bed.start());
    assert_eq!(server.drops(&default()).len(), 1);
    assert!(log.contains("`audit verify` reports them"), "{log}");
    assert!(log.contains(&old), "{log}");
}

/// A chain that takes no ordinary record until its head is signed takes this one: nothing of the
/// new key is in the log before it.
#[test]
fn a_listed_kid_is_recorded_on_a_chain_at_its_bound() {
    let (mut bed, old, new) = replaced();
    bed.signs_with("old.pem", "");
    bed.start().records(&default(), 7);
    bed.every = 4;
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    let server = bed.start();
    assert_eq!(server.drops(&default()), [(11, CONFIG_SUBJECT.to_owned())]);
    assert_eq!(server.newest(&default()), (11, new));
    drop(server);
    bed.signs_with("new.pem", "");
    let _ = bed.start();
}

/// SQL after which `table` takes no record of [`DROP_TOOL`].
fn no_drops(table: &str) -> String {
    format!(
        "CREATE TRIGGER stop_drops BEFORE INSERT ON {table} WHEN NEW.tool = '{DROP_TOOL}' \
         BEGIN SELECT RAISE(ABORT, 'no room for the record'); END"
    )
}

/// The record comes before the new key signs anything, so a chain that does not take it is not
/// signed with that key: the start is refused, a tenant is held, and the next start is asked
/// again.
#[test]
fn a_chain_that_does_not_take_the_record_is_not_signed_with_the_new_key() {
    let signed_by = |bed: &Bed, table: &str, kid: &str| -> i64 {
        bed.db()
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE kid = ?1"),
                [kid],
                |r| r.get(0),
            )
            .unwrap()
    };
    // With checkpoints owed from before, which a signer's first pass signs.
    let (mut bed, old, new) = replaced();
    bed.signs_with("old.pem", "");
    bed.start().records(&default(), 7);
    bed.every = 4;
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    bed.db().execute_batch(&no_drops("audit")).unwrap();
    let said = bed.refused();
    assert!(said.contains("no room for the record"), "{said}");
    assert!(said.contains("[issuer] dropped_audit_kids"), "{said}");
    assert_eq!(signed_by(&bed, "checkpoints", &new), 0);
    bed.db().execute_batch("DROP TRIGGER stop_drops").unwrap();
    let server = bed.start();
    assert_eq!(server.drops(&default()).len(), 1);
    assert_eq!(server.newest(&default()).1, new);
    drop(server);

    let (mut bed, old, new) = replaced_of_acme();
    bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
    bed.db().execute_batch(&no_drops("tenant_audit")).unwrap();
    let server = bed.start();
    assert!(!server.serves("acme") && server.serves("beta"));
    assert_eq!(signed_by(&bed, "tenant_checkpoints", &new), 0);
    drop(server);
    bed.db().execute_batch("DROP TRIGGER stop_drops").unwrap();
    let server = bed.start();
    assert!(server.serves("acme"));
    assert_eq!(server.drops(&tenant("acme")).len(), 1);
    assert_eq!(server.newest(&tenant("acme")).1, new);
}

/// A tenant whose keys hold a listed key is held whatever its chain holds: here the key is in
/// place before the tenant's first start, so the chain has no checkpoint.
#[test]
fn a_tenant_with_no_checkpoint_is_held_for_a_listed_key() {
    let mut bed = Bed::with_tenants(&["acme", "beta"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    let dir = bed.root.join("keys/acme");
    std::fs::create_dir(&dir).unwrap();
    private(&dir, 0o700);
    let (kid, pem) = new_key();
    std::fs::write(dir.join("signing.pem"), pem).unwrap();
    private(&dir.join("signing.pem"), 0o600);
    bed.tenancy = Some(format!("dropped_audit_kids = [{kid:?}]"));
    let server = bed.start();
    let (code, why) = server.hold("acme");
    assert_eq!(code, TENANT_AUDIT_KEY_REPLACED);
    assert!(why.contains(&format!("hold kid `{kid}`")), "{why}");
    assert!(server.serves("beta"));
}

/// `[tenancy] dropped_audit_kids` is one list for the keys of every tenant: it takes more
/// entries than the issuer's.
#[test]
fn the_list_for_the_tenants_takes_more_entries() {
    let kids = |n: usize| {
        let kids: Vec<String> = (0..n).map(|i| format!("{i:022}")).collect();
        format!("dropped_audit_kids = {kids:?}")
    };
    let mut bed = Bed::with_tenants(&["acme"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", &kids(64));
    bed.tenancy = Some(kids(4096));
    assert!(bed.start().serves("acme"));
    bed.tenancy = Some(kids(4097));
    let said = bed.refused();
    assert!(said.contains("more than 4096 kids"), "{said}");
    bed.tenancy = Some(String::new());
    bed.signs_with("issuer.pem", &kids(65));
    let said = bed.refused();
    assert!(said.contains("more than 64 kids"), "{said}");
}

#[test]
fn a_listed_kid_does_not_let_another_key_go() {
    let (mut bed, old, new) = replaced();
    let other = new_key().0;
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{other:?}]"));
    let said = bed.refused();
    assert!(said.contains(&format!("names kid `{old}`")), "{said}");
    // A key that is among the keys read cannot be listed, whatever the log holds.
    for file in ["new.pem", "old.pem"] {
        let old_file = bed.at("old.pem");
        let listed = if file == "new.pem" { &new } else { &old };
        bed.signs_with(
            "new.pem",
            &format!("previous_key_paths = [{old_file:?}]\ndropped_audit_kids = [{listed:?}]"),
        );
        let said = bed.refused();
        assert!(
            said.contains(&format!(
                "[issuer] dropped_audit_kids lists kid `{listed}`, which is among the keys read"
            )),
            "{said}"
        );
    }
    bed.signs_with("new.pem", "dropped_audit_kids = [\"short\"]");
    let said = bed.refused();
    assert!(
        said.contains("dropped_audit_kids[0] is not a kid"),
        "{said}"
    );
}

/// A checkpoint that names a key at hand and does not verify is not a changed key: no list lets
/// it pass. One that names a listed key cannot be checked, and is passed by its name.
#[test]
fn a_newest_checkpoint_that_does_not_verify_under_its_own_key_refuses_the_start() {
    let (mut bed, old, _) = replaced();
    let other = "A".repeat(86);
    bed.db()
        .execute("UPDATE checkpoints SET signature = ?1", [&other])
        .unwrap();
    bed.signs_with("old.pem", "");
    let said = bed.refused();
    assert!(said.contains("was changed or damaged"), "{said}");
    assert!(!said.contains("dropped_audit_kids"), "{said}");
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    assert_eq!(bed.start().drops(&default()).len(), 1);
}

/// With no key file each start makes a key of its own, so nothing could verify the log of the
/// start before: it starts, and says so.
#[test]
fn a_start_with_a_key_of_its_own_says_what_that_costs() {
    let bed = Bed::new();
    bed.start().used(&default(), 2);
    let (server, log) = logged(|| bed.start());
    assert!(
        log.contains("each start signs the audit log with a new key"),
        "{log}"
    );
    assert!(server.drops(&default()).is_empty());
}

/// Older rows of a key that is not listed, below a newer checkpoint: a warning, as an install
/// whose key was replaced long ago has it. The anchor the log starts from is named apart.
#[test]
fn other_unknown_keys_are_named_and_stop_nothing() {
    let (mut bed, old, new) = replaced();
    let old_file = bed.at("old.pem");
    bed.signs_with(
        "new.pem",
        &format!("previous_audit_key_paths = [{old_file:?}]"),
    );
    bed.start().used(&default(), 2);
    bed.signs_with("new.pem", "");
    let (server, log) = logged(|| bed.start());
    assert!(log.contains(&format!("kids=[\"{old}\"]")), "{log}");
    assert!(log.contains("anchor_kid=None"), "{log}");
    assert_eq!(server.newest(&default()), (5, new));
    drop(server);
    bed.db()
        .execute(
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             at, kid, signature, state) \
             SELECT 1, a.entry_hash, 2, b.entry_hash, a.at, ?1, 'x', 'done' \
             FROM audit a, audit b WHERE a.seq = 1 AND b.seq = 2",
            [&old],
        )
        .unwrap();
    let (_, log) = logged(|| bed.start());
    assert!(
        log.contains(&format!("anchor_kid=Some(\"{old}\")")),
        "{log}"
    );
}

/// The reload's own record may be signed with the key that goes: what the next start compares
/// is still one of the new key, also when the server stops right after the answer.
#[tokio::test]
async fn a_reload_that_drops_a_key_leaves_a_log_the_next_start_takes() {
    for every in [1, 1000] {
        let (mut bed, old, new) = replaced();
        bed.every = every;
        bed.signs_with("old.pem", "");
        let server = bed.start();
        bed.signs_with("new.pem", "");
        bed.write_config();
        let (status, body) = server.post("/admin/keys/reload", "{}").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let flags = r#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#;
        let (status, body) = server.post("/admin/keys/reload", flags).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (seq, kid) = server.newest(&default());
        assert_eq!(kid, new, "{body}");
        // The reload's record is in the log below the signature.
        let reload = body["audit_id"].as_str().unwrap();
        let entries = server.audit().range(1, 100).unwrap();
        let at = entries.iter().find(|e| e.record.id.to_string() == reload);
        assert!(at.unwrap().seq <= seq);
        drop(server);
        let (_, log) = logged(|| bed.start());
        assert!(log.contains(&old), "{log}");
    }
}

/// A key the file lists as dropped needs no flag at a reload, then or later; one that is not
/// listed does.
#[tokio::test]
async fn a_reload_leaves_a_listed_kid_out_of_its_check() {
    let (mut bed, old, new) = replaced();
    let old_file = bed.at("old.pem");
    bed.signs_with("new.pem", &format!("previous_key_paths = [{old_file:?}]"));
    let server = bed.start();
    assert_eq!(server.newest(&default()).1, old);
    bed.signs_with("new.pem", "");
    bed.write_config();
    let (status, body) = server.post("/admin/keys/reload", "{}").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "keys_reload_drops_audit_key", "{body}");
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{old:?}]"));
    bed.write_config();
    for _ in 0..2 {
        let (status, body) = server.post("/admin/keys/reload", "{}").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let said = body["warnings"].to_string();
        assert!(
            said.contains(&format!("the check of the keys left out kid `{old}`")),
            "{said}"
        );
        assert_eq!(server.newest(&default()).1, new);
    }
    // Listed and among the keys read.
    bed.signs_with("new.pem", &format!("dropped_audit_kids = [{new:?}]"));
    bed.write_config();
    let (status, body) = server.post("/admin/keys/reload", "{}").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "keys_config_invalid", "{body}");
}

/// `acme` and `beta`, both used, `acme`'s signing key replaced; the old and the new kid.
fn replaced_of_acme() -> (Bed, String, String) {
    let mut bed = Bed::with_tenants(&["acme", "beta"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    let old = {
        let server = bed.start();
        server.used(&tenant("acme"), 3);
        server.used(&tenant("beta"), 3);
        server.newest(&tenant("acme")).1
    };
    let new = bed.replace_tenant_key("acme", None);
    (bed, old, new)
}

#[tokio::test]
async fn a_tenant_with_a_replaced_key_is_held_and_the_others_are_served() {
    let (bed, old, new) = replaced_of_acme();
    let before = bed.rows();
    let (server, log) = logged(|| bed.start());
    assert!(!server.serves("acme") && server.serves("beta"));
    let (code, why) = server.hold("acme");
    assert_eq!(code, TENANT_AUDIT_KEY_REPLACED);
    assert!(
        why.contains(&format!("at seq 3, names kid `{old}`")),
        "{why}"
    );
    assert!(
        why.contains(&format!("signing key is kid `{new}`")),
        "{why}"
    );
    assert!(log.contains(TENANT_AUDIT_KEY_REPLACED), "{log}");
    assert_eq!(server.audit().chain_signer_kid(&tenant("acme")), None);
    assert_eq!(bed.rows(), before, "its chain is as it was");
    // No caller reaches its keys reload: its routes are those of no tenant.
    let flag = r#"{"allow_drop_audit_key": true}"#;
    let (status, _) = server.post("/t/acme/admin/keys/reload", flag).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A reload of the tenants holds it again, until the old key is back.
    let (status, body) = server.post("/admin/tenants/reload", "{}").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["held"],
        json!([{ "name": "acme", "code": TENANT_AUDIT_KEY_REPLACED }]),
        "{body}"
    );
    drop(server);
}

#[tokio::test]
async fn a_held_tenant_is_served_once_its_old_key_is_a_retired_one() {
    let mut bed = Bed::with_tenants(&["acme"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    let acme = tenant("acme");
    bed.start().used(&acme, 3);
    let dir = bed.root.join("keys/acme");
    let kept = std::fs::read(dir.join("signing.pem")).unwrap();
    let new = bed.replace_tenant_key("acme", None);
    let server = bed.start();
    assert!(!server.serves("acme"));
    std::fs::create_dir_all(dir.join("previous")).unwrap();
    private(&dir.join("previous"), 0o700);
    std::fs::write(dir.join("previous/old.pem"), kept).unwrap();
    private(&dir.join("previous/old.pem"), 0o600);
    let (status, body) = server.post("/admin/tenants/reload", "{}").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(server.serves("acme"), "{body}");
    assert_eq!(server.audit().chain_signer_kid(&acme), Some(new));
    assert!(server.drops(&acme).is_empty());
}

#[tokio::test]
async fn a_start_takes_a_tenants_key_for_a_listed_kid_and_records_it() {
    let (mut bed, old, new) = replaced_of_acme();
    let acme = tenant("acme");
    bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
    {
        let server = bed.start();
        assert!(server.serves("acme") && server.serves("beta"));
        assert_eq!(server.drops(&acme), [(4, CONFIG_SUBJECT.to_owned())]);
        assert_eq!(server.newest(&acme), (4, new.clone()));
        let record = server.audit().chain_head(&acme).unwrap().unwrap().record;
        let arguments = json!({
            "dropped_kid": old,
            "newest_checkpoint_seq": 3,
            "setting": "[tenancy] dropped_audit_kids",
            "signing_kid": new,
        });
        let call = attenuo_core::ToolCall::new("attenuo", DROP_TOOL, arguments);
        assert_eq!(record.arguments_digest, call.arguments_digest());
        assert!(server.drops(&tenant("beta")).is_empty());
        assert!(server.drops(&default()).is_empty());
        assert!(server.audit().chain_verify(&acme).unwrap().ok);
        // Its own keys reload does not ask for the listed key either.
        let keys = &server.state;
        let answer = crate::tenancy::key_reload::reload_tenant_keys(
            keys,
            "acme",
            crate::takeover::who(),
            crate::tenancy::key_reload::TenantKeysReloadBody::default(),
        )
        .await
        .unwrap();
        let said = answer["warnings"].to_string();
        assert!(
            said.contains("[tenancy] dropped_audit_kids lists"),
            "{said}"
        );
    }
    for tenancy in [format!("dropped_audit_kids = [{old:?}]"), String::new()] {
        bed.tenancy = Some(tenancy);
        let server = bed.start();
        assert!(server.serves("acme"));
        assert_eq!(server.drops(&acme).len(), 1);
    }
    // A tenant whose keys hold a listed one is held, and its keys reload is refused.
    let server = bed.start();
    drop(server);
    bed.tenancy = Some(format!("dropped_audit_kids = [{new:?}]"));
    let server = bed.start();
    let (code, why) = server.hold("acme");
    assert_eq!(code, TENANT_AUDIT_KEY_REPLACED);
    assert!(why.contains("[tenancy] dropped_audit_kids lists"), "{why}");
    assert!(server.serves("beta"));
}

/// The chain of a tenant at its bound of unsigned entries takes the record.
#[test]
fn a_tenants_listed_kid_is_recorded_on_a_chain_at_its_bound() {
    let mut bed = Bed::with_tenants(&["acme"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    let acme = tenant("acme");
    let old = {
        let server = bed.start();
        server.used(&acme, 3);
        server.records(&acme, 7);
        server.newest(&acme).1
    };
    let new = bed.replace_tenant_key("acme", None);
    bed.every = 4;
    bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
    let server = bed.start();
    assert_eq!(server.drops(&acme), [(11, CONFIG_SUBJECT.to_owned())]);
    assert_eq!(server.newest(&acme), (11, new));
}

/// A tenant that is disabled while its key is replaced: the tenants reload that enables it holds
/// it, or takes the keys for a listed kid.
#[tokio::test]
async fn a_tenants_reload_that_gives_replaced_keys_holds_the_tenant() {
    for listed in [false, true] {
        let mut bed = Bed::with_tenants(&["acme"]);
        bed.key("issuer.pem");
        bed.signs_with("issuer.pem", "");
        let acme = tenant("acme");
        let old = {
            let server = bed.start();
            server.used(&acme, 2);
            server.newest(&acme).1
        };
        if listed {
            bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
        }
        bed.tenant("acme", false);
        let server = bed.start();
        let new = bed.replace_tenant_key("acme", None);
        bed.tenant("acme", true);
        let (status, body) = server.post("/admin/tenants/reload", "{}").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(server.serves("acme"), listed, "{body}");
        if listed {
            assert_eq!(server.drops(&acme).len(), 1);
            assert_eq!(server.newest(&acme).1, new);
        } else {
            assert_eq!(server.hold("acme").0, TENANT_AUDIT_KEY_REPLACED);
            assert_eq!(server.newest(&acme).1, old);
        }
    }
}

/// A tenants reload, with the signer running: a chain that does not take the record gets no key.
#[tokio::test]
async fn a_tenants_reload_gives_no_key_without_the_record() {
    let (mut bed, old, new) = replaced_of_acme();
    bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
    bed.tenant("acme", false);
    bed.db().execute_batch(&no_drops("tenant_audit")).unwrap();
    let server = bed.start();
    bed.tenant("acme", true);
    let (status, body) = server.post("/admin/tenants/reload", "{}").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!server.serves("acme"), "{body}");
    assert_eq!(server.audit().chain_signer_kid(&tenant("acme")), None);
    assert_eq!(server.newest(&tenant("acme")).1, old);
    bed.db().execute_batch("DROP TRIGGER stop_drops").unwrap();
    let (_, body) = server.post("/admin/tenants/reload", "{}").await;
    assert!(server.serves("acme"), "{body}");
    assert_eq!(server.newest(&tenant("acme")).1, new);
}

/// A tenant that was never used has a checkpoint at seq 0 once it was taken out: it is held to
/// that key as any other.
#[tokio::test]
async fn a_never_used_tenant_is_held_to_the_key_of_its_first_checkpoint() {
    let mut bed = Bed::with_tenants(&["acme"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    let acme = tenant("acme");
    let old = {
        let server = bed.start();
        bed.tenant("acme", false);
        let (status, body) = server.post("/admin/tenants/reload", "{}").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (seq, kid) = server.newest(&acme);
        assert_eq!(seq, 0);
        kid
    };
    bed.tenant("acme", true);
    let new = bed.replace_tenant_key("acme", None);
    assert_eq!(bed.start().hold("acme").0, TENANT_AUDIT_KEY_REPLACED);
    bed.tenancy = Some(format!("dropped_audit_kids = [{old:?}]"));
    let server = bed.start();
    assert!(server.serves("acme"));
    assert_eq!(server.newest(&acme), (1, new));
}

/// A tenant's own reload that drops a key leaves a chain the next start takes, also when its
/// record was signed with the key that went.
#[tokio::test]
async fn a_tenants_reload_that_drops_a_key_leaves_a_chain_the_next_start_takes() {
    for every in [1, 1000] {
        let mut bed = Bed::with_tenants(&["acme"]);
        bed.key("issuer.pem");
        bed.signs_with("issuer.pem", "");
        bed.every = every;
        let acme = tenant("acme");
        let server = bed.start();
        server.used(&acme, 3);
        let new = bed.replace_tenant_key("acme", None);
        let opts = crate::tenancy::key_reload::TenantKeysReloadBody {
            allow_drop_current: true,
            allow_drop_audit_key: true,
            allow_hold_unjudged: false,
        };
        let who = crate::takeover::who();
        let state = &server.state;
        let answer = crate::tenancy::key_reload::reload_tenant_keys(state, "acme", who, opts)
            .await
            .unwrap();
        assert_eq!(server.newest(&acme).1, new, "{answer}");
        drop(server);
        assert!(bed.start().serves("acme"));
    }
}

/// An issuer key, as a node holds it.
fn issuer_keys() -> IssuerKeys {
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    IssuerKeys::new(issuer).unwrap()
}

/// A log at `path` that `keys` signs, with no signer running: it signs when it is asked to.
fn log_of(path: &std::path::Path, keys: &IssuerKeys, every: u64) -> attenuo_audit::SqliteAudit {
    attenuo_audit::SqliteAudit::open(path)
        .unwrap()
        .with_checkpointing(keys.issuer.detached_signer(), every)
}

fn activity() -> attenuo_core::DecisionRecord {
    crate::routes::admin_record_by(
        "urn:attenuo:admin".to_owned(),
        "admin.test.activity",
        Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        json!({}),
        time::OffsetDateTime::now_utc(),
    )
}

/// A newest checkpoint that names a key in force and does not verify under it is damage: a keys
/// reload signs nothing for it, writes no record of a dropped key and warns.
#[test]
fn a_reload_does_not_take_damage_for_a_dropped_key() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.db");
    let keys = issuer_keys();
    let kid = keys.issuer.key_id();
    {
        let log = log_of(&path, &keys, 1000);
        log.append(activity()).unwrap();
        log.checkpoint_signed(time::OffsetDateTime::now_utc())
            .unwrap();
    }
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE checkpoints SET signature = ?1", ["A".repeat(86)])
        .unwrap();
    let log: Arc<dyn AuditStore> = Arc::new(log_of(&path, &keys, 1000));
    let log = TenantScoped::new(default(), log);
    let caller = "urn:attenuo:admin:ops";
    let left = super::settle_reload(&log, &keys.checkpoint_keys, &kid, caller).unwrap_err();
    let said = super::not_settled("a start refuses the keys", &left);
    assert!(
        said.contains(&format!("at seq 1, names kid `{kid}`")),
        "{said}"
    );
    assert!(said.contains("was changed or damaged"), "{said}");
    assert!(said.contains("a start refuses the keys"), "{said}");
    assert_eq!(log.head().unwrap().unwrap().seq, 1, "no record");
}

/// The newest checkpoint of a tenant that was just imported is its source's: the tenant passes,
/// and no line says that its signing key changed.
#[test]
fn the_checkpoint_of_a_source_is_no_change_of_the_tenants_key() {
    let acme = tenant("acme");
    let tmp = tempfile::tempdir().unwrap();
    let (source, own) = (issuer_keys(), issuer_keys());
    let log = log_of(&tmp.path().join("audit.db"), &own, 1000);
    log.chain_set_signer(&acme, Some(source.issuer.detached_signer()))
        .unwrap();
    super::append_to(&log, &acme, activity()).unwrap();
    super::sign_head(&log, &acme).unwrap();
    let judged = |listed: &[String]| {
        let mut rotated = super::Rotated::default();
        let trusts = &source.checkpoint_keys;
        let of = super::of_tenant(&log, &acme, trusts, &own, listed, &mut rotated).unwrap();
        (of, rotated.count)
    };
    let (of, noted) = judged(&[]);
    assert!(matches!(of, super::OfTenant::Passes), "{of:?}");
    assert_eq!(noted, 0);
    // One that does not verify under it is damage, also with the key listed.
    let db = rusqlite::Connection::open(tmp.path().join("audit.db")).unwrap();
    db.execute_batch("DROP TRIGGER tenant_checkpoints_no_update")
        .unwrap();
    let signature = ["A".repeat(86)];
    db.execute("UPDATE tenant_checkpoints SET signature = ?1", signature)
        .unwrap();
    for listed in [vec![], vec![source.issuer.key_id()]] {
        let (of, _) = judged(&listed);
        let super::OfTenant::Replaced(why) = of else {
            panic!("{of:?}");
        };
        assert!(why.contains("changed or damaged"), "{why}");
    }
    assert_eq!(log.chain_head(&acme).unwrap().unwrap().seq, 1, "no record");
}

/// What a reload leaves to do on a log whose head has the old key's checkpoint: a record by the
/// caller, signed with the new key. Once.
#[test]
fn a_reload_settles_a_head_that_the_old_key_signed() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.db");
    let (old, new) = (issuer_keys(), issuer_keys());
    {
        let log = log_of(&path, &old, 1000);
        log.append(activity()).unwrap();
        log.checkpoint_signed(time::OffsetDateTime::now_utc())
            .unwrap();
    }
    let log: Arc<dyn AuditStore> = Arc::new(log_of(&path, &new, 1000));
    let log = TenantScoped::new(default(), log);
    let keys = &new.checkpoint_keys;
    let newest = || log.newest_checkpoint(keys).unwrap().unwrap();
    assert!(newest().refused.is_some());
    for _ in 0..2 {
        let caller = "urn:attenuo:admin:ops";
        assert!(super::settle_reload(&log, keys, &new.issuer.key_id(), caller).is_ok());
        let seen = newest();
        assert_eq!(
            (seen.seq, seen.kid, seen.refused),
            (2, new.issuer.key_id(), None)
        );
        let last = log.head().unwrap().unwrap();
        assert_eq!(last.seq, 2);
        assert_eq!(last.record.tool, DROP_TOOL);
        assert_eq!(last.record.originating_subject, caller);
    }
}

/// Several tenants with a retired key's checkpoint are one line.
#[test]
fn the_tenants_whose_key_changed_are_one_line() {
    let mut bed = Bed::with_tenants(&["acme", "beta"]);
    bed.key("issuer.pem");
    bed.signs_with("issuer.pem", "");
    {
        let server = bed.start();
        server.used(&tenant("acme"), 1);
        server.used(&tenant("beta"), 1);
    }
    for name in ["acme", "beta"] {
        bed.replace_tenant_key(name, Some("previous/old.pem"));
    }
    let (server, log) = logged(|| bed.start());
    assert!(server.serves("acme") && server.serves("beta"));
    assert_eq!(log.matches("their signing key changed since").count(), 1);
    assert!(log.contains("tenants=2"), "{log}");
}
