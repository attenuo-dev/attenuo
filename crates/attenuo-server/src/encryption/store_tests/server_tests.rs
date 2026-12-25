//! The whole server as a release that accepts `[encryption]` will start it: its own start path,
//! a key file, and a store that the command turned encryption on for. The one thing skipped is
//! the refusal of the section.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Condvar;

use attenuo_audit::record_seal::RecordSealing;
use attenuo_audit::{
    enable_encryption_record, AuditEntry, ConsoleLimits, ConsoleSession, SessionPut, SqliteAudit,
    SqliteEncryptionStep,
};
use attenuo_kms::{KeyWrapper, WrapContext, WrapError, Wrapped, KEY_LEN};
use attenuo_policy::OutputLabel;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::time::Instant;
use zeroize::Zeroizing;

use super::*;
use crate::encryption::outage::{KeyFault, KeyState, SETTLED};
use crate::encryption::ring::{MAKE_BACKOFF, REFUSED_FOR};
use crate::encryption::ring_tests::lines_at;
use crate::encryption::service::Encryption;
use attenuo_encryption::build_wrapper;

/// The directory of a key file, apart from the database's.
pub(crate) struct KeyFile {
    dir: tempfile::TempDir,
}

impl KeyFile {
    pub(crate) fn new() -> Self {
        let file = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        file.write(&Self::fresh());
        file
    }

    /// The text of a new key.
    pub(crate) fn fresh() -> String {
        let mut key = [0u8; 32];
        for part in key.chunks_mut(16) {
            part.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        }
        STANDARD.encode(key)
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.dir.path().join("kek.b64")
    }

    pub(crate) fn write(&self, text: &str) {
        let next = self.dir.path().join("next");
        std::fs::write(&next, text).unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(next, self.path()).unwrap();
    }

    pub(crate) fn read(&self) -> String {
        std::fs::read_to_string(self.path()).unwrap()
    }

    pub(crate) fn deployment(&self) -> Deployment {
        let section = format!("backend = \"file\"\nkey_path = {:?}\n", self.path());
        Deployment {
            section: Some(toml::from_str(&section).unwrap()),
            ..Deployment::default()
        }
    }
}

/// Turn encryption on for a new store in `dir`, as `attenuo store enable-encryption` does.
pub(crate) fn enabled_store(d: &Deployment) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = Server::database(&dir);
    drop(SqliteAudit::open(&path).unwrap());
    drop(SqliteLeaseStore::open(&path).unwrap());
    attenuo_audit::read_as_sealed_build_for_tests(&path);
    let section = d.section.as_ref().unwrap();
    let of_section = || build_wrapper(section).unwrap();
    let kek = d.service.clone().unwrap_or_else(of_section);
    let step = SqliteEncryptionStep::begin(path.as_ref()).unwrap();
    step.passed().unwrap();
    let (id, now) = (uuid::Uuid::new_v4(), OffsetDateTime::now_utc());
    let record = enable_encryption_record("ops", kek.backend(), kek.key_ref(), id, now).unwrap();
    assert!(step.record(record).unwrap());
    let log = Arc::new(SqliteAudit::open(&path).unwrap());
    let rows = SqliteLeaseStore::open_for_key_rows(&path, Default::default()).unwrap();
    let keys = Encryption::new(section, kek, d.clock.clone(), "command").unwrap();
    let weak: Weak<dyn attenuo_audit::record_seal::ChainKeyRecords> = Arc::downgrade(&log) as _;
    keys.keep_first_keys_in(Arc::new(rows), weak).unwrap();
    let sealer = ValueSealing::tenant(&keys, &TenantId::default_tenant()).unwrap();
    assert!(step.seal_hmac_keys(&*sealer).unwrap());
    dir
}

impl Server {
    pub(super) fn keys(&self) -> &Encryption {
        self.state.encryption().keys().expect("[encryption]")
    }

    /// One run of the timer.
    pub(super) async fn tick(&self) {
        let keys = self.keys().clone();
        tokio::task::spawn_blocking(move || keys.run())
            .await
            .unwrap();
    }

    fn entries(&self) -> Vec<AuditEntry> {
        self.state.unscoped_audit().range(1, 1000).unwrap()
    }

    /// The tools of the records about the keys, but those of keys taken into use.
    pub(super) fn key_states(&self) -> Vec<String> {
        let tools = self.entries().into_iter().map(|e| e.record.tool);
        tools.filter(|t| t.starts_with("encryption.key_")).collect()
    }

    /// The rows of the keys: how many there are.
    pub(super) fn key_rows(&self) -> usize {
        let count = self.stored("SELECT CAST(count(*) AS TEXT) FROM encryption_keys");
        count.parse().unwrap()
    }

    /// The key service of a running server has another key than the store's, for a long time and
    /// with requests: nothing is made or sealed with it, no record says that the keys are back,
    /// and readiness names it.
    pub(super) async fn keeps_off_another_key(&self, d: &Deployment, token: &str) {
        let (rows, states) = (self.key_rows(), self.key_states());
        for _ in 0..3 {
            d.clock.advance(MAKE_BACKOFF + SETTLED);
            self.tick().await;
            assert_eq!(self.keys().state(), KeyState::Down(KeyFault::WrongKey));
            let v = self.read_web(token, "x").await;
            assert_eq!(
                v["error"]["data"]["reason"], "encryption_key_unavailable",
                "{v}"
            );
            assert!(self.entries().last().unwrap().is_header_only());
            let (status, v) = self.admin("/readyz", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
            assert_eq!(v["checks"]["encryption"], "wrong_key", "{v}");
        }
        assert_eq!((self.key_rows(), self.key_states()), (rows, states));
    }

    /// The right key is back: the server goes on by itself, and records the end of the outage.
    pub(super) async fn goes_on(&self, d: &Deployment, token: &str) {
        d.clock.advance(MAKE_BACKOFF);
        self.tick().await;
        assert_eq!(self.keys().state(), KeyState::Up);
        let (_, v) = self.admin("/readyz", None).await;
        assert_eq!(v["checks"]["encryption"], "ok", "{v}");
        let v = self.read_web(token, "x").await;
        assert!(v.get("result").is_some(), "{v}");
        d.clock.advance(SETTLED);
        self.tick().await;
        let states = self.key_states();
        assert_eq!(states.last().unwrap(), "encryption.key_restored");
        let chain = self.state.unscoped_audit().verify_chain().unwrap();
        assert!(chain.ok, "{chain:?}");
    }

    /// Whether the database's files hold `text` anywhere.
    fn files_hold(dir: &tempfile::TempDir, text: &str) -> bool {
        ["", "-wal", "-shm"].iter().any(|end| {
            let bytes = std::fs::read(Self::database(dir) + end).unwrap_or_default();
            bytes.windows(text.len()).any(|w| w == text.as_bytes())
        })
    }

    pub(crate) async fn read_web(&self, token: &str, repo: &str) -> Value {
        let params = json!({"name": "read_web", "arguments": {"repo": repo}});
        self.call(token, params).await
    }
}

pub(crate) fn limits() -> ConsoleLimits {
    ConsoleLimits {
        idle_seconds: 3600,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 10,
        max_sessions_per_subject: 10,
        max_pending_logins: 10,
        max_pending_logins_per_client: 10,
    }
}

pub(crate) fn console_session(now: i64) -> ConsoleSession {
    ConsoleSession {
        id_sha256: [7; 32],
        issuer: "https://idp.example".into(),
        subject: "carol-0003".into(),
        display: "Carol Example".into(),
        claims: serde_json::Map::from_iter([("groups".into(), json!(["harbour-admins"]))]),
        role: "admin".into(),
        csrf_sha256: [8; 32],
        auth_time: None,
        acr: None,
        created_at: now,
        last_seen: now,
        expires_at: now + 3600,
        external_id: None,
        client_id: None,
    }
}

/// Calls, an approval, a lease and a console session on a store that is encrypted, a stop, and
/// a restart that opens all of it. Nothing that was said is in the database's files, while the
/// server runs and after it stopped.
#[tokio::test]
async fn a_server_with_a_key_file_keeps_nothing_in_the_clear() {
    let key = KeyFile::new();
    let d = key.deployment();
    let secrets = [
        "alice-0001",
        "harbour-7",
        "carol-0003",
        "Carol Example",
        "harbour-admins",
    ];
    let s = Server::start(&d, enabled_store(&d), None).await;
    assert_eq!(s.keys().state(), KeyState::Up);
    let (token, lease) = s.root("alice-0001").await;
    let v = s.read_web(&token, "harbour-7/quay").await;
    assert!(v.get("result").is_some(), "{v}");
    let id = s.gated(&token, "harbour-7/quay").await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let store = s.state.unscoped_leases().clone();
    let put = store
        .console_create_session(&console_session(now), &limits(), now)
        .unwrap();
    assert!(matches!(put, SessionPut::Created { .. }), "{put:?}");
    drop(store);
    // The clear entries are the command's record and those of the keys.
    let clear: Vec<String> = s
        .entries()
        .into_iter()
        .filter(|e| !e.is_sealed())
        .map(|e| e.record.tool)
        .collect();
    assert!(
        clear.iter().all(|t| t.starts_with("encryption.")),
        "{clear:?}"
    );
    for text in secrets {
        assert!(!Server::files_hold(&s.dir, text), "{text}");
    }
    let dir = s.stop().await;
    for text in secrets {
        assert!(!Server::files_hold(&dir, text), "{text} after the stop");
    }

    let s = Server::start(&d, dir, None).await;
    // Found by the tag of the name, the decision and the tool's result.
    let (_, found) = s
        .admin("/admin/audit?subject=alice-0001&tool=read_web", None)
        .await;
    assert_eq!(
        found["entries"].as_array().map(Vec::len),
        Some(2),
        "{found}"
    );
    // The answer is what the chain hashes; the server's keys open it.
    let of = &found["entries"][0];
    let entry = s.entries().into_iter().find(|e| of["seq"] == e.seq);
    let entry = entry.filter(AuditEntry::is_sealed).unwrap();
    let opened = s.state.unscoped_audit().open_entry(&entry).unwrap();
    assert_eq!(opened.originating_subject, "alice-0001");
    assert_eq!(opened.tool, "read_web");
    let (_, tree) = s.admin(&format!("/admin/leases/{lease}/tree"), None).await;
    assert_eq!(tree["nodes"][0]["subject"], "alice-0001", "{tree}");
    let (_, seen) = s.admin(&format!("/admin/approvals/{id}"), None).await;
    assert_eq!(
        seen["call"]["arguments"]["repo"], "harbour-7/quay",
        "{seen}"
    );
    let store = s.state.unscoped_leases().clone();
    let session = store
        .console_peek_session(&[7; 32], &limits(), now + 1)
        .unwrap()
        .expect("the console session");
    assert_eq!(session.subject, "carol-0003");
    assert_eq!(session.claims["groups"], json!(["harbour-admins"]));
    drop(store);
    let (status, _) = s.renew(&token).await;
    assert_eq!(status, StatusCode::OK);
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    s.stop().await;
}

/// The key file taken away under a running server: once the cache lets the keys go, calls are
/// denied with a record that holds its header only, and a lease is revoked. Once the file is
/// back everything works again. The outage has its records, one at its start and one at its end,
/// and one that comes and goes is one outage.
#[tokio::test]
async fn an_outage_of_the_key_is_recorded_once_and_ends() {
    let key = KeyFile::new();
    let d = key.deployment();
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, lease) = s.root("alice-0001").await;
    let text = key.read();
    let took_away = Duration::from_secs(7 * 24 * 3600);
    std::fs::remove_file(key.path()).unwrap();
    d.clock.advance(took_away);
    let v = s.read_web(&token, "x").await;
    assert_eq!(
        v["error"]["data"]["reason"], "encryption_key_unavailable",
        "{v}"
    );
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Withdrawn));
    assert!(s.entries().last().unwrap().is_header_only());
    let revoke = format!("/admin/leases/{lease}/revoke");
    let (status, v) = s.admin(&revoke, Some(json!({"reason": "left"}))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let shown = s.state.metrics.render();
    for kind in ["denial", "revocation"] {
        let line = format!("encryption_header_only_records_total{{kind=\"{kind}\"}} 1\n");
        assert!(shown.contains(&line), "{line}");
    }
    for _ in 0..3 {
        s.tick().await;
    }
    assert_eq!(s.key_states(), ["encryption.key_withdrawn"]);

    // Back, gone, and back before it was back for a minute.
    for back in [true, false, true] {
        match back {
            true => key.write(&text),
            false => std::fs::remove_file(key.path()).unwrap(),
        }
        d.clock.advance(if back { MAKE_BACKOFF } else { took_away });
        s.tick().await;
        assert_eq!(s.keys().state() == KeyState::Up, back);
    }
    d.clock.advance(Duration::from_secs(59));
    s.tick().await;
    assert_eq!(s.key_states().len(), 1);
    d.clock.advance(Duration::from_secs(1));
    for _ in 0..3 {
        s.tick().await;
    }
    let states = ["encryption.key_withdrawn", "encryption.key_restored"];
    assert_eq!(s.key_states(), states);
    let (token, _) = s.root("bob-0002").await;
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    s.stop().await;
}

/// A server that starts with its key file missing runs, denies calls, writes that the key was
/// withdrawn, and works once the file is there.
#[tokio::test]
async fn a_server_starts_without_its_key_and_gets_it_later() {
    let key = KeyFile::new();
    let d = key.deployment();
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    let dir = s.stop().await;
    let text = key.read();
    std::fs::remove_file(key.path()).unwrap();
    let s = Server::start(&d, dir, None).await;
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Withdrawn));
    let v = s.read_web(&token, "x").await;
    assert_eq!(
        v["error"]["data"]["reason"], "encryption_key_unavailable",
        "{v}"
    );
    s.tick().await;
    assert_eq!(s.key_states(), ["encryption.key_withdrawn"]);
    key.write(&text);
    d.clock.advance(MAKE_BACKOFF);
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Up);
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    s.stop().await;
}

/// A server is let in while the key service is out, and the newest data key has no row: once the
/// service is back, calls are denied, readiness says `error`, and no record says that the keys
/// work again. The server goes on by itself when the row is there again.
#[tokio::test]
async fn a_server_let_in_during_an_outage_finds_a_changed_store_later() {
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let dir = enabled_store(&d);
    // So that the server's own keys are newer than the one the HMAC keys are sealed under.
    d.clock.advance(Duration::from_secs(1));
    let s = Server::start(&d, dir, None).await;
    let (token, _) = s.root("alice-0001").await;
    let dir = s.stop().await;
    let newest: String = {
        let db = rusqlite::Connection::open(Server::database(&dir)).unwrap();
        let sql = "SELECT dek_id FROM encryption_keys WHERE purpose = 'dek' \
                   ORDER BY created_at DESC LIMIT 1";
        let newest = db.query_row(sql, [], |r| r.get(0)).unwrap();
        let sql = "UPDATE encryption_keys SET dek_id = 'gone' WHERE dek_id = ?1";
        assert_eq!(db.execute(sql, [&newest]).unwrap(), 1);
        newest
    };
    service.turn(Some(WrapErrorKind::Unavailable));
    let s = Server::start(&d, dir, None).await;
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));
    service.turn(None);
    for _ in 0..2 {
        d.clock.advance(MAKE_BACKOFF + SETTLED);
        s.tick().await;
        assert_eq!(s.keys().state(), KeyState::Down(KeyFault::StoreChanged));
        let (status, v) = s.admin("/readyz", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert_eq!(v["checks"]["encryption"], "error", "{v}");
        let v = s.read_web(&token, "x").await;
        assert!(v.get("result").is_none(), "{v}");
        assert_eq!(s.key_states(), ["encryption.key_unreachable"]);
    }
    let back = format!("UPDATE encryption_keys SET dek_id = '{newest}' WHERE dek_id = 'gone'");
    assert_eq!(s.change(&back), 1);
    s.goes_on(&d, &token).await;
    s.stop().await;
}

/// Another key file is put in place while the server is without its key: after the key was taken
/// away from a running server, and after a start without it. The server keeps off it, and works
/// again once the right file is there, with no restart.
#[tokio::test]
async fn another_key_file_put_in_place_is_not_used_and_the_right_one_is() {
    let key = KeyFile::new();
    let d = key.deployment();
    let mut s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    let right = key.read();
    for restarted in [false, true] {
        if restarted {
            let dir = s.stop().await;
            std::fs::remove_file(key.path()).unwrap();
            s = Server::start(&d, dir, None).await;
        } else {
            std::fs::remove_file(key.path()).unwrap();
            d.clock.advance(Duration::from_secs(7 * 24 * 3600));
            s.read_web(&token, "x").await;
        }
        s.tick().await;
        assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Withdrawn));
        assert_eq!(s.key_states().last().unwrap(), "encryption.key_withdrawn");
        key.write(&KeyFile::fresh());
        s.keeps_off_another_key(&d, &token).await;
        key.write(&right);
        s.goes_on(&d, &token).await;
    }
    s.stop().await;
}

/// The key service of a key file, which a test can have fail, or hang.
pub(crate) struct Switched {
    inner: Arc<dyn KeyWrapper>,
    fault: Mutex<Option<WrapErrorKind>>,
    /// Whether it hangs, and how many calls wait for it.
    hangs: Mutex<(bool, usize)>,
    answers: Condvar,
}

impl Switched {
    pub(crate) fn of(d: &Deployment) -> Arc<Self> {
        Arc::new(Self {
            inner: build_wrapper(d.section.as_ref().unwrap()).unwrap(),
            fault: Mutex::default(),
            hangs: Mutex::default(),
            answers: Condvar::new(),
        })
    }

    pub(crate) fn turn(&self, fault: Option<WrapErrorKind>) {
        *self.fault.lock().unwrap() = fault;
    }

    /// From now on, whether a call gets no answer until its deadline.
    pub(super) fn hang(&self, hangs: bool) {
        self.hangs.lock().unwrap().0 = hangs;
        self.answers.notify_all();
    }

    /// The calls that wait for an answer now.
    pub(super) fn waiting(&self) -> usize {
        self.hangs.lock().unwrap().1
    }

    fn answer(&self, deadline: Instant) -> Result<&dyn KeyWrapper, WrapError> {
        let mut hangs = self.hangs.lock().unwrap();
        hangs.1 += 1;
        let left = deadline.saturating_duration_since(Instant::now());
        let waited = self.answers.wait_timeout_while(hangs, left, |h| h.0);
        let (mut hangs, timed_out) = waited.unwrap();
        hangs.1 -= 1;
        drop(hangs);
        if timed_out.timed_out() {
            return Err(WrapError::new(WrapErrorKind::Timeout, "no answer"));
        }
        match *self.fault.lock().unwrap() {
            Some(kind) => Err(WrapError::new(kind, "turned off")),
            None => Ok(&*self.inner),
        }
    }
}

impl KeyWrapper for Switched {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.answer(deadline)?.wrap(key, ctx, deadline)
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.answer(deadline)?.unwrap(wrapped, ctx, deadline)
    }
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.answer(deadline)?.rewrap(wrapped, ctx, deadline)
    }
}

/// A key service that is out: the keys kept from before serve for a while, and readiness says
/// so; then nothing can be sealed, and the server is not ready. A key that is withdrawn during
/// the same outage has a record of its own. A restart during the outage does not record it
/// again, and the end of the outage is recorded by the process that sees it.
/// The metrics show the calls that failed.
#[tokio::test]
async fn a_key_service_that_is_out_shows_in_readiness_and_the_metrics() {
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    let (status, v) = s.admin("/readyz", None).await;
    assert_eq!(
        (status, &v["checks"]["encryption"]),
        (StatusCode::OK, &json!("ok")),
        "{v}"
    );

    let of_the_keys = |shown: &str| -> BTreeMap<String, u64> {
        let named = [
            "dek_age_seconds",
            "dek_seals",
            "index_key_age_seconds",
            "index_keys",
        ];
        let value = |name: &str| {
            let line = format!("attenuo_encryption_{name} ");
            let value = shown.lines().find_map(|l| l.strip_prefix(&line))?;
            Some((name.to_owned(), value.parse().unwrap()))
        };
        named.into_iter().filter_map(value).collect()
    };
    s.tick().await;
    let before = of_the_keys(&s.state.metrics.render());
    assert!(before["dek_seals"] > 0, "{before:?}");
    assert_eq!(before["index_keys"], 1, "{before:?}");

    // Past `cache_seconds`, and not past `max_unavailable_seconds`.
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(Duration::from_secs(400));
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Degraded);
    let now = of_the_keys(&s.state.metrics.render());
    assert_eq!(now["dek_age_seconds"], before["dek_age_seconds"] + 400);
    assert_eq!(
        now["index_key_age_seconds"],
        before["index_key_age_seconds"] + 400
    );
    let (status, v) = s.admin("/readyz", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["checks"]["encryption"], "degraded", "{v}");
    assert_eq!(v["degraded"], true, "{v}");
    let shown = s.state.metrics.render();
    let failing = |l: &str| l == "attenuo_encryption_kms_failing 1";
    assert!(shown.lines().any(failing), "{shown}");
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    assert!(s.key_states().is_empty(), "no outage yet");

    // Past both.
    d.clock.advance(Duration::from_secs(600));
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));
    let (status, v) = s.admin("/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["checks"]["encryption"], "error", "{v}");
    let shown = s.state.metrics.render();
    // No key is held to seal with, and what the log names is known still.
    let left = of_the_keys(&shown);
    assert_eq!(left, BTreeMap::from([("index_keys".to_owned(), 1)]));
    for line in [
        "attenuo_encryption_kms_failing 1",
        "attenuo_encryption_keys_cached 0",
        "attenuo_encryption_deks_created_total 1",
        "attenuo_encryption_kms_requests_total{backend=\"file\",op=\"unwrap\",result=\"unavailable\"} ",
    ] {
        let of_keys = shown.lines().filter(|l| l.contains("_encryption_"));
        assert!(
            shown.lines().any(|l| l.starts_with(line)),
            "{line}: {:#?}",
            of_keys.collect::<Vec<_>>()
        );
    }
    let mut states = vec!["encryption.key_unreachable"];
    assert_eq!(s.key_states(), states);
    service.turn(Some(WrapErrorKind::KeyDisabled));
    for _ in 0..3 {
        d.clock.advance(MAKE_BACKOFF);
        s.tick().await;
    }
    states.push("encryption.key_withdrawn");
    assert_eq!(s.key_states(), states);

    let s = Server::start(&d, s.stop().await, None).await;
    for _ in 0..3 {
        d.clock.advance(MAKE_BACKOFF);
        s.tick().await;
    }
    assert_eq!(s.key_states(), states, "the same outage");
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);
    s.tick().await;
    d.clock.advance(Duration::from_secs(60));
    s.tick().await;
    states.push("encryption.key_restored");
    assert_eq!(s.key_states(), states);
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    s.stop().await;
}

/// An outage that ends while the server is stopped: the next process, whose keys work from the
/// start, writes its end, once.
#[tokio::test]
async fn an_outage_that_ends_while_no_server_runs_has_its_end_recorded() {
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let s = Server::start(&d, enabled_store(&d), None).await;
    s.root("alice-0001").await;
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(Duration::from_secs(7 * 24 * 3600));
    s.tick().await;
    assert_eq!(s.key_states(), ["encryption.key_unreachable"]);
    let dir = s.stop().await;
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);

    let s = Server::start(&d, dir, None).await;
    assert_eq!(s.keys().state(), KeyState::Up);
    s.tick().await;
    assert_eq!(s.key_states().len(), 1, "not yet: the keys may go again");
    d.clock.advance(Duration::from_secs(60));
    s.tick().await;
    let states = ["encryption.key_unreachable", "encryption.key_restored"];
    assert_eq!(s.key_states(), states);
    // It is over for the next process too.
    let s = Server::start(&d, s.stop().await, None).await;
    d.clock.advance(Duration::from_secs(60));
    s.tick().await;
    assert_eq!(s.key_states(), states);
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    s.stop().await;
}

/// The log and the lease store of a server with the section overwrite what they delete, and
/// those of a server without it do not; the third handle, that of the key rows, is
/// `of_server`'s.
#[tokio::test]
async fn the_stores_of_an_encrypted_server_overwrite_what_they_delete() {
    let key = KeyFile::new();
    let encrypted = key.deployment();
    let clear = Deployment {
        values: Values::Clear,
        ..Deployment::default()
    };
    for (d, dir, on) in [
        (&encrypted, enabled_store(&encrypted), true),
        (&clear, tempfile::tempdir().unwrap(), false),
    ] {
        let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
        let (of_log, of_leases) = (seen.clone(), seen.clone());
        crate::state::AUDIT_FOR_TESTS.set(Some(Box::new(move |log| {
            let set = log.secure_delete_is_on_for_tests().unwrap();
            of_log.lock().unwrap().push(set);
        })));
        crate::state::SHARE_FOR_TESTS.set(Some(Box::new(move |leases, _| {
            let set = leases.secure_delete_is_on_for_tests().unwrap();
            of_leases.lock().unwrap().push(set);
            Arc::new(leases)
        })));
        let mut cfg = Config::default();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
        cfg.audit.sqlite_path = Server::database(&dir);
        drop(d.build(&cfg, ManualClock::new()).unwrap());
        assert_eq!(*seen.lock().unwrap(), [on, on]);
    }
}

/// The start of a server on `dir`, refused.
pub(super) fn refusal(
    d: &Deployment,
    dir: &tempfile::TempDir,
    change: impl FnOnce(&mut Config),
) -> String {
    let mut cfg = Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.audit.sqlite_path = Server::database(dir);
    change(&mut cfg);
    let built = d.build(&cfg, ManualClock::new());
    format!("{:#}", built.map(|_| ()).expect_err("refused"))
}

/// Another key in the key file: the start is refused, and no key is made with it.
#[tokio::test]
async fn a_key_the_store_was_not_wrapped_with_refuses_the_start() {
    let key = KeyFile::new();
    let d = key.deployment();
    let dir = enabled_store(&d);
    let s = Server::start(&d, dir, None).await;
    let rows = s.stored("SELECT CAST(count(*) AS TEXT) FROM encryption_keys");
    let entries = s.entries().len();
    let dir = s.stop().await;
    let right = key.read();
    key.write(&KeyFile::fresh());
    let e = refusal(&d, &dir, |_| {});
    assert!(
        e.contains("is not the one this store's keys were wrapped with"),
        "{e}"
    );
    assert!(e.contains("kek.b64"), "{e}");
    assert!(!e.contains(right.trim()), "{e}");
    key.write(&right);
    let s = Server::start(&d, dir, None).await;
    assert_eq!(
        s.stored("SELECT CAST(count(*) AS TEXT) FROM encryption_keys"),
        rows
    );
    assert_eq!(s.entries().len(), entries);
    s.stop().await;
}

/// A server that seals nothing makes no key: five starts, each held to the store's keys, leave no
/// key row and no entry. The first decision after them makes the data key.
#[tokio::test]
async fn a_start_makes_no_key() {
    let key = KeyFile::new();
    let d = key.deployment();
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (rows, entries) = (s.key_rows(), s.entries().len());
    let mut dir = s.stop().await;
    for _ in 0..5 {
        let s = Server::start(&d, dir, None).await;
        assert_eq!(s.keys().state(), KeyState::Up);
        assert_eq!((s.key_rows(), s.entries().len()), (rows, entries));
        dir = s.stop().await;
    }
    let s = Server::start(&d, dir, None).await;
    s.root("alice-0001").await;
    assert_eq!(s.key_rows(), rows + 1);
    s.stop().await;
}

/// The oldest data key of a store, which the keys of its run limits are sealed under: another key's
/// wrapped bytes put in its row and the right ones back, on either store.
pub(crate) const DAMAGE: &str = "UPDATE encryption_keys SET wrapped = \
    (SELECT wrapped FROM encryption_keys WHERE purpose = 'index' LIMIT 1) WHERE dek_id = ";

/// A lease with a run limit on the values of an argument, whose first call needs a key of the run
/// limits, and one without.
pub(crate) async fn limited_and_not(s: &Server) -> [String; 2] {
    let mint = |tool: Value| {
        let body = json!({
            "subject": "alice-0001",
            "issuer": "https://idp.example",
            "agent": "planner",
            "capabilities": [tool],
        });
        async move {
            let (status, v) = s.admin("/admin/root-token", Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            v["access_token"].as_str().unwrap().to_owned()
        }
    };
    let limits = json!({"calls": 9, "distinct": {"arg": "repo", "max": 3}});
    [
        mint(json!({"server": "github", "tool": "read_web", "limits": limits})).await,
        mint(json!({"server": "github", "tool": "read_web"})).await,
    ]
}

/// The catalog says that `read_web` has the argument the limit is on, and how its results are
/// labelled.
pub(crate) fn with_repo(cfg: &mut Config, output: OutputLabel) {
    let tools = cfg.policy.catalog.get_mut("github").unwrap();
    let repo = attenuo_policy::ArgType::String;
    let mut attrs = attenuo_policy::ToolAttrs::new().with_input("repo", repo);
    attrs.output = output;
    tools.insert("read_web".into(), attrs);
}

/// The data key that the run limits' keys are sealed under is damaged, and the key service gives
/// the others: the server starts and serves, says so once in the log, in readiness and in the
/// metrics, and refuses the calls that need those keys. During an outage it says nothing of them,
/// and it goes on by itself once the row is right.
#[tokio::test]
async fn run_limit_keys_that_do_not_open_are_told_before_a_call_needs_them() {
    let trusted = |cfg: &mut Config| with_repo(cfg, OutputLabel::Trusted);
    let untrusted = |cfg: &mut Config| with_repo(cfg, OutputLabel::Untrusted);
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let dir = enabled_store(&d);
    d.clock.advance(Duration::from_secs(1));
    // A server whose own data key is newer than the one the run limits' keys are sealed under.
    let s = Server::start_with(&d, dir, None, trusted).await;
    let tokens = limited_and_not(&s).await;
    let oldest = "FROM encryption_keys WHERE purpose = 'dek' ORDER BY created_at LIMIT 1";
    let id = s.stored(&format!("SELECT dek_id {oldest}"));
    let right = s.stored(&format!("SELECT hex(wrapped) {oldest}"));
    let dir = s.stop().await;
    let said = |lines: &[String]| {
        let of_limits = lines
            .iter()
            .filter(|l| l.contains("keys of the run limits"));
        let of_limits: Vec<_> = of_limits.cloned().collect();
        for l in &of_limits {
            assert!(
                l.contains(&id) && l.contains("docs/guides/lost-encryption-key.md"),
                "{l}"
            );
        }
        of_limits.len()
    };

    // With the row as it is they are opened by the start, not by the first call that needs one.
    let s = Server::start_with(&d, dir, None, trusted).await;
    assert_eq!(s.keys().0.run_limits.open_copies(), 1);
    assert_eq!(s.change(&format!("{DAMAGE}'{id}'")), 1);
    let dir = s.stop().await;

    // A start during an outage says nothing of them; the timer finds them once it is over.
    service.turn(Some(WrapErrorKind::Unavailable));
    let s = Server::start_with(&d, dir, None, untrusted).await;
    let keys = s.keys().clone();
    let tick = || lines_at(tracing::Level::ERROR, || keys.run());
    assert_eq!(said(&tick()), 0);
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);
    assert_eq!(said(&tick()), 1);
    assert_eq!(s.keys().state(), KeyState::RunLimitKeys);
    d.clock.advance(REFUSED_FOR);
    assert_eq!(said(&tick()), 0, "once");
    // The text of an untrusted result is remembered under one of the keys, so it is withheld.
    let v = s.read_web(&tokens[1], "x").await;
    assert_eq!(v["error"]["data"]["reason"], "label_error", "{v}");
    drop(keys);
    let dir = s.stop().await;

    // A start with the key service well says it itself, and serves.
    let mut cfg = Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.audit.sqlite_path = Server::database(&dir);
    let lines = lines_at(tracing::Level::ERROR, || {
        drop(d.build(&cfg, ManualClock::new()).unwrap());
    });
    assert_eq!(said(&lines), 1, "{lines:#?}");
    let s = Server::start_with(&d, dir, None, trusted).await;
    // Past the DPoP fence of a quick restart, which is not ready.
    s.clock.advance(Duration::from_secs(30));
    let (status, v) = s.admin("/readyz", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["ready"], true, "{v}");
    assert_eq!(v["degraded"], true, "{v}");
    assert_eq!(v["checks"]["encryption"], "run_limit_keys", "{v}");
    let failing = |s: &Server, n: u8| {
        let line = format!("attenuo_encryption_kms_failing {n}");
        s.state.metrics.render().lines().any(|l| l == line)
    };
    assert!(failing(&s, 1));
    let [limited, plain] = &tokens;
    let v = s.read_web(plain, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    let v = s.read_web(limited, "x").await;
    assert!(v.get("result").is_none(), "{v}");
    assert!(s.entries().last().unwrap().is_sealed());

    // The key service fails and the keys kept still serve: what was found stays said.
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(Duration::from_secs(400));
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::RunLimitKeys);
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);

    let back = format!("UPDATE encryption_keys SET wrapped = x'{right}' WHERE dek_id = '{id}'");
    assert_eq!(s.change(&back), 1);
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Up);
    let (_, v) = s.admin("/readyz", None).await;
    assert_eq!(v["checks"]["encryption"], "ok", "{v}");
    assert!(v.get("degraded").is_none_or(|d| d == false), "{v}");
    assert!(failing(&s, 0));
    let v = s.read_web(limited, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    assert!(s
        .key_states()
        .iter()
        .all(|t| t != "encryption.key_withdrawn"));
    s.stop().await;
}

/// The data key opens and one of the three sealed rows does not: the log names those rows and not
/// the key's, which is whole. The rows are read when the store opens, so the state ends with the
/// restart the log asks for.
#[tokio::test]
async fn a_damaged_sealed_row_of_the_run_limits_is_told_apart_from_its_key() {
    let trusted = |cfg: &mut Config| with_repo(cfg, OutputLabel::Trusted);
    let key = KeyFile::new();
    let d = key.deployment();
    let s = Server::start_with(&d, enabled_store(&d), None, trusted).await;
    let of = |name: &str| format!("SELECT value FROM budget_meta WHERE key = '{name}'");
    let right = s.stored(&of("value_key"));
    // An envelope of another cell: it reads as one, and does not open here.
    let other = s.stored(&of("span_key"));
    let put =
        |value: &str| format!("UPDATE budget_meta SET value = '{value}' WHERE key = 'value_key'");
    assert_eq!(s.change(&put(&other)), 1);
    let dir = s.stop().await;

    let mut cfg = Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.audit.sqlite_path = Server::database(&dir);
    let lines = lines_at(tracing::Level::ERROR, || {
        drop(d.build(&cfg, ManualClock::new()).unwrap());
    });
    let said: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("keys of the run limits"))
        .collect();
    assert_eq!(said.len(), 1, "{lines:#?}");
    assert!(said[0].contains("budget_meta"), "{said:?}");
    assert!(!said[0].contains("encryption_keys"), "{said:?}");

    let s = Server::start_with(&d, dir, None, trusted).await;
    assert_eq!(s.keys().state(), KeyState::RunLimitKeys);
    assert_eq!(s.change(&put(&right)), 1);
    let s = Server::start_with(&d, s.stop().await, None, trusted).await;
    assert_eq!(s.keys().state(), KeyState::Up);
    s.stop().await;
}

/// The rules of a start with the section, through the start itself, and that a refused start
/// lets go of the file.
#[tokio::test]
async fn a_start_with_the_section_is_held_to_its_rules() {
    let key = KeyFile::new();
    let d = key.deployment();
    let plain = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let e = refusal(&d, &plain, |_| {});
        assert!(e.contains("never turned on"), "{e}");
    }
    let e = refusal(&d, &plain, |c| c.audit.sqlite_path = ":memory:".into());
    assert!(e.contains("needs a store in a file"), "{e}");
    let e = refusal(&d, &plain, |c| {
        c.tenancy = Some(toml::from_str("enabled = false").unwrap());
        c.audit.sqlite_path = key.dir.path().join("a.sqlite").to_string_lossy().into();
    });
    assert!(e.contains("directory of the database"), "{e}");
    // Without the section, the enabled store is refused; and with it, it starts.
    let dir = enabled_store(&d);
    let without = Deployment {
        values: Values::Clear,
        ..Deployment::default()
    };
    let e = refusal(&without, &dir, |_| {});
    assert!(e.contains("[encryption] section back"), "{e}");
    Server::start(&d, dir, None).await.stop().await;
}

/// No tenant is ever without a sealer, and one this server has no keys for is refused.
#[tokio::test]
async fn an_unknown_tenant_has_a_sealer_that_refuses() {
    let key = KeyFile::new();
    let d = key.deployment();
    let s = Server::start(&d, enabled_store(&d), None).await;
    let acme = TenantId::parse("acme").unwrap();
    let refused = |e: AuditError| {
        assert!(!e.is_key_unusable(), "{e}");
        assert!(e.to_string().contains("no keys on this server"), "{e}");
    };
    let records = RecordSealing::tenant(s.keys(), &acme).unwrap();
    refused(records.prepare().map(|_| ()).unwrap_err());
    let values = ValueSealing::tenant(s.keys(), &acme).unwrap();
    refused(values.prepare().map(|_| ()).unwrap_err());
    // A cell of a tenant is not one of the platform's.
    let platform = s.keys().platform().unwrap();
    let cell = attenuo_audit::seal::Cell {
        tenant: "default",
        table: "console_sessions",
        column: "claims",
        row_key: &[],
    };
    let e = platform.prepare().unwrap().seal(&cell, b"x").unwrap_err();
    assert!(e.to_string().contains("no cell of the platform"), "{e}");
    drop((records, values, platform));
    s.stop().await;
}
