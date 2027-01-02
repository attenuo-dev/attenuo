//! Each tenant's notifiers and export sinks (plan PR 12): what a tenant's notices and export
//! reach, after a restart and a takeover too, a slow receiver, the egress rule, the signing
//! secrets and a tenants reload. Every tenant and the platform here send to receivers of
//! their own on this host, so a notice or a record that crossed to another's would be seen
//! there. Every secret is made at run time.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use attenuo_audit::NewNotice;
use attenuo_core::TenantId;

use super::*;

/// What a receiver answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `200`, and the request is kept.
    Take,
    /// `503`.
    Refuse,
    /// Never answers.
    Hang,
}

/// One request a receiver took.
struct Got {
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

/// A receiver of notices or export batches on this host.
struct Hook {
    url: String,
    mode: Mutex<Mode>,
    /// Every request that reached it, taken or not.
    attempts: AtomicUsize,
    got: Mutex<Vec<Got>>,
}

impl Hook {
    async fn new() -> Arc<Self> {
        Self::on(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()).await
    }

    async fn on(listener: tokio::net::TcpListener) -> Arc<Self> {
        let addr = listener.local_addr().unwrap();
        let hook = Arc::new(Self {
            url: format!("http://{addr}/hook"),
            mode: Mutex::new(Mode::Take),
            attempts: AtomicUsize::new(0),
            got: Mutex::new(Vec::new()),
        });
        let h = Arc::clone(&hook);
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let h = Arc::clone(&h);
            async move {
                h.attempts.fetch_add(1, Ordering::SeqCst);
                let mode = *h.mode.lock().unwrap();
                if mode == Mode::Hang {
                    std::future::pending::<()>().await;
                }
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, 1 << 22)
                    .await
                    .unwrap_or_default()
                    .to_vec();
                if mode == Mode::Refuse {
                    return StatusCode::SERVICE_UNAVAILABLE;
                }
                h.got.lock().unwrap().push(Got {
                    headers: parts.headers,
                    body,
                });
                StatusCode::OK
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        hook
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }

    /// The `X-Attenuo-Event-Id` of each notice taken.
    fn event_ids(&self) -> Vec<String> {
        self.got
            .lock()
            .unwrap()
            .iter()
            .map(|g| header(&g.headers, crate::notify::EVENT_ID_HEADER))
            .collect()
    }

    /// The body of each notice taken.
    fn notices(&self) -> Vec<Value> {
        self.got
            .lock()
            .unwrap()
            .iter()
            .map(|g| serde_json::from_slice(&g.body).unwrap())
            .collect()
    }

    /// The record ids of every export line taken.
    fn record_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        for g in self.got.lock().unwrap().iter() {
            for line in String::from_utf8_lossy(&g.body).lines() {
                let v: Value = serde_json::from_str(line).unwrap();
                out.push(v["record"]["id"].as_str().unwrap().to_owned());
            }
        }
        out
    }

    /// Whether every notice taken is signed with `secret`.
    fn all_signed_with(&self, secret: &str) -> bool {
        self.got.lock().unwrap().iter().all(|g| {
            let sig = header(&g.headers, crate::notify::SIGNATURE_HEADER);
            let t: u64 = sig
                .strip_prefix("t=")
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or_default();
            sig == crate::notify::signature(secret.as_bytes(), t, &g.body)
        })
    }
}

fn header(h: &axum::http::HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Wait for `f`, polling, at most 20 seconds.
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The signing secret of `who`'s notifier of `stream`, made at run time.
fn signing(who: &str, stream: &str) -> String {
    format!("{who}-{stream}-signing-{}", "q".repeat(24))
}

const PLATFORM_APPROVALS_ENV: &str = "ATTENUO_WORKERS_TESTS_APPROVALS_SIGNING";
const PLATFORM_LEASES_ENV: &str = "ATTENUO_WORKERS_TESTS_LEASES_SIGNING";

/// The platform's signing secrets, in the variables its notifiers read (set once, before any
/// server of these tests starts).
fn platform_env() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        std::env::set_var(PLATFORM_APPROVALS_ENV, signing("platform", "approvals"));
        std::env::set_var(PLATFORM_LEASES_ENV, signing("platform", "leases"));
    });
}

/// Write `text` to `name` in `dir`, open to its owner only.
fn secret_file(dir: &std::path::Path, name: &str, text: &str) {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The fixture of the routes tests, with this host's loopback range in `[tenancy]
/// egress_allow` and `beta`'s policy its own (so each tenant opens approvals).
fn fixture() -> Fixture {
    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    std::fs::write(f.tenant_dir("beta").join("policies.cedar"), policy("beta")).unwrap();
    f
}

/// Give `name`'s file an `[approvals.notify]` at `approvals` and a `[leases.notify]` at
/// `leases`, each with its own secret file.
fn tenant_notify(f: &Fixture, name: &str, approvals: Option<&str>, leases: Option<&str>) {
    let dir = f.tenant_dir(name);
    let mut add = String::new();
    if let Some(url) = approvals {
        secret_file(&dir, "approvals.secret", &signing(name, "approvals"));
        add.push_str(&format!(
            "[approvals.notify]\nurl = \"{url}\"\nsecret_path = \"approvals.secret\"\n\
             initial_backoff_ms = 20\nmax_backoff_seconds = 1\nmax_attempts = 100\n"
        ));
    }
    if let Some(url) = leases {
        secret_file(&dir, "leases.secret", &signing(name, "leases"));
        add.push_str(&format!(
            "[leases.notify]\nurl = \"{url}\"\nsecret_path = \"leases.secret\"\n\
             initial_backoff_ms = 20\nmax_backoff_seconds = 1\nmax_attempts = 100\n"
        ));
    }
    f.edit_tenant(name, |t| format!("{t}{add}"));
}

/// Give `name`'s file an `[[audit.export]]` sink `siem` at `url`.
fn tenant_export(f: &Fixture, name: &str, url: &str) {
    f.edit_tenant(name, |t| {
        format!(
            "{t}[[audit.export]]\nname = \"siem\"\nformat = \"webhook\"\nurl = \"{url}\"\n\
             poll_interval_ms = 20\ninitial_backoff_ms = 20\nmax_backoff_seconds = 1\n"
        )
    });
}

/// The bearer of `name`'s operator.
fn operator_token(name: &str) -> String {
    format!("{name}-operator-pass")
}

/// Give `name`'s file an admin operator.
fn tenant_operator(f: &Fixture, name: &str) {
    f.edit_tenant(name, |t| {
        format!(
            "{t}[[operators]]\nname = \"{name}-op\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n",
            crate::operators::token_sha256_hex(&operator_token(name))
        )
    });
}

/// The platform's notifiers, at `approvals` and `leases`.
fn platform_notify(f: &mut Fixture, approvals: &str, leases: &str) {
    platform_env();
    let mut a = crate::config::NotifySection::with_url(approvals);
    a.secret_env = PLATFORM_APPROVALS_ENV.into();
    a.initial_backoff_ms = 20;
    f.config.approvals.notify = Some(a);
    let mut l = crate::config::NotifySection::with_url(leases);
    l.secret_env = PLATFORM_LEASES_ENV.into();
    l.initial_backoff_ms = 20;
    f.config.leases.notify = Some(l);
}

/// The approval id an AuthZEN evaluation of `delete_repo` opens at `tenant` (`default` for the
/// unprefixed route) with `token`.
async fn ask(app: &axum::Router, tenant: &str, token: &str) -> String {
    let path = if tenant == "default" {
        "/access/v1/evaluation".to_owned()
    } else {
        format!("/t/{tenant}/access/v1/evaluation")
    };
    let a = send(
        app,
        "POST",
        &path,
        &[("authorization", &bearer(token))],
        Some(authzen_body("delete_repo")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    a.json()["context"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval at {tenant}: {:?}", a.json()))
        .to_owned()
}

/// The approval ids of the notices `hook` took.
fn approval_ids(hook: &Hook) -> Vec<String> {
    hook.notices()
        .iter()
        .map(|n| n["approval_id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// `tenant`'s handle on the outbox, through the server's store.
fn outbox_of(state: &AppState, tenant: &str) -> Arc<dyn attenuo_audit::TenantServerStore> {
    if tenant == "default" {
        return state.tenants().default_tenant().stores.leases.clone();
    }
    state
        .stores_of(TenantId::parse(tenant).unwrap())
        .leases
        .clone()
}

/// Store an open approval notice `event` in `tenant`'s outbox, as one a notifier did not
/// deliver before it stopped.
fn store_open(state: &AppState, tenant: &str, event: &str) {
    outbox_of(state, tenant)
        .outbox_insert(
            NewNotice {
                event_id: event,
                kind: "approval.pending",
                approval_id: event,
                body: format!("{{\"event_id\":\"{event}\"}}").as_bytes(),
            },
            state.now(),
        )
        .unwrap()
        .unwrap();
}

/// `name`'s open notices, of both streams.
fn open_notices(state: &AppState, tenant: &str) -> u64 {
    let o = outbox_of(state, tenant);
    o.outbox_open_count_of("approval.").unwrap() + o.outbox_open_count_of("lease.").unwrap()
}

/// The value of the sample `series` of the rendered metrics, 0 when absent.
fn sample(state: &AppState, series: &str) -> u64 {
    state
        .metrics
        .render()
        .lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or(0)
}

/// A server whose node leadership the test sets, leading at first.
fn led_server(f: &Fixture) -> (axum::Router, Arc<AppState>) {
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        attenuo_core::clock::system_clock(),
        crate::state::Storage::Sqlite(Some(Box::new(crate::cluster::Leadership::manual(Some(1))))),
        None,
    )
    .unwrap();
    let state = Arc::new(state);
    (f.router(&state), state)
}

/// Write `key` as the signing key of the tenant `name`, and `retired` as its retired keys.
fn write_keys(
    f: &Fixture,
    name: &str,
    key: &attenuo_token::Issuer,
    retired: &[&attenuo_token::Issuer],
) {
    let root = f.config.tenancy.as_ref().unwrap().keys_directory.clone();
    let dir = root.unwrap().join(name);
    let previous = dir.join(crate::tenancy::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    let signing = dir.join(crate::tenancy::keys::SIGNING_FILE);
    std::fs::write(signing, key.private_key_pem()).unwrap();
    for (n, key) in retired.iter().enumerate() {
        std::fs::write(previous.join(format!("{n}.pem")), key.private_key_pem()).unwrap();
    }
}

/// The term of the work of this test ends while the next keys of a tenant with none are being
/// given, in the next reload of the tenants or of a tenant's keys.
fn end_the_term_as_keys_are_given(state: &AppState) {
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        crate::tenancy::before_keys_in_force(Box::new(|s| s.leadership.set_serving(None)));
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
}

/// The term ends at the last step of a reload that gives a tenant its keys, a keys reload of
/// its own or a tenants reload: the reload is refused, no chain keeps a key nothing serves, and
/// the workers of a tenant that lost its keys, or its place, to that reload stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_term_that_ends_as_keys_are_given_leaves_no_worker_and_no_signer() {
    let hook = Hook::new().await;
    for by_keys_reload in [true, false] {
        let f = fixture();
        let new =
            || attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
        let (shared, own) = (new(), new());
        write_keys(&f, "alpha", &new(), &[]);
        write_keys(&f, "beta", &own, &[&shared]);
        tenant_export(&f, "alpha", &hook.url);
        tenant_export(&f, "beta", &hook.url);
        let (_app, state) = led_server(&f);
        let [alpha, beta] = ["alpha", "beta"].map(|t| TenantId::parse(t).unwrap());
        state.leadership.ensure_ready().await;
        let (term, epoch) = state.leadership.serving().expect("it leads");
        let scope = crate::cluster::Scope::Term { term, epoch };
        // Alpha has no keys, so no worker; beta, which lists alpha's next key, has both.
        {
            let _keyring = state.tenants().lock_keyring();
            crate::tenancy::hold_one(
                &state,
                "alpha",
                crate::tenancy::keys::KeyLoadError::Unjudged("held".into()),
            );
        }
        crate::tenancy::forget_unserved(&state);
        assert!(crate::tenancy::workers::of(&state, &alpha).is_none());
        assert!(crate::tenancy::workers::of(&state, &beta).is_some());
        end_the_term_as_keys_are_given(&state);
        let who = crate::operators::AdminIdentity::legacy();
        let refused = if by_keys_reload {
            write_keys(&f, "alpha", &shared, &[]);
            let reload = crate::tenancy::key_reload::reload_tenant_keys(
                &state,
                "alpha",
                who,
                Default::default(),
            );
            crate::cluster::scoped(Some(scope), reload).await.map(drop)
        } else {
            f.edit_tenant("beta", |t| format!("enabled = false\n{t}"));
            let reload = crate::tenancy::admin::reload_tenants(
                axum::extract::State(Arc::clone(&state)),
                axum::Extension(who),
            );
            crate::cluster::scoped(Some(scope), reload).await.map(drop)
        }
        .expect_err("the term ended");
        assert_eq!(refused.stable_code(), "not_leader", "{refused:?}");
        let audit = state.unscoped_audit();
        for t in [&alpha, &beta] {
            assert_eq!(audit.chain_signer_kid(t), None, "{t}: {by_keys_reload}");
            assert_eq!(
                audit.chain_trust(t).kids().count(),
                0,
                "{t}: {by_keys_reload}"
            );
            assert!(
                state.tenants().routable(t).is_none(),
                "{t}: {by_keys_reload}"
            );
            assert!(
                crate::tenancy::workers::of(&state, t).is_none(),
                "{t}: {by_keys_reload}"
            );
        }
    }
}

/// Each tenant's approval and revocation notices reach its own receivers only, signed with
/// its own secret, under event ids of its own; the platform's reach the platform's only. A
/// notice of `alpha` is never at `beta`'s or the platform's receivers, and the reverse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tenants_notices_reach_its_own_receivers_only() {
    let hooks: BTreeMap<&str, Arc<Hook>> = {
        let mut m = BTreeMap::new();
        for k in [
            "platform/approvals",
            "platform/leases",
            "alpha/approvals",
            "alpha/leases",
            "beta/approvals",
            "beta/leases",
        ] {
            m.insert(k, Hook::new().await);
        }
        m
    };
    let mut f = fixture();
    platform_notify(
        &mut f,
        &hooks["platform/approvals"].url,
        &hooks["platform/leases"].url,
    );
    for name in ["alpha", "beta"] {
        tenant_notify(
            &f,
            name,
            Some(&hooks[format!("{name}/approvals").as_str()].url),
            Some(&hooks[format!("{name}/leases").as_str()].url),
        );
        tenant_operator(&f, name);
    }
    let (app, state) = f.server();
    let mut ids = BTreeMap::new();
    let mut leases = BTreeMap::new();
    for name in ["alpha", "beta", "default"] {
        let t = tenant(&state, name).await;
        let (root, lease) = mint_root(&state, &t);
        ids.insert(name, ask(&app, name, &root).await);
        leases.insert(name, lease);
    }
    for name in ["alpha", "beta"] {
        let revoked = send(
            &app,
            "POST",
            &format!("/t/{name}/admin/leases/revoke"),
            &[("authorization", &bearer(&operator_token(name)))],
            Some(json!({"user": "alice", "reason": "test"})),
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.json());
    }
    for (k, hook) in &hooks {
        if *k != "platform/leases" {
            until(k, || hook.count() >= 1).await;
        }
    }
    for (who, approvals) in [
        ("alpha", "alpha"),
        ("beta", "beta"),
        ("platform", "default"),
    ] {
        let hook = &hooks[format!("{who}/approvals").as_str()];
        let got = approval_ids(hook);
        assert!(
            !got.is_empty() && got.iter().all(|id| *id == ids[approvals]),
            "{who}: {got:?} (alpha {}, beta {}, default {})",
            ids["alpha"],
            ids["beta"],
            ids["default"]
        );
        assert!(hook.all_signed_with(&signing(who, "approvals")), "{who}");
        for other in ["alpha", "beta", "platform"].iter().filter(|o| **o != who) {
            assert!(!hook.all_signed_with(&signing(other, "approvals")), "{who}");
        }
    }
    for name in ["alpha", "beta"] {
        let hook = &hooks[format!("{name}/leases").as_str()];
        for n in hook.notices() {
            assert_eq!(n["lease_ids"], json!([leases[name].0]), "{name}: {n}");
            assert_eq!(n["type"], "lease.revoked");
        }
        assert!(hook.all_signed_with(&signing(name, "leases")), "{name}");
    }
    assert_eq!(
        hooks["platform/leases"].count(),
        0,
        "nothing was revoked there"
    );
    // A tenant's event ids are its own: never the platform's id of the same approval.
    for name in ["alpha", "beta"] {
        let platform_id =
            crate::notify::event_id_for(crate::notify::NoticeKind::Pending, &ids[name]);
        let got = hooks[format!("{name}/approvals").as_str()].event_ids();
        assert!(!got.contains(&platform_id), "{name}: {got:?}");
    }
    // Every notice delivered: no tenant's row is left open.
    for name in ["alpha", "beta", "default"] {
        until(name, || open_notices(&state, name) == 0).await;
    }
    assert!(
        sample(
            &state,
            "attenuo_approval_notify_delivered_total{tenant=\"alpha\"}"
        ) >= 1,
        "{}",
        state.metrics.render()
    );
}

/// The rows of the outbox a server left open are delivered after a restart, each by its own
/// tenant's notifier: `alpha`'s at `alpha`'s receiver only, though `beta`'s and the platform's
/// read the same table, and none twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_delivers_each_tenants_open_notices_to_its_own_receiver() {
    let mut f = fixture();
    let file = f._tmp.path().join("attenuo.sqlite");
    f.config.audit.sqlite_path = file.display().to_string();
    {
        let (_app, state) = f.server();
        // `alpha`'s first, so that a notifier that read past its tenant would meet them.
        for (tenant, event) in [
            ("alpha", "alpha-open-1"),
            ("beta", "beta-open-1"),
            ("default", "default-open-1"),
            ("alpha", "alpha-open-2"),
        ] {
            store_open(&state, tenant, event);
        }
    }
    let (p, a, b) = (Hook::new().await, Hook::new().await, Hook::new().await);
    let unused = Hook::new().await;
    platform_notify(&mut f, &p.url, &unused.url);
    tenant_notify(&f, "alpha", Some(&a.url), None);
    tenant_notify(&f, "beta", Some(&b.url), None);
    let (_app, state) = f.server();
    until("alpha's", || a.count() >= 2).await;
    until("beta's", || b.count() >= 1).await;
    until("the platform's", || p.count() >= 1).await;
    for name in ["alpha", "beta", "default"] {
        until(name, || open_notices(&state, name) == 0).await;
    }
    assert_eq!(a.event_ids(), ["alpha-open-1", "alpha-open-2"]);
    assert_eq!(b.event_ids(), ["beta-open-1"]);
    assert_eq!(p.event_ids(), ["default-open-1"]);
    assert!(a.all_signed_with(&signing("alpha", "approvals")));
}

/// A node that takes over (a new term) delivers the rows left open, each by its own tenant's
/// notifier; while it does not lead, nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_delivers_each_tenants_open_notices_to_its_own_receiver() {
    let (p, a, b) = (Hook::new().await, Hook::new().await, Hook::new().await);
    let unused = Hook::new().await;
    let mut f = fixture();
    platform_notify(&mut f, &p.url, &unused.url);
    tenant_notify(&f, "alpha", Some(&a.url), None);
    tenant_notify(&f, "beta", Some(&b.url), None);
    let (_app, state) = led_server(&f);
    state.leadership.set_serving(None);
    for (tenant, event) in [
        ("alpha", "alpha-open-1"),
        ("beta", "beta-open-1"),
        ("default", "default-open-1"),
        ("alpha", "alpha-open-2"),
    ] {
        store_open(&state, tenant, event);
    }
    state.leadership.set_serving(Some(2));
    state.leadership.ensure_ready().await;
    until("alpha's", || a.count() >= 2).await;
    until("beta's", || b.count() >= 1).await;
    until("the platform's", || p.count() >= 1).await;
    for name in ["alpha", "beta", "default"] {
        until(name, || open_notices(&state, name) == 0).await;
    }
    assert_eq!(a.event_ids(), ["alpha-open-1", "alpha-open-2"]);
    assert_eq!(b.event_ids(), ["beta-open-1"]);
    assert_eq!(p.event_ids(), ["default-open-1"]);
}

/// A tenant's receiver that never answers holds up only that tenant's notices: `beta`'s and
/// the platform's are delivered while `alpha`'s first request still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_tenant_receiver_holds_up_no_other() {
    let (p, a, b) = (Hook::new().await, Hook::new().await, Hook::new().await);
    let unused = Hook::new().await;
    a.set(Mode::Hang);
    let mut f = fixture();
    platform_notify(&mut f, &p.url, &unused.url);
    tenant_notify(&f, "alpha", Some(&a.url), None);
    tenant_notify(&f, "beta", Some(&b.url), None);
    f.edit_tenant("alpha", |t| {
        t.replace(
            "secret_path = \"approvals.secret\"\n",
            "secret_path = \"approvals.secret\"\ntimeout_seconds = 300\n",
        )
    });
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    for _ in 0..3 {
        let (root, _) = mint_root(&state, &alpha);
        ask(&app, "alpha", &root).await;
    }
    until("alpha's first request", || {
        a.attempts.load(Ordering::SeqCst) >= 1
    })
    .await;
    let beta = tenant(&state, "beta").await;
    let (root, _) = mint_root(&state, &beta);
    let b_id = ask(&app, "beta", &root).await;
    let default = tenant(&state, "default").await;
    let (root, _) = mint_root(&state, &default);
    let d_id = ask(&app, "default", &root).await;
    until("beta's", || b.count() >= 1).await;
    until("the platform's", || p.count() >= 1).await;
    assert_eq!(approval_ids(&b), [b_id]);
    assert_eq!(approval_ids(&p), [d_id]);
    assert_eq!(
        a.attempts.load(Ordering::SeqCst),
        1,
        "alpha's first still waits"
    );
    assert_eq!(a.count(), 0);
    assert_eq!(open_notices(&state, "alpha"), 3);
}

/// A tenant's notifier settings are bounded (`TENANT_NOTIFY_BOUNDS`): each key past its
/// bound refuses the tenant's load and names the key, and the bound itself is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_notifier_settings_past_their_bounds_refuse_the_load() {
    let hook = Hook::new().await;
    let b = crate::config::TENANT_NOTIFY_BOUNDS;
    for (key, hi) in [
        ("timeout_seconds", b.timeout_seconds.1),
        ("queue_capacity", b.queue_capacity.1),
        ("max_attempts", b.max_attempts.1),
        ("initial_backoff_ms", b.initial_backoff_ms.1),
        ("max_backoff_seconds", b.max_backoff_seconds.1),
        ("max_lag_seconds", b.max_lag_seconds.1),
        ("outbox_retention_seconds", b.outbox_retention_seconds.1),
    ] {
        for (value, loads) in [(hi, true), (hi + 1, false)] {
            for section in ["approvals", "leases"] {
                let f = fixture();
                if section == "approvals" {
                    tenant_notify(&f, "alpha", Some(&hook.url), None);
                } else {
                    tenant_notify(&f, "alpha", None, Some(&hook.url));
                }
                f.edit_tenant("alpha", |t| {
                    // Each key once in the section: the helper's own value goes.
                    let t = t
                        .lines()
                        .filter(|l| !l.starts_with(&format!("{key} =")))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let at = format!("{section}.secret\"\n");
                    t.replacen(&at, &format!("{at}{key} = {value}\n"), 1) + "\n"
                });
                let (_app, state) = f.server();
                let entry = &state.tenants().others().entries["alpha"];
                let error = entry.last_error.clone().unwrap_or_default();
                if loads {
                    assert!(entry.spec.is_some(), "{section} {key} = {value}: {error}");
                } else {
                    assert!(entry.spec.is_none(), "{section} {key} = {value}");
                    assert!(
                        error.contains(key) && error.contains("tenant's file"),
                        "{section} {key} = {value}: {error}"
                    );
                }
            }
        }
    }
    // The platform's own section keeps its range.
    let mut f = fixture();
    platform_notify(&mut f, &hook.url, &hook.url);
    f.config.approvals.notify.as_mut().unwrap().timeout_seconds = b.timeout_seconds.1 + 1;
    let (_app, state) = f.server();
    assert!(tenant(&state, "default").await.approval_notifier.is_some());
}

/// A server's shutdown returns within its grace though a tenant's receiver never answers: the
/// delivery thread, held on that request, is not waited for past the grace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_returns_within_its_grace_though_a_tenant_receiver_never_answers() {
    let hook = Hook::new().await;
    hook.set(Mode::Hang);
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), Some(&hook.url));
    f.edit_tenant("alpha", |t| {
        t.replace(
            "secret_path = \"approvals.secret\"\n",
            "secret_path = \"approvals.secret\"\ntimeout_seconds = 300\n",
        )
    });
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("the request that never ends", || {
        hook.attempts.load(Ordering::SeqCst) >= 1
    })
    .await;
    let workers = state.tenants().all_workers();
    assert_eq!(workers.len(), 1);
    let started = Instant::now();
    tokio::task::spawn_blocking(move || {
        for w in workers {
            w.shutdown(Duration::from_millis(300));
        }
    })
    .await
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the shutdown took {:?}",
        started.elapsed()
    );
}

/// A tenant's notifier stopped by a reload while its request hangs ends its delivery thread by
/// that request's timeout, which a tenant's file bounds: no thread is held past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_tenant_notifier_ends_its_thread_by_its_timeout() {
    let hook = Hook::new().await;
    hook.set(Mode::Hang);
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    f.edit_tenant("alpha", |t| {
        t.replace(
            "secret_path = \"approvals.secret\"\n",
            "secret_path = \"approvals.secret\"\ntimeout_seconds = 1\n",
        )
    });
    let (app, state) = f.server();
    let id = TenantId::parse("alpha").unwrap();
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("the request that never ends", || {
        hook.attempts.load(Ordering::SeqCst) >= 1
    })
    .await;
    let running = crate::tenancy::workers::of(&state, &id)
        .unwrap()
        .approval_notifier()
        .unwrap();
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    let stopped = Instant::now();
    until("the delivery thread ends", || running.delivery_ended()).await;
    assert!(
        stopped.elapsed() < Duration::from_secs(5),
        "ended after {:?}",
        stopped.elapsed()
    );
}

/// A tenant's request is served while a reconcile is held in its build: the reconcile reads
/// and starts on a copy of the registry's map, so the lock a request takes to read the
/// tenant's notifiers is never held meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_request_is_served_while_a_reconcile_builds() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let held_state = Arc::clone(&state);
    let held = tokio::task::spawn_blocking(move || {
        crate::tenancy::workers::WHILE_BUILDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                let _ = go_rx.recv();
            }));
        });
        crate::tenancy::forget_unserved(&held_state);
    });
    until("the reconcile is held", || entered_rx.try_recv().is_ok()).await;
    let request = tokio::spawn(async move { ask(&app, "alpha", &root).await });
    let served = tokio::time::timeout(Duration::from_secs(5), request).await;
    go_tx.send(()).unwrap();
    held.await.unwrap();
    assert!(served.is_ok(), "the request waited for the reconcile");
}

/// A tenant's notifier that could not start is held: its notices are stored in the outbox all
/// the same, its status is degraded, and the notifier started by the next try delivers them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_notifier_that_could_not_start_stores_its_notices_for_a_later_start() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), Some(&hook.url));
    // The start of each of `alpha`'s two notifiers fails, on this thread.
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(2));
    let (app, state) = f.server();
    assert!(crate::tenancy::workers::any_held(&state));
    let alpha = tenant(&state, "alpha").await;
    let held = alpha.approval_notifier.clone().expect("a held notifier");
    let status = held.status();
    assert!(status.degraded, "{status:?}");
    let (root, _) = mint_root(&state, &alpha);
    let id = ask(&app, "alpha", &root).await;
    assert_eq!(open_notices(&state, "alpha"), 1, "the notice is stored");
    assert_eq!(hook.attempts.load(Ordering::SeqCst), 0);
    // The next try starts them: the stored notice is delivered, and the state that was built with
    // the held one goes, with no request between.
    let before = Arc::downgrade(&alpha);
    drop(alpha);
    assert!(crate::tenancy::workers::retry_held(&state));
    until("the stored notice", || hook.count() >= 1).await;
    assert_eq!(approval_ids(&hook), [id]);
    until("the state from before gone", || before.strong_count() == 0).await;
    until("its row closed", || open_notices(&state, "alpha") == 0).await;
    assert!(!crate::tenancy::workers::any_held(&state));
    assert!(!crate::tenancy::workers::retry_held(&state), "nothing held");
    let alpha = tenant(&state, "alpha").await;
    let running = alpha.approval_notifier.clone().unwrap();
    assert!(!running.is_held() && !running.status().degraded);
    assert!(!held.status().last_error.unwrap().contains("alpha"));
}

/// A reload tries the held notifiers again too: the state that was built with one goes with it,
/// although nothing of its tenant changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_built_with_a_held_notifier_goes_when_a_reload_starts_it() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (_app, state) = f.server();
    assert!(crate::tenancy::workers::any_held(&state));
    let alpha = Arc::downgrade(&tenant(&state, "alpha").await);
    let beta = Arc::downgrade(&tenant(&state, "beta").await);
    assert!(alpha.strong_count() > 0);
    reload(&state).await;
    assert!(!crate::tenancy::workers::any_held(&state));
    until("the state from before gone", || alpha.strong_count() == 0).await;
    assert!(beta.strong_count() > 0);
}

/// One tenants reload that changes the notifiers of a tenant changes twice what the tenant is served
/// from: its files, then its workers. A request whose build is overtaken by the first and whose
/// next build is overtaken by the second still gets its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_one_reload_overtakes_twice_is_answered() {
    use std::sync::mpsc;
    let hook = Hook::new().await;
    let f = fixture();
    let (_app, state) = f.server();
    let soon = Duration::from_secs(20);
    let ((first, is_first), (files, are_files)) = (mpsc::channel(), mpsc::channel());
    let ((go, may_build), (done, is_done)) = (mpsc::channel::<()>(), mpsc::channel::<()>());
    let (sweep, may_sweep) = mpsc::channel::<()>();
    let waits = Mutex::new((may_build, is_done));
    let may_sweep = Mutex::new(may_sweep);
    let (builds, sweeps) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let held = move |at: &str| match at {
        "keep:alpha" => match builds.fetch_add(1, Ordering::SeqCst) {
            // The files change while this build runs.
            0 => {
                first.send(()).unwrap();
                waits.lock().unwrap().0.recv_timeout(soon).unwrap();
            }
            // And the workers while this one does.
            1 => {
                sweep.send(()).unwrap();
                waits.lock().unwrap().1.recv_timeout(soon).unwrap();
            }
            _ => {}
        },
        // The reload's first look, between the two.
        "sweep" if sweeps.fetch_add(1, Ordering::SeqCst) == 0 => {
            files.send(()).unwrap();
            may_sweep.lock().unwrap().recv_timeout(soon).unwrap();
        }
        _ => {}
    };
    *state.tenants().taken_out_hook.lock().unwrap() = Some(Arc::new(held));
    let alpha = TenantId::parse("alpha").unwrap();
    let request = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { crate::tenancy::routes::resolve(&state, &alpha).await })
    };
    let there = |r: mpsc::Receiver<()>| tokio::task::spawn_blocking(move || r.recv_timeout(soon));
    there(is_first).await.unwrap().unwrap();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    let reloading = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { reload(&state).await })
    };
    there(are_files).await.unwrap().unwrap();
    go.send(()).unwrap();
    reloading.await.unwrap();
    done.send(()).unwrap();
    let got = request.await.unwrap().expect("alpha is served throughout");
    assert!(crate::tenancy::in_force(&state, &got));
    assert!(got.approval_notifier.is_some());
    assert_eq!(state.tenants().builds.load(Ordering::SeqCst), 3);
}

/// A notice the held notifier stores after the notifier that replaced it read the outbox (a
/// request that took the held one just before the swap) is delivered by the new one's next
/// sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notice_a_held_notifier_stores_after_the_start_is_delivered_by_a_sweep() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let held = alpha.approval_notifier.clone().expect("a held notifier");
    assert!(held.is_held());
    let (root, _) = mint_root(&state, &alpha);
    let first = ask(&app, "alpha", &root).await;
    // The notifier started on this thread sweeps every 20 ms.
    crate::notify::TEST_SWEEP_EVERY.with(|d| d.set(Some(Duration::from_millis(20))));
    assert!(crate::tenancy::workers::retry_held(&state));
    crate::notify::TEST_SWEEP_EVERY.with(|d| d.set(None));
    until("the first notice", || hook.count() >= 1).await;
    let mut late = attenuo_audit::ApprovalStore::approval(&*outbox_of(&state, "alpha"), &first)
        .unwrap()
        .expect("the approval");
    late.id = format!("{}-late", late.id);
    held.handle().pending(&late);
    until("the late notice", || hook.count() >= 2).await;
    assert_eq!(approval_ids(&hook), [first, late.id]);
    until("its rows closed", || open_notices(&state, "alpha") == 0).await;
}

/// A retry of the held notifiers reads the files of the held tenants only, and a try that
/// leaves one held puts the next one off, longer each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_of_held_notifiers_reads_the_held_tenants_alone_and_waits_longer_each_time() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    tenant_notify(&f, "beta", Some(&hook.url), None);
    // alpha's start fails (alpha is started first); beta's runs.
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (_app, state) = f.server();
    let alpha = TenantId::parse("alpha").unwrap();
    let beta = TenantId::parse("beta").unwrap();
    let beta_before = crate::tenancy::workers::of(&state, &beta).unwrap();
    let tries = |state: &AppState| {
        crate::tenancy::workers::held_tries(&crate::tenancy::workers::of(state, &alpha).unwrap())
    };
    assert_eq!(tries(&state).map(|t| t.0), Some(0));
    let read = || crate::tenancy::workers::READ_FOR.with(|r| std::mem::take(&mut *r.borrow_mut()));
    read();
    // A try that fails again: alpha's files only, and the next try put off.
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let at = Instant::now();
    assert!(crate::tenancy::workers::retry_held(&state));
    assert_eq!(read(), ["alpha"]);
    let (n, next) = tries(&state).expect("still held");
    assert_eq!(n, 1);
    assert!(next >= at + crate::tenancy::workers::RETRY_HELD_EVERY);
    assert!(
        !crate::tenancy::workers::retry_held(&state),
        "not before its wait"
    );
    assert!(read().is_empty());
    assert!(Arc::ptr_eq(
        &beta_before,
        &crate::tenancy::workers::of(&state, &beta).unwrap()
    ));
}

/// The reads of a reconcile have limits: a tenant whose files hang keeps the notifier it runs,
/// and the reload that changed it ends; one whose settings are the ones that run is not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconcile_does_not_wait_for_files_that_hang() {
    let (hook, other) = (Hook::new().await, Hook::new().await);
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    let (_app, state) = f.server();
    let alpha = TenantId::parse("alpha").unwrap();
    let before = crate::tenancy::workers::of(&state, &alpha).unwrap();
    // The tenants reload reads the files once, and then the reconcile does.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (held, reads) = (Mutex::new(held), AtomicUsize::new(0));
    let hold: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name.contains("tenant `alpha`") && reads.fetch_add(1, Ordering::SeqCst) == 1 {
            let _ = held.lock().unwrap().recv();
        }
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hold);
    state
        .reload_reads
        .set_limit("tenant `alpha`", Duration::from_millis(500));
    f.edit_tenant("alpha", |t| t.replace(&hook.url, &other.url));
    let reload = || {
        let state = Arc::clone(&state);
        async move {
            let done = crate::tenancy::admin::reload_tenants(
                axum::extract::State(state),
                axum::Extension(crate::operators::AdminIdentity::legacy()),
            );
            let done = tokio::time::timeout(Duration::from_secs(20), done).await;
            done.expect("the reload waits for files that hang")
                .unwrap()
                .0
        }
    };
    let answer = reload().await;
    assert_eq!(answer["changes"]["changed"], json!(["alpha"]), "{answer}");
    let now = crate::tenancy::workers::of(&state, &alpha).unwrap();
    assert!(Arc::ptr_eq(&before, &now), "it runs as it did");
    drop(release);
    state.reload_reads.all_ended().await;
    // All of them together have a limit too: here none is left for this one.
    let of_all = "notifiers and sinks of every tenant";
    state.reload_reads.set_limit(of_all, Duration::ZERO);
    reload().await;
    let now = crate::tenancy::workers::of(&state, &alpha).unwrap();
    assert!(Arc::ptr_eq(&before, &now), "read past the limit of all");
    state.reload_reads.set_limits(&[]);
    reload().await;
    let now = crate::tenancy::workers::of(&state, &alpha).unwrap();
    assert!(!Arc::ptr_eq(&before, &now), "the reload puts it in line");
    // From here on the settings are the ones that run: the reload reads, the reconcile not.
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let count: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        let of_alpha = usize::from(name.contains("tenant `alpha`"));
        counted.fetch_add(of_alpha, Ordering::SeqCst);
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(count);
    reload().await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

/// The timer of the retries starts a held notifier once its wait is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_retry_timer_starts_a_held_notifier() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (_app, state) = f.server();
    assert!(crate::tenancy::workers::any_held(&state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ticks = tokio::spawn(crate::tenancy::workers::retry_held_ticks_every(
        Arc::clone(&state),
        Duration::from_millis(20),
        async move {
            let _ = stop_rx.await;
        },
    ));
    until("the held notifier started", || {
        !crate::tenancy::workers::any_held(&state)
    })
    .await;
    stop_tx.send(()).unwrap();
    ticks.await.unwrap();
}

/// A reconcile still building when the shutdown takes the workers puts nothing in place, and
/// stops what it started; one that begins after it starts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconcile_after_the_shutdown_began_starts_nothing() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (_app, state) = f.server();
    let alpha = TenantId::parse("alpha").unwrap();
    let before = crate::tenancy::workers::of(&state, &alpha).unwrap();
    assert!(before.approval_notifier().unwrap().is_held());
    let s = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        let closing = Arc::clone(&s);
        crate::tenancy::workers::WHILE_BUILDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                assert_eq!(closing.tenants().close_workers().len(), 1);
            }));
        });
        crate::tenancy::workers::READ_FOR.with(|r| r.borrow_mut().clear());
        crate::tenancy::forget_unserved(&s);
        // It built alpha's notifier, and put nothing in place.
        assert!(crate::tenancy::workers::READ_FOR
            .with(|r| std::mem::take(&mut *r.borrow_mut()))
            .contains(&"alpha".to_owned()));
        crate::tenancy::forget_unserved(&s);
        assert!(
            crate::tenancy::workers::READ_FOR.with(|r| r.borrow().is_empty()),
            "a reconcile after the shutdown began reads nothing"
        );
    })
    .await
    .unwrap();
    let after = crate::tenancy::workers::of(&state, &alpha).unwrap();
    assert!(Arc::ptr_eq(&before, &after));
    assert!(after.approval_notifier().unwrap().is_held());
}

/// Each tenant's export sink sends its own chain's records only: never one of `beta`'s or of
/// the default chain, which the platform's sink sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tenants_export_sends_its_own_chain_only() {
    let (p, a, b) = (Hook::new().await, Hook::new().await, Hook::new().await);
    let mut f = fixture();
    f.config.audit.export = vec![toml::from_str(&format!(
        "name = \"siem\"\nformat = \"webhook\"\nurl = \"{}\"\npoll_interval_ms = 20\n",
        p.url
    ))
    .unwrap()];
    tenant_export(&f, "alpha", &a.url);
    tenant_export(&f, "beta", &b.url);
    let (_app, state) = f.server();
    let mut chains = BTreeMap::new();
    for (name, roots) in [("beta", 2), ("default", 1), ("alpha", 3)] {
        let t = tenant(&state, name).await;
        for _ in 0..roots {
            mint_root(&state, &t);
        }
        let ids: Vec<String> = attenuo_audit::AuditSink::range(t.stores.audit.as_ref(), 1, 10_000)
            .unwrap()
            .into_iter()
            .map(|e| e.record.id.to_string())
            .collect();
        assert!(ids.len() >= roots, "{name}: {ids:?}");
        chains.insert(name, ids);
    }
    // A sink delivers at least once: a batch sent again after a lost answer repeats records.
    // So each hook must hold every record of its own chain, and nothing else.
    for (name, hook) in [("alpha", &a), ("beta", &b), ("default", &p)] {
        let want: std::collections::BTreeSet<String> = chains[name].iter().cloned().collect();
        until(name, || {
            hook.record_ids()
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .is_superset(&want)
        })
        .await;
        // Each record in the order of its first delivery: the chain's own, in its order.
        let mut first = Vec::new();
        for id in hook.record_ids() {
            if !first.contains(&id) {
                first.push(id);
            }
        }
        assert_eq!(
            first, chains[name],
            "{name}: only its own chain's records, each of them"
        );
    }
    let mut seen: Vec<String> = chains.values().flatten().cloned().collect();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen.len(),
        chains.values().map(Vec::len).sum::<usize>(),
        "no record is in two chains"
    );
    // Each sink's cursor is its own: alpha's at alpha's head.
    let alpha = tenant(&state, "alpha").await;
    let head = attenuo_audit::AuditExportCursors::export_head(alpha.stores.audit.as_ref()).unwrap();
    until("alpha's cursor", || {
        attenuo_audit::AuditExportCursors::export_cursor(alpha.stores.audit.as_ref(), "siem")
            .unwrap()
            .is_some_and(|c| c.delivered_seq == head)
    })
    .await;
    // The sink counts a batch just after it moves the cursor: wait for the count too.
    until("alpha's delivered count", || {
        sample(
            &state,
            "attenuo_audit_export_records_delivered_total{sink=\"siem\",tenant=\"alpha\"}",
        ) >= chains["alpha"].len() as u64
    })
    .await;
    // A tenant's sink thread runs as export work, the platform's as no background work.
    for (name, want) in [
        ("alpha", Some(attenuo_audit::BackgroundJob::Export)),
        ("beta", Some(attenuo_audit::BackgroundJob::Export)),
        ("default", None),
    ] {
        let t = tenant(&state, name).await;
        let export = t.audit_export.clone().expect("a sink runs");
        assert_eq!(export.jobs(), [Some(want)], "{name}");
    }
}

/// A tenant's notifier and export URLs are held to `[tenancy] egress_allow` as its upstreams
/// are: one outside the list, or at one of the server's own listeners (the admin listener
/// here), refuses the tenant's load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_url_outside_egress_or_at_an_own_listener_refuses_the_load() {
    let admin = SocketAddr::from(([127, 0, 0, 1], 47_311));
    for (url, why) in [
        ("http://127.0.0.2:9/hook".to_owned(), "egress_allow"),
        ("https://elsewhere.example/hook".to_owned(), "egress_allow"),
        (format!("http://{admin}/hook"), "own listeners"),
    ] {
        for section in ["approvals", "leases", "export"] {
            let mut f = fixture();
            f.config.admin.listen = Some(admin);
            f.config.admin.serve_on_main_listener = false;
            match section {
                "approvals" => tenant_notify(&f, "alpha", Some(&url), None),
                "leases" => tenant_notify(&f, "alpha", None, Some(&url)),
                _ => tenant_export(&f, "alpha", &url),
            }
            let (_app, state) = f.server();
            let others = state.tenants().others();
            let error = others.entries["alpha"]
                .last_error
                .clone()
                .unwrap_or_default();
            assert!(error.contains(why), "{section} {url}: {error}");
            assert!(others.entries["alpha"].spec.is_none(), "{section} {url}");
            assert!(
                crate::tenancy::workers::of(&state, &TenantId::parse("alpha").unwrap()).is_none()
            );
            assert!(
                super::super::resolve(&state, &TenantId::parse("alpha").unwrap())
                    .await
                    .is_none()
            );
        }
    }
}

/// Resolves names from a table.
struct Table(HashMap<String, Vec<IpAddr>>);

impl reqwest::dns::Resolve for Table {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let addrs: Vec<SocketAddr> = self
            .0
            .get(name.as_str())
            .into_iter()
            .flatten()
            .map(|ip| SocketAddr::new(*ip, 0))
            .collect();
        Box::pin(std::future::ready(Ok(
            Box::new(addrs.into_iter()) as reqwest::dns::Addrs
        )))
    }
}

/// A listed name that resolves to the server's admin listener loads, but no connection is
/// ever opened to it: each notice and export batch is refused by the client's resolver, and
/// counted as a failure of the tenant's notifier or sink and as an own listener refused at
/// `resolve`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_url_that_resolves_to_an_own_listener_is_never_sent_a_request() {
    // The admin listener: counts the connections it accepts, and keeps what each sent it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (count, keep) = (Arc::clone(&accepted), Arc::clone(&received));
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let keep = Arc::clone(&keep);
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut conn, &mut bytes).await;
                keep.lock().unwrap().push(bytes);
            });
        }
    });
    let mut f = fixture();
    f.config.admin.listen = Some(admin);
    f.config.admin.serve_on_main_listener = false;
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("hook.test".into());
    }
    let port = admin.port();
    tenant_notify(
        &f,
        "alpha",
        Some(&format!("https://hook.test:{port}/hook")),
        None,
    );
    // An export sink to a name is https:// (plain http only to a literal loopback address).
    tenant_export(&f, "alpha", &format!("https://hook.test:{port}/hook"));
    f.edit_tenant("alpha", |t| {
        t.replace(
            "poll_interval_ms = 20\n",
            "poll_interval_ms = 20\ntimeout_seconds = 1\n",
        )
    });
    let resolver = Arc::new(Table(HashMap::from([(
        "hook.test".to_owned(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )])));
    let state = Arc::new(
        AppState::on_enabled_store_for_tests(
            &f.config,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(None),
            Some(resolver),
        )
        .unwrap(),
    );
    let app = f.router(&state);
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("a failed notice", || {
        sample(
            &state,
            "attenuo_approval_notify_failures_total{tenant=\"alpha\"}",
        ) >= 2
    })
    .await;
    until("a failed batch", || {
        sample(
            &state,
            "attenuo_audit_export_failures_total{sink=\"siem\",tenant=\"alpha\"}",
        ) >= 2
    })
    .await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "the admin listener accepted a connection"
    );
    assert!(received.lock().unwrap().is_empty());
    assert!(
        sample(
            &state,
            "attenuo_egress_own_listener_refused_total{stage=\"resolve\"}"
        ) >= 4
    );
    assert_eq!(
        sample(
            &state,
            "attenuo_egress_own_listener_refused_total{stage=\"connect\"}"
        ),
        0
    );
    assert_eq!(open_notices(&state, "alpha"), 1, "the notice stays open");
}

/// Over `https://`, a listed name that resolves to an own listener that speaks TLS, with a
/// certificate the tenant's sink trusts: the listener accepts no TCP connection at all, so
/// no TLS handshake is made, let alone a request. The client's resolver drops the address
/// before any connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_listener_sees_no_connection_from_a_tenant_client() {
    let now = time::OffsetDateTime::now_utc();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "hook test CA");
    ca_params.not_before = now - time::Duration::days(1);
    ca_params.not_after = now + time::Duration::days(30);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["hook.test".to_owned()]).unwrap();
    leaf_params.not_before = now - time::Duration::days(1);
    leaf_params.not_after = now + time::Duration::days(30);
    let leaf = leaf_params
        .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let config = Arc::new(
        // Post-quantum only: whoever connects here has to offer it (ADR-0048).
        rustls::ServerConfig::builder_with_provider(attenuo_tls::provider(
            attenuo_tls::KeyExchange::RequirePostQuantum,
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap(),
    );
    // The admin listener, over TLS: counts the TCP connections it accepts and the handshakes
    // that complete, and keeps what each connection sent after its handshake.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let handshakes = Arc::new(AtomicUsize::new(0));
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (count, h, keep) = (
        Arc::clone(&accepted),
        Arc::clone(&handshakes),
        Arc::clone(&received),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (h, keep) = (Arc::clone(&h), Arc::clone(&keep));
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&config));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                let mut bytes = Vec::new();
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut bytes).await;
                keep.lock().unwrap().push(bytes);
            });
        }
    });
    let mut f = fixture();
    f.config.admin.listen = Some(admin);
    f.config.admin.serve_on_main_listener = false;
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("hook.test".into());
    }
    std::fs::write(f.tenant_dir("alpha").join("hook-ca.pem"), ca.pem()).unwrap();
    tenant_export(
        &f,
        "alpha",
        &format!("https://hook.test:{}/hook", admin.port()),
    );
    f.edit_tenant("alpha", |t| {
        t.replace(
            "poll_interval_ms = 20\n",
            "poll_interval_ms = 20\ntimeout_seconds = 1\nca_pem_path = \"hook-ca.pem\"\n",
        )
    });
    let resolver = Arc::new(Table(HashMap::from([(
        "hook.test".to_owned(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )])));
    let state = Arc::new(
        AppState::on_enabled_store_for_tests(
            &f.config,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(None),
            Some(resolver),
        )
        .unwrap(),
    );
    let app = f.router(&state);
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("a failed batch", || {
        sample(
            &state,
            "attenuo_audit_export_failures_total{sink=\"siem\",tenant=\"alpha\"}",
        ) >= 2
    })
    .await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "the admin listener accepted a TCP connection"
    );
    assert_eq!(
        handshakes.load(Ordering::SeqCst),
        0,
        "no TLS handshake was made"
    );
    assert!(received.lock().unwrap().is_empty());
    assert!(
        sample(
            &state,
            "attenuo_egress_own_listener_refused_total{stage=\"resolve\"}"
        ) >= 2
    );
}

/// A tenant's notifier signs with the secret of its own `secret_path` file: a file without
/// one, a secret that is too short, a file open to others, and the platform's environment
/// (`secret_env`, `headers`) each refuse the load, and no message, status, `Debug` or record
/// shows a secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_signing_secret_is_its_own_file_and_never_shown() {
    let hook = Hook::new().await;
    let url = hook.url.clone();
    let short = format!("short-{}", "s".repeat(8));
    type Edit = Box<dyn Fn(&Fixture)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "secret_path",
            Box::new({
                let url = url.clone();
                move |f: &Fixture| {
                    f.edit_tenant("alpha", |t| {
                        format!("{t}[approvals.notify]\nurl = \"{url}\"\n")
                    });
                }
            }),
        ),
        (
            "shorter than",
            Box::new({
                let (url, short) = (url.clone(), short.clone());
                move |f: &Fixture| {
                    secret_file(&f.tenant_dir("alpha"), "approvals.secret", &short);
                    f.edit_tenant("alpha", |t| {
                        format!(
                            "{t}[approvals.notify]\nurl = \"{url}\"\n\
                             secret_path = \"approvals.secret\"\n"
                        )
                    });
                }
            }),
        ),
        (
            "approvals.secret",
            Box::new({
                let url = url.clone();
                move |f: &Fixture| {
                    tenant_notify(f, "alpha", Some(&url), None);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::set_permissions(
                            f.tenant_dir("alpha").join("approvals.secret"),
                            std::fs::Permissions::from_mode(0o644),
                        )
                        .unwrap();
                    }
                }
            }),
        ),
        (
            "secret_env",
            Box::new({
                let url = url.clone();
                move |f: &Fixture| {
                    tenant_notify(f, "alpha", None, Some(&url));
                    f.edit_tenant("alpha", |t| {
                        t.replace(
                            "[leases.notify]\n",
                            &format!("[leases.notify]\nsecret_env = \"{PLATFORM_LEASES_ENV}\"\n"),
                        )
                    });
                }
            }),
        ),
        (
            "headers",
            Box::new({
                let url = url.clone();
                move |f: &Fixture| {
                    tenant_notify(f, "alpha", Some(&url), None);
                    f.edit_tenant("alpha", |t| {
                        format!("{t}[approvals.notify.headers]\nauthorization = \"{PLATFORM_APPROVALS_ENV}\"\n")
                    });
                }
            }),
        ),
    ];
    platform_env();
    for (why, edit) in &cases {
        let f = fixture();
        edit(&f);
        let (_app, state) = f.server();
        let others = state.tenants().others();
        let error = others.entries["alpha"]
            .last_error
            .clone()
            .unwrap_or_default();
        assert!(error.contains(why), "{why}: {error}");
        assert!(others.entries["alpha"].spec.is_none(), "{why}");
        for secret in [
            short.clone(),
            signing("alpha", "approvals"),
            signing("platform", "approvals"),
            signing("platform", "leases"),
        ] {
            assert!(!error.contains(&secret), "{why}: {error}");
        }
    }

    // Loaded: the secret is in no status, `Debug`, record or admin answer, and `beta`'s
    // operator cannot read `alpha`'s admin routes.
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&url), Some(&url));
    tenant_export(&f, "alpha", &url);
    tenant_operator(&f, "alpha");
    tenant_operator(&f, "beta");
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("alpha's notice", || hook.count() >= 1).await;
    let secrets = [signing("alpha", "approvals"), signing("alpha", "leases")];
    let mut shown = vec![
        format!("{:?}", crate::tenancy::workers::of(&state, alpha.id())),
        format!("{:?}", state.tenants().others()),
        state.metrics.render(),
    ];
    for e in attenuo_audit::AuditSink::range(alpha.stores.audit.as_ref(), 1, 10_000).unwrap() {
        shown.push(serde_json::to_string(&e.record).unwrap());
    }
    for path in ["/t/alpha/admin/audit/export/sinks", "/t/alpha/admin/whoami"] {
        let own = send(
            &app,
            "GET",
            path,
            &[("authorization", &bearer(&operator_token("alpha")))],
            None,
        )
        .await;
        assert_eq!(own.status, StatusCode::OK, "{path}: {:?}", own.json());
        shown.push(String::from_utf8_lossy(&own.bytes).into_owned());
        let other = send(
            &app,
            "GET",
            path,
            &[("authorization", &bearer(&operator_token("beta")))],
            None,
        )
        .await;
        assert!(other.status.is_client_error(), "{path}: {:?}", other.json());
        assert!(
            !String::from_utf8_lossy(&other.bytes).contains("siem"),
            "{path}"
        );
    }
    for text in &shown {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{text}");
        }
    }
    assert!(shown[0].contains("approval: true"), "{}", shown[0]);
}

/// A tenants reload starts a tenant's notifier when its file gains one, starts it again at a
/// changed URL, and stops it when the tenant is disabled: its open notices are kept and not
/// delivered, and are delivered once it is served again. The routes' state follows each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_starts_changes_and_stops_its_notifier() {
    let (first, second) = (Hook::new().await, Hook::new().await);
    let f = fixture();
    let (app, state) = f.server();
    let id = TenantId::parse("alpha").unwrap();
    let alpha = tenant(&state, "alpha").await;
    assert!(alpha.approval_notifier.is_none());
    assert!(crate::tenancy::workers::of(&state, &id).is_none());

    // Added.
    tenant_notify(&f, "alpha", Some(&first.url), None);
    reload(&state).await;
    let alpha = tenant(&state, "alpha").await;
    let running = crate::tenancy::workers::of(&state, &id).expect("started");
    assert!(Arc::ptr_eq(
        alpha.approval_notifier.as_ref().unwrap(),
        &running.approval_notifier().unwrap()
    ));
    let (root, _) = mint_root(&state, &alpha);
    let one = ask(&app, "alpha", &root).await;
    until("the first receiver", || first.count() >= 1).await;
    assert_eq!(approval_ids(&first), std::slice::from_ref(&one));

    // The same file again: the same notifier runs on.
    reload(&state).await;
    let same = crate::tenancy::workers::of(&state, &id).unwrap();
    assert!(Arc::ptr_eq(
        &same.approval_notifier().unwrap(),
        &running.approval_notifier().unwrap()
    ));

    // A changed URL: started again there.
    f.edit_tenant("alpha", |t| t.replace(&first.url, &second.url));
    reload(&state).await;
    let alpha = tenant(&state, "alpha").await;
    let changed = crate::tenancy::workers::of(&state, &id).unwrap();
    assert!(!Arc::ptr_eq(
        &changed.approval_notifier().unwrap(),
        &running.approval_notifier().unwrap()
    ));
    let (root, _) = mint_root(&state, &alpha);
    let two = ask(&app, "alpha", &root).await;
    until("the second receiver", || second.count() >= 1).await;
    assert_eq!(approval_ids(&second), [two]);
    assert_eq!(approval_ids(&first), [one]);

    // Disabled while a notice is open (its receiver refuses): stopped, the row kept.
    second.set(Mode::Refuse);
    let (root, _) = mint_root(&state, &alpha);
    let three = ask(&app, "alpha", &root).await;
    until("a refused attempt", || {
        second.attempts.load(Ordering::SeqCst) >= 2
    })
    .await;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    assert!(crate::tenancy::workers::of(&state, &id).is_none());
    let stopped = changed.approval_notifier().unwrap();
    until("the delivery thread ends", || stopped.delivery_ended()).await;
    assert_eq!(open_notices(&state, "alpha"), 1, "kept");
    assert!(
        !state
            .metrics
            .render()
            .lines()
            .any(|l| l.starts_with("attenuo_approval_notify") && l.contains("tenant=\"alpha\"")),
        "the series of a tenant not served are dropped"
    );

    // Served again: delivered there.
    second.set(Mode::Take);
    f.edit_tenant("alpha", |t| t.replacen("enabled = false\n", "", 1));
    reload(&state).await;
    until("the kept notice", || second.count() >= 2).await;
    assert_eq!(approval_ids(&second).last(), Some(&three));
    until("settled", || open_notices(&state, "alpha") == 0).await;
}

/// A secret file with other content starts the notifier that signs with it again, though
/// `tenant.toml` is as it was; the tenant's other notifier runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_secret_file_starts_its_notifier_again() {
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), Some(&hook.url));
    let (app, state) = f.server();
    let id = TenantId::parse("alpha").unwrap();
    let before = crate::tenancy::workers::of(&state, &id).expect("started");
    let secret = signing("alpha", "approvals again");
    secret_file(&f.tenant_dir("alpha"), "approvals.secret", &secret);
    reload(&state).await;
    let after = crate::tenancy::workers::of(&state, &id).unwrap();
    assert!(!Arc::ptr_eq(
        &after.approval_notifier().unwrap(),
        &before.approval_notifier().unwrap()
    ));
    assert!(Arc::ptr_eq(
        &after.lease_notifier().unwrap(),
        &before.lease_notifier().unwrap()
    ));
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    ask(&app, "alpha", &root).await;
    until("the notice", || hook.count() >= 1).await;
    assert!(hook.all_signed_with(&secret));
}

/// `content` in a tenant's `[[audit.export]]`: written with its default it leaves the running
/// sink alone, and another value starts the sink again at the cursor it had, which sends no
/// record a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_content_starts_a_tenants_sink_again_at_its_cursor() {
    use attenuo_audit::AuditExportCursors as _;
    let hook = Hook::new().await;
    let f = fixture();
    tenant_export(&f, "alpha", &hook.url);
    let (_app, state) = f.server();
    let id = TenantId::parse("alpha").unwrap();
    let sink = || {
        let running = crate::tenancy::workers::of(&state, &id).unwrap();
        running.audit_export().expect("a sink runs")
    };
    let audit = tenant(&state, "alpha").await.stores.audit.clone();
    let caught_up = || {
        let cursor = audit.export_cursor("siem").unwrap().unwrap();
        cursor.delivered_seq == audit.export_head().unwrap() && cursor.inflight_through.is_none()
    };
    let alpha = tenant(&state, "alpha").await;
    mint_root(&state, &alpha);
    until("the first records", caught_up).await;
    let first = sink();

    let content = |from: &str, to: &str| {
        f.edit_tenant("alpha", |t| {
            t.replacen(
                &format!("name = \"siem\"\n{from}"),
                &format!("name = \"siem\"\n{to}"),
                1,
            )
        });
    };
    content("", "content = \"opened\"\n");
    reload(&state).await;
    assert!(Arc::ptr_eq(&first, &sink()), "the same sink runs on");

    content("content = \"opened\"\n", "content = \"sealed\"\n");
    reload(&state).await;
    assert!(!Arc::ptr_eq(&first, &sink()), "started again");
    let alpha = tenant(&state, "alpha").await;
    mint_root(&state, &alpha);
    until("the later records", caught_up).await;
    let ids: Vec<String> = attenuo_audit::AuditSink::range(audit.as_ref(), 1, 10_000)
        .unwrap()
        .into_iter()
        .map(|e| e.record.id.to_string())
        .collect();
    assert_eq!(hook.record_ids(), ids);
    assert_eq!(audit.export_cursors().unwrap().len(), 1);
}

/// A tenant no longer served has its lane of the checkpoint sink stopped at the reconcile;
/// a served tenant's lane goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_tenants_checkpoint_sink_lane_stops() {
    let mut f = fixture();
    f.config.audit.sink = Some(
        toml::from_str(&format!(
            "kind = \"file\"\npath = \"{}\"\n",
            f._tmp.path().join("checkpoints.jsonl").display()
        ))
        .unwrap(),
    );
    let (_app, state) = f.server();
    let sink = state.checkpoint_sink.as_ref().expect("a sink");
    // The platform chain's own lane is there from the start, which signed that chain.
    for (tenant, seq) in [("alpha", 1), ("beta", 1)] {
        sink.handle().push(&attenuo_audit::Checkpoint {
            seq,
            head_hash: format!("{seq:064x}"),
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: Some(tenant.into()),
        });
    }
    assert_eq!(sink.lane_tenants(), ["alpha", "beta", "platform"]);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    assert_eq!(sink.lane_tenants(), ["beta", "platform"]);
}

/// The platform chain's lane of the checkpoint sink is no tenant's: every reconcile of the
/// tenants keeps it, while a tenant no longer served loses its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_lane_survives_every_tenants_reload() {
    let mut f = fixture();
    f.config.audit.sink = Some(
        toml::from_str(&format!(
            "kind = \"file\"\npath = \"{}\"\n",
            f._tmp.path().join("checkpoints.jsonl").display()
        ))
        .unwrap(),
    );
    let (_app, state) = f.server();
    let sink = state.checkpoint_sink.as_ref().expect("a sink");
    for (tenant, seq) in [("alpha", 1), ("platform", 1)] {
        sink.handle().push(&attenuo_audit::Checkpoint {
            seq,
            head_hash: format!("{seq:064x}"),
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: Some(tenant.into()),
        });
    }
    assert_eq!(sink.lane_tenants(), ["alpha", "platform"]);
    reload(&state).await;
    assert_eq!(sink.lane_tenants(), ["alpha", "platform"]);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    assert_eq!(sink.lane_tenants(), ["platform"]);
    f.edit_tenant("alpha", |t| t.replacen("enabled = false\n", "", 1));
    reload(&state).await;
    assert_eq!(sink.lane_tenants(), ["platform"]);
}

/// A tenant that loses its keys to another tenant's keys reload (it lists among its retired
/// keys the key the other now signs with) stops its notifiers and export sinks at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_loses_its_keys_to_a_keys_reload_stops_its_workers() {
    use crate::tenancy::keys::{PREVIOUS_DIR, SIGNING_FILE};
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "beta", Some(&hook.url), Some(&hook.url));
    tenant_export(&f, "beta", &hook.url);
    let keys = f
        .config
        .tenancy
        .as_ref()
        .and_then(|t| t.keys_directory.clone())
        .unwrap();
    let k = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::create_dir_all(keys.join("beta").join(PREVIOUS_DIR)).unwrap();
    std::fs::write(
        keys.join("beta").join(PREVIOUS_DIR).join("k.pem"),
        k.public_key_pem(),
    )
    .unwrap();
    let (_app, state) = f.server();
    assert!(state.tenants().workers_of("beta").is_some());
    // alpha now signs k, its old key retired.
    let alpha = keys.join("alpha");
    std::fs::create_dir_all(alpha.join(PREVIOUS_DIR)).unwrap();
    std::fs::rename(
        alpha.join(SIGNING_FILE),
        alpha.join(PREVIOUS_DIR).join("0.pem"),
    )
    .unwrap();
    std::fs::write(alpha.join(SIGNING_FILE), k.private_key_pem()).unwrap();
    crate::tenancy::key_reload::reload_tenant_keys(
        &state,
        "alpha",
        crate::operators::AdminIdentity::legacy(),
        crate::tenancy::key_reload::TenantKeysReloadBody::default(),
    )
    .await
    .unwrap();
    assert!(state
        .tenants()
        .tenant_keys("beta")
        .is_some_and(|e| e.keys().is_err()));
    assert!(
        state.tenants().workers_of("beta").is_none(),
        "a tenant with no keys runs workers"
    );
}

/// A tenant held with no keys (here its key cannot be read) has no notifiers and no export
/// sinks, though its file names them and it is enabled: nothing reads or ships its chain or
/// its notices. Once a tenants reload, or its own keys reload, gives it keys, they start;
/// `alpha`, with keys, has them from the start. Both files name the same receiver and sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_held_with_no_keys_runs_no_notifier_or_export_until_it_has_keys() {
    for by_keys_reload in [false, true] {
        held_runs_nothing(by_keys_reload).await;
    }
}

async fn held_runs_nothing(by_keys_reload: bool) {
    let hook = Hook::new().await;
    let f = fixture();
    for name in ["alpha", "nokey"] {
        tenant_notify(&f, name, Some(&hook.url), Some(&hook.url));
        tenant_export(&f, name, &hook.url);
    }
    let (_app, state) = f.server();
    assert!(state.tenants().workers_of("alpha").is_some());
    assert!(state
        .tenants()
        .tenant_keys("nokey")
        .unwrap()
        .keys()
        .is_err());
    assert!(
        state.tenants().workers_of("nokey").is_none(),
        "a tenant with no keys runs workers"
    );
    // Its key made readable: the tenants reload reads it, and its workers start.
    let keys = f
        .config
        .tenancy
        .as_ref()
        .and_then(|t| t.keys_directory.clone())
        .unwrap();
    std::fs::remove_dir_all(keys.join("nokey").join(crate::tenancy::keys::SIGNING_FILE)).unwrap();
    let key = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(
        keys.join("nokey").join(crate::tenancy::keys::SIGNING_FILE),
        key.private_key_pem(),
    )
    .unwrap();
    if by_keys_reload {
        crate::tenancy::key_reload::reload_tenant_keys(
            &state,
            "nokey",
            crate::operators::AdminIdentity::legacy(),
            crate::tenancy::key_reload::TenantKeysReloadBody::default(),
        )
        .await
        .unwrap();
    } else {
        super::reload(&state).await;
    }
    assert!(state.tenants().tenant_keys("nokey").unwrap().keys().is_ok());
    let w = state
        .tenants()
        .workers_of("nokey")
        .expect("its workers start");
    let shown = format!("{w:?}");
    assert!(
        shown.contains("approval: true") && shown.contains("export: true"),
        "{shown}"
    );
}

#[path = "readiness_tests.rs"]
mod readiness_tests;

#[path = "tenant_admin_tests.rs"]
mod tenant_admin_tests;

/// A secret file that becomes a link to the policy file after the tenant was loaded: a policy
/// reload and a tenants reload both refuse, and the tenant is served on with the policies, the
/// secret and the notifier it had. With a file of its own again the policy reload passes.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_that_becomes_the_policy_file_is_refused_by_each_reload() {
    use crate::operators::AdminIdentity;
    use crate::tenancy::policy_reload::reload_tenant_policies;
    let hook = Hook::new().await;
    let f = fixture();
    tenant_notify(&f, "beta", Some(&hook.url), None);
    let (app, state) = f.server();
    let beta = TenantId::parse("beta").unwrap();
    let digest = |state: &AppState| {
        let others = state.tenants().others();
        let spec = others.entries["beta"].spec.as_ref().unwrap();
        spec.shown(state.tenant_file_key().unwrap()).digest()
    };
    let before = digest(&state);
    let notifier = |state: &AppState| {
        let workers = crate::tenancy::workers::of(state, &beta).unwrap();
        workers.approval_notifier().unwrap()
    };
    let running = notifier(&state);

    let secret = f.tenant_dir("beta").join("approvals.secret");
    std::fs::remove_file(&secret).unwrap();
    secret_file(
        &f.tenant_dir("beta"),
        "policies.cedar",
        &format!("{}// changed\n", policy("beta")),
    );
    std::os::unix::fs::symlink("policies.cedar", &secret).unwrap();
    let e = reload_tenant_policies(&state, "beta", AdminIdentity::legacy())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_files_changed", "{}", e.detail);
    // The code alone would come for the secret file that changed.
    let own_file = "a tenant's policy file must be a file of its own";
    assert!(e.detail.contains(own_file), "{}", e.detail);
    let answer = crate::tenancy::admin::reload_tenants(
        axum::extract::State(Arc::clone(&state)),
        axum::Extension(AdminIdentity::legacy()),
    )
    .await
    .unwrap()
    .0;
    let refused = answer["changes"]["refused"].to_string();
    assert!(refused.contains(own_file), "{answer}");
    assert_eq!(digest(&state), before);
    assert!(Arc::ptr_eq(&running, &notifier(&state)));

    std::fs::remove_file(&secret).unwrap();
    secret_file(
        &f.tenant_dir("beta"),
        "approvals.secret",
        &signing("beta", "approvals"),
    );
    let answer = reload_tenant_policies(&state, "beta", AdminIdentity::legacy())
        .await
        .unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    let t = tenant(&state, "beta").await;
    let (root, _) = mint_root(&state, &t);
    ask(&app, "beta", &root).await;
    until("beta's notice", || hook.count() >= 1).await;
    assert!(hook.all_signed_with(&signing("beta", "approvals")));
}
