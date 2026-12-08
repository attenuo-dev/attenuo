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
             initial_backoff_ms = 20\nmax_backoff_seconds = 1\nmax_attempts = 1000\n"
        ));
    }
    if let Some(url) = leases {
        secret_file(&dir, "leases.secret", &signing(name, "leases"));
        add.push_str(&format!(
            "[leases.notify]\nurl = \"{url}\"\nsecret_path = \"leases.secret\"\n\
             initial_backoff_ms = 20\nmax_backoff_seconds = 1\nmax_attempts = 1000\n"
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
    let mut base = f.config.clone();
    base.tenancy = None;
    let state = AppState::from_config_with_leadership(
        &base,
        attenuo_core::clock::system_clock(),
        crate::cluster::Leadership::manual(Some(1)),
    )
    .unwrap()
    .with_tenancy_for_tests(&f.config)
    .unwrap();
    let state = Arc::new(state);
    (f.router(&state), state)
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
    for (name, hook) in [("alpha", &a), ("beta", &b), ("default", &p)] {
        let want = chains[name].len();
        until(name, || hook.record_ids().len() >= want).await;
        assert_eq!(hook.record_ids(), chains[name], "{name}");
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
    assert!(
        sample(
            &state,
            "attenuo_audit_export_records_delivered_total{sink=\"siem\",tenant=\"alpha\"}"
        ) >= chains["alpha"].len() as u64,
        "{}",
        state.metrics.render()
    );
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
        ("http://elsewhere.example/hook".to_owned(), "egress_allow"),
        (format!("http://{admin}/hook"), "own listeners"),
    ] {
        for section in ["approvals", "leases", "export"] {
            let mut f = fixture();
            f.config.admin.listen = Some(admin);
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

/// A listed name that resolves to the server's admin listener loads, but nothing is ever
/// sent there: each notice and export batch is refused at connect, before a byte is written,
/// and counted as a failure of the tenant's notifier or sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_url_that_resolves_to_an_own_listener_is_never_sent_a_request() {
    // The admin listener: keeps what each connection sent it. (A connection may be made: the
    // check sees the peer it reached, and drops the connection before a request is written.
    // Over https:// the handshake comes first, so a TLS hello may arrive; never a request.)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let keep = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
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
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("hook.test".into());
    }
    let port = admin.port();
    tenant_notify(
        &f,
        "alpha",
        Some(&format!("http://hook.test:{port}/hook")),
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
    let mut base = f.config.clone();
    base.tenancy = None;
    let state = Arc::new(
        AppState::from_config(&base)
            .unwrap()
            .with_tenancy_resolving_for_tests(&f.config, resolver)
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
    for bytes in received.lock().unwrap().iter() {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains("POST ") && !text.contains("HTTP/1.1\r\n"),
            "the admin listener was sent a request: {text:?}"
        );
        // The notifier's connections (plain http://) carry nothing at all.
        assert!(bytes.is_empty() || bytes.first() == Some(&0x16), "{text:?}");
    }
    assert_eq!(open_notices(&state, "alpha"), 1, "the notice stays open");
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
