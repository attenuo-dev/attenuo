//! The bounds on `GET /admin/encryption/keys`, in all and by tenant
//! ([`crate::limits::Limits::start_key_bundle`]), as the callers of a SQLite store meet them. The
//! counts and places themselves are tested in `limits.rs`, the body in `routes/encryption_keys.rs`.

use axum::response::Response;

use super::*;
use crate::routes::encryption_keys::{MOST_SENDING, TOOL};

const DEFAULT: &str = "/admin/encryption/keys";
const ALPHA: &str = "/t/alpha/admin/encryption/keys";
const BETA: &str = "/t/beta/admin/encryption/keys";

/// Each of `default` and `alpha` has one key, `beta` none. No request rate of `[limits]` is on and
/// the in-flight cap is off.
struct Bundles {
    app: axum::Router,
    state: Arc<AppState>,
    default: Arc<TenantState>,
    alpha: Arc<TenantState>,
    _f: Fixture,
}

impl Bundles {
    async fn new() -> Self {
        let mut f = Fixture::new();
        f.config.limits.max_in_flight = 0;
        f.config.limits.tenant_reloads_per_minute = 0;
        let (app, state) = enabled_server(&f, &f.config, None);
        let [default, alpha, _] = [
            tenant(&state, "default").await,
            tenant(&state, "alpha").await,
            tenant(&state, "beta").await,
        ];
        for of in [&default, &alpha] {
            let id = of.id();
            let rows = state.unscoped_leases();
            assert!(rows.insert_key_row(id, &key_row("k")).unwrap());
        }
        Self {
            app,
            state,
            default,
            alpha,
            _f: f,
        }
    }

    /// The answer to a call, its body not read.
    async fn start(&self, listener: &axum::Router, path: &str, token: &str) -> Response {
        let req = Request::get(path).header("authorization", format!("Bearer {token}"));
        let req = req.body(Body::empty()).unwrap();
        listener.clone().oneshot(req).await.unwrap()
    }

    async fn status(&self, path: &str, token: &str) -> StatusCode {
        get(&self.app, path, token).await.0
    }

    fn sql(&self, text: &str) {
        let log = (**self.state.unscoped_audit()).as_any();
        let log: &attenuo_audit::SqliteAudit = log.downcast_ref().unwrap();
        log.with_connection(|c| Ok(c.execute_batch(text)?)).unwrap();
    }

    fn records(&self, of: &TenantState) -> usize {
        records_of(of, TOOL).len()
    }
}

/// The refusal `answer`: its status, `Retry-After`, code and whole text.
async fn refusal(answer: Response) -> (StatusCode, u64, String, String) {
    let status = answer.status();
    let retry = answer.headers()["retry-after"].to_str().unwrap();
    let retry = retry.parse().unwrap();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
    let text = String::from_utf8(body.unwrap().to_vec()).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(v.get("keys").is_none(), "{text}");
    (status, retry, v["code"].as_str().unwrap().to_owned(), text)
}

/// Ten calls a minute for a tenant, whoever of its operators asks and on whichever listener; one
/// that was not let in is no call. The next is `429`, before a row is read, and leaves no record.
/// The minute of another tenant and of the default one is its own.
#[tokio::test]
async fn a_tenant_has_ten_bundles_a_minute_over_all_its_operators() {
    let b = Bundles::new().await;
    let on_its_own = crate::admin_router(Arc::clone(&b.state));
    let platform = platform_op("admin");
    for _ in 0..12 {
        for (token, want) in [
            ("wrong", StatusCode::NOT_FOUND),
            (&tenant_op("beta", "admin"), StatusCode::NOT_FOUND),
            // Not before it has an access.
            (&platform, StatusCode::NOT_FOUND),
        ] {
            assert_eq!(b.status(ALPHA, token).await, want);
        }
    }
    let (status, body) = access(&b.app, "alpha", &platform).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let callers = [
        tenant_op("alpha", "viewer"),
        tenant_op("alpha", "operator"),
        tenant_op("alpha", "admin"),
        platform,
    ];
    let calls = [&b.app, &on_its_own].into_iter().cycle();
    let calls = || calls.clone().zip(callers.iter().cycle());
    for (listener, token) in calls().take(10) {
        let (status, body) = get(listener, ALPHA, token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(b.records(&b.alpha), 10);

    // A call that reads a row answers 500 from here on.
    b.sql("ALTER TABLE encryption_keys RENAME TO gone");
    for (listener, token) in calls().take(8) {
        let (status, retry, code, text) = refusal(b.start(listener, ALPHA, token).await).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
        assert_eq!(code, "rate_limited", "{text}");
        assert!((1..=60).contains(&retry), "{retry}");
        assert!(!text.contains("alpha") && !text.contains("10"), "{text}");
    }
    let of_default = legacy();
    let failed = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(b.status(DEFAULT, &of_default).await, failed);
    b.sql("ALTER TABLE gone RENAME TO encryption_keys");
    assert_eq!(b.records(&b.alpha), 10);
    assert_eq!(b.state.limits.key_bundles(), 0);

    // The one that failed counts too.
    for _ in 0..9 {
        assert_eq!(b.status(DEFAULT, &of_default).await, StatusCode::OK);
    }
    let refused = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(b.status(DEFAULT, &of_default).await, refused);
    assert_eq!(b.records(&b.default), 9);

    // A tenant with no keys is told so ten times, and does not ask the store again.
    let of_beta = tenant_op("beta", "viewer");
    for _ in 0..10 {
        assert_eq!(b.status(BETA, &of_beta).await, StatusCode::NOT_FOUND);
    }
    let (status, _, code, _) = refusal(b.start(&b.app, BETA, &of_beta).await).await;
    assert_eq!((status, code.as_str()), (refused, "rate_limited"));
}

/// While a bundle is there and not taken, its tenant gets no other: `503`, before a row is read,
/// with no record and nothing taken from the minute. Others get theirs. The place is free once the
/// body is dropped or was read to its end.
#[tokio::test]
async fn one_bundle_of_a_tenant_is_there_at_once() {
    let b = Bundles::new().await;
    let (viewer, of_default) = (tenant_op("alpha", "viewer"), legacy());
    let unread = b.start(&b.app, ALPHA, &viewer).await;
    assert_eq!(unread.status(), StatusCode::OK);
    let length = unread.headers()["content-length"].to_str().unwrap();
    let length: usize = length.parse().unwrap();
    b.sql("ALTER TABLE encryption_keys RENAME TO gone");
    for _ in 0..12 {
        let answer = b.start(&b.app, ALPHA, &viewer).await;
        let (status, retry, code, text) = refusal(answer).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
        assert_eq!((retry, code.as_str()), (1, "overloaded"), "{text}");
        assert!(!text.contains("alpha"), "{text}");
    }
    b.sql("ALTER TABLE gone RENAME TO encryption_keys");
    assert_eq!(b.records(&b.alpha), 1);
    assert_eq!(b.status(DEFAULT, &of_default).await, StatusCode::OK);

    let body = axum::body::to_bytes(unread.into_body(), 1 << 20).await;
    assert_eq!(body.unwrap().len(), length);
    // The minute has nine left, and each finds its place at once.
    for _ in 0..8 {
        drop(b.start(&b.app, ALPHA, &viewer).await);
    }
    assert_eq!(b.status(ALPHA, &viewer).await, StatusCode::OK);
    let refused = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(b.status(ALPHA, &viewer).await, refused);
    assert_eq!(b.records(&b.alpha), 10);
}

/// A body that is kept and never read loses the bundle, and with it the place, after a time.
#[tokio::test]
async fn a_bundle_that_nobody_reads_keeps_no_place_for_ever() {
    let b = Bundles::new().await;
    let viewer = tenant_op("alpha", "viewer");
    let unread = b.start(&b.app, ALPHA, &viewer).await;
    // Lets the body's clock start.
    tokio::task::yield_now().await;
    let second = std::time::Duration::from_secs(1);
    tokio::time::pause();
    tokio::time::advance(MOST_SENDING - second * 5).await;
    assert_eq!(b.state.limits.key_bundles(), 1);
    tokio::time::advance(second * 6).await;
    tokio::time::resume();
    for _ in 0..1000 {
        if b.state.limits.key_bundles() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(b.state.limits.key_bundles(), 0);
    assert_eq!(b.status(ALPHA, &viewer).await, StatusCode::OK);
    let late = axum::body::to_bytes(unread.into_body(), 1 << 20).await;
    assert!(late.is_err(), "a bundle cut short must not look whole");
}

/// A client that goes away while its bundle is made leaves the work behind, so the place is held
/// until that is done.
#[tokio::test]
async fn a_bundle_whose_client_went_away_keeps_its_place_until_it_is_made() {
    let b = Bundles::new().await;
    let (app, state) = (b.app.clone(), Arc::clone(&b.state));
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (held, holds) = tokio::sync::oneshot::channel();
    let store = std::thread::spawn({
        let state = Arc::clone(&state);
        move || {
            let log = (**state.unscoped_audit()).as_any();
            let log: &attenuo_audit::SqliteAudit = log.downcast_ref().unwrap();
            log.with_connection(|_| {
                held.send(()).unwrap();
                let _ = wait.recv();
                Ok(())
            })
            .unwrap();
        }
    });
    holds.await.unwrap();
    let viewer = tenant_op("alpha", "viewer");
    let call = tokio::spawn(async move { get(&app, ALPHA, &viewer).await });
    let places = |n: usize| {
        let state = Arc::clone(&state);
        async move {
            for _ in 0..1000 {
                if state.limits.key_bundles() == n {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("timed out waiting for {n} places held");
        }
    };
    places(1).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(state.limits.key_bundles(), 1, "the thread is at work");
    go.send(()).unwrap();
    store.join().unwrap();
    places(0).await;
}

/// The refusals are counted in the metrics, a tenant's with its name. Before the first there is no
/// series for them, so a server without encryption keys has the metrics it always had.
#[tokio::test]
async fn refused_bundles_are_in_the_metrics_from_the_first_on() {
    let b = Bundles::new().await;
    let series = |b: &Bundles| -> Vec<String> {
        let text = b.state.metrics.render();
        let lines = text.lines().filter(|l| l.contains("key_bundle"));
        lines.map(str::to_owned).collect()
    };
    let of_alpha = tenant_op("alpha", "viewer");
    for _ in 0..10 {
        assert_eq!(b.status(ALPHA, &of_alpha).await, StatusCode::OK);
        assert_eq!(b.status(DEFAULT, &legacy()).await, StatusCode::OK);
    }
    assert_eq!(series(&b), [""; 0]);
    let refused = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(b.status(DEFAULT, &legacy()).await, refused);
    let in_all = |n: u32| {
        [("limit", n), ("table_full", 0)].map(|(cause, n)| {
            format!(
                "attenuo_requests_rate_limited_total{{limit=\"key_bundle\",cause=\"{cause}\"}} {n}"
            )
        })
    };
    assert_eq!(series(&b), in_all(1));
    assert_eq!(b.status(ALPHA, &of_alpha).await, refused);
    let of_tenant = [("limit", 1), ("table_full", 0)].map(|(cause, n)| {
        format!(
            "attenuo_tenant_requests_rate_limited_total{{tenant=\"alpha\",limit=\"key_bundle\",\
             cause=\"{cause}\"}} {n}"
        )
    });
    let mut want = [in_all(2), of_tenant].concat();
    let mut got = series(&b);
    want.sort();
    got.sort();
    assert_eq!(got, want);
}
