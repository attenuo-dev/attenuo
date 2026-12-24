//! The keys of a server that runs as `attenuo serve` runs it: the timer on its own, and a key
//! service that hangs.

use attenuo_kms::WrapErrorKind;
use tokio::task::JoinHandle;

use super::server_tests::{enabled_store, KeyFile, Switched};
use super::*;
use crate::encryption::outage::{KeyFault, KeyState};
use crate::encryption::ring::MAKE_BACKOFF;

/// Past `cache_seconds` and `max_unavailable_seconds`: no key is in memory any more.
const LONG: Duration = Duration::from_secs(3600);

/// The timers of [`crate::run`] on a server's state, and its stop.
struct Running {
    stop: tokio::sync::oneshot::Sender<()>,
    ended: JoinHandle<anyhow::Result<()>>,
}

impl Running {
    async fn start(s: &Server) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let state = s.state.clone();
        let ended = tokio::spawn(async move {
            let shutdown = async move {
                let _ = stopped.await;
            };
            // The requests of a test go to the server's own listener.
            let app = axum::Router::new();
            let mut cfg = Config::default();
            cfg.metrics.enabled = false;
            crate::run(&cfg, state, app, listener, shutdown).await
        });
        Self { stop, ended }
    }

    /// Stop, and how long that took.
    async fn stop(self) -> Duration {
        let began = std::time::Instant::now();
        self.stop.send(()).unwrap();
        self.ended.await.unwrap().unwrap();
        began.elapsed()
    }
}

/// Wait until `is`, or fail after 40 seconds: the timer's period is 15 at the shortest.
async fn until(what: &str, is: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    while !is() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A server on an encrypted store whose key service `switched` is, with the shortest period.
async fn server(key: &KeyFile) -> (Deployment, Arc<Switched>, Server) {
    let mut d = key.deployment();
    d.section.as_mut().unwrap().cache_seconds = 30;
    let switched = Switched::of(&d);
    d.service = Some(switched.clone());
    let s = Server::start(&d, enabled_store(&d), None).await;
    (d, switched, s)
}

/// The timer writes the record of an outage as soon as a call meets it, and that of its end at
/// its own time, with no run by hand. The stop ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_timer_of_a_running_server_records_an_outage_and_its_end() {
    let key = KeyFile::new();
    let (d, service, s) = server(&key).await;
    let (token, _) = s.root("alice-0001").await;
    let running = Running::start(&s).await;
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(LONG);
    let v = s.read_web(&token, "x").await;
    assert_eq!(
        v["error"]["data"]["reason"], "encryption_key_unavailable",
        "{v}"
    );
    until("the record of the outage", || {
        s.key_states() == ["encryption.key_unreachable"]
    })
    .await;
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);
    // Asked for again by the timer, with no request.
    until("the keys are back", || s.keys().state() == KeyState::Up).await;
    d.clock.advance(Duration::from_secs(60));
    let states = ["encryption.key_unreachable", "encryption.key_restored"];
    until("the end of the outage", || s.key_states() == states).await;
    let took = running.stop().await;
    assert!(took < Duration::from_secs(5), "{took:?}");
    s.stop().await;
}

/// The record of an outage is written when a call meets it, not at the timer's next period, which
/// is 30 seconds here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_of_an_outage_does_not_wait_for_the_period() {
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    let began = std::time::Instant::now();
    let running = Running::start(&s).await;
    // Past the timer's first run, which is at once.
    tokio::time::sleep(Duration::from_secs(1)).await;
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(LONG);
    s.read_web(&token, "x").await;
    until("the record of the outage", || {
        s.key_states() == ["encryption.key_unreachable"]
    })
    .await;
    let took = began.elapsed();
    assert!(took < s.keys().period(), "{took:?}");
    running.stop().await;
    s.stop().await;
}

/// A key service that takes every call and answers none. What needs no key is answered at once;
/// what needs one is refused when the call's time is over, also when several wait; and the stop
/// does not wait for the call that hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_service_that_hangs_holds_up_neither_the_others_nor_the_stop() {
    /// One call to the key service, with time for a slow machine.
    const BOUND: Duration = Duration::from_secs(20);
    let key = KeyFile::new();
    let (d, service, s) = server(&key).await;
    let (token, lease) = s.root("alice-0001").await;
    service.hang(true);
    d.clock.advance(LONG);
    let began = std::time::Instant::now();
    let waits = {
        let revoke = format!("/admin/leases/{lease}/revoke");
        let calls = async {
            tokio::join!(
                s.read_web(&token, "a"),
                s.read_web(&token, "b"),
                s.read_web(&token, "c"),
            )
        };
        let others = async {
            until("a call waits", || service.waiting() > 0).await;
            let asked = std::time::Instant::now();
            let (status, v) = s.admin("/healthz", None).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            s.admin("/readyz", None).await;
            let (status, v) = s.admin("/admin/approvals", None).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            asked.elapsed()
        };
        let (answers, others) = tokio::join!(calls, others);
        assert!(others < Duration::from_secs(5), "{others:?}");
        for v in [answers.0, answers.1, answers.2] {
            assert_eq!(
                v["error"]["data"]["reason"], "encryption_key_unavailable",
                "{v}"
            );
        }
        let waits = began.elapsed();
        let (status, v) = s.admin(&revoke, Some(json!({"reason": "left"}))).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        waits
    };
    assert!(waits < BOUND, "{waits:?}");
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));

    // The timer hangs in a call as the stop comes.
    d.clock.advance(MAKE_BACKOFF);
    let running = Running::start(&s).await;
    until("the timer waits", || service.waiting() > 0).await;
    let took = running.stop().await;
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(service.waiting() > 0, "it still hangs");
    // The call holds the file of the store until it ends, at its deadline at the latest.
    service.hang(false);
    s.stop().await;
}
