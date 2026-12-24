//! A node alone on its database that cannot confirm a renewal. It cannot know that no other
//! node waits for the lease, so it stops at its self-fence like any leader, and it leads again
//! by itself once the database answers.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::*;

/// A TCP relay on 127.0.0.1 in front of the test's database. While it is held, bytes are read
/// and kept, new connections among them: a database that stopped answering.
struct Relay {
    port: u16,
    held: watch::Sender<bool>,
    accepting: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// A relay to the host and port of `url`, `postgres://user@host:port/db`.
    async fn new(url: &str) -> Self {
        let target = match host_and_port(url) {
            at if at
                .rsplit(':')
                .next()
                .is_some_and(|p| p.parse::<u16>().is_ok()) =>
            {
                at.to_owned()
            }
            host => format!("{host}:5432"),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (held, wait) = watch::channel(false);
        let accepting = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(&target).await else {
                    continue;
                };
                let (from_client, to_client) = client.into_split();
                let (from_server, to_server) = server.into_split();
                tokio::spawn(pump(from_client, to_server, wait.clone()));
                tokio::spawn(pump(from_server, to_client, wait.clone()));
            }
        });
        Self {
            port,
            held,
            accepting,
        }
    }

    /// `url` with its host and port replaced by the relay's.
    fn route(&self, url: &str) -> String {
        url.replacen(
            &format!("@{}", host_and_port(url)),
            &format!("@127.0.0.1:{}", self.port),
            1,
        )
    }

    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// Copy `from` to `to`, keeping what was read while the relay is held.
async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mut held: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(n) = from.read(&mut buf).await {
        // An error: the relay is gone, and what it held goes on.
        let _ = held.wait_for(|held| !held).await;
        if n == 0 || to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

fn host_and_port(url: &str) -> &str {
    let (_, rest) = url.split_once('@').expect("a URL with a user");
    rest.split(['/', '?']).next().unwrap()
}

/// The database stops answering a node that is alone on it, for longer than its TTL less the
/// margin. The node serves until its self-fence and no longer: every route that needs a leader
/// answers `503 not_leader` with a `Retry-After`, while `/healthz` stays 200, so nothing
/// restarts it. When the database answers again the node renews its lease, which nobody took,
/// at the same epoch, and serves after a takeover of its own, in a new term.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lone_node_that_cannot_renew_stops_serving_until_the_database_answers() {
    let Some(mut db) =
        Db::new("a_lone_node_that_cannot_renew_stops_serving_until_the_database_answers").await
    else {
        return;
    };
    let relay = Relay::new(&db.config.url).await;
    // The node's connections go through the relay; those of the test do not.
    db.config.url = relay.route(&db.config.url);
    // How long the node waits for the check it makes before it uses a new connection for its
    // lease, while the relay is held.
    db.config.io_timeout = Duration::from_secs(5);
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let term = a.state().leadership.state().term;

    // One renewal for the short lease, then no answer any more. From here on a renewal has the
    // time the product gives it with that lease, and the thread ticks on: none is confirmed.
    a.state().leadership.pause_ticks(true);
    a.set_ttl(SHORT_TTL, SHORT_MARGIN).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    relay.hold(true);
    a.set_lease(SHORT_TTL, SHORT_MARGIN, SHORT_TTL - SHORT_MARGIN)
        .await;
    let until = a.fence().until_for_tests().expect("a leads");
    a.state().leadership.pause_ticks(false);
    assert!(
        eventually(|| a.serving().is_none()).await,
        "it serves with no renewal confirmed"
    );
    assert!(
        Instant::now() >= until,
        "it stopped serving before its self-fence"
    );
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    let refused = a
        .client
        .get(a.main.url("/admin/audit"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()["retry-after"], "1");
    let v: Value = refused.json().await.unwrap();
    assert_eq!(code_of(&v), Some("not_leader"), "{v}");
    assert_eq!(a.get("/healthz").await.0, StatusCode::OK);

    let late = a.try_tick().await;
    assert!(late.is_err(), "a renewal was confirmed: {late:?}");

    // The database answers again; what the node renews from here on is its long lease.
    a.set_ttl(TTL, MARGIN).await;
    assert_eq!(a.serving(), None, "it serves with no renewal confirmed");
    relay.hold(false);
    assert_eq!(
        eventually_serving(&a).await,
        Some(1),
        "it never served again"
    );
    assert!(a.state().leadership.state().term > term, "not a new term");
    assert_eq!(takeover_count(&a, true), 2);
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::OK, json!({"leader": true}))
    );
    let (status, v) = a.get("/admin/audit").await;
    assert_eq!(status, StatusCode::OK, "{v}");
}
