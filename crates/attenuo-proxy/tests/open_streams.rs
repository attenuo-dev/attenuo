//! How many response streams are open at once, and what a long answer takes while it goes to its
//! client (`attenuo_proxy::answer_room`), over real connections.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::Capability;
use attenuo_proxy::answer_room::WHOLE;
use attenuo_proxy::jsonrpc::{CODE_TOO_MANY, CODE_UNAVAILABLE};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, AnswerRoom, ProxyConfig, SessionPool, UpstreamConfig, REASON_OVERLOADED,
    REASON_TOO_MANY_STREAMS,
};
use futures_util::StreamExt;
use serde_json::{json, Value};

const SERVER: &str = "github";

struct Harness {
    upstream: FakeMcpServer,
    _up: Spawned,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
    room: Arc<AnswerRoom>,
}

impl Harness {
    /// A proxy with room for `max` streams, `each` of one principal: `alice` and `bob` are two.
    async fn start(upstream: FakeMcpServer, max: usize, each: usize) -> anyhow::Result<Self> {
        let up = upstream.spawn().await?;
        let chain = |user, agent| test_chain(user, agent, [Capability::new(SERVER, "*")]);
        let authorizer = Arc::new(
            StaticAuthorizer::new()
                .with_chain("alice", chain("user:alice", "agent:a"))
                .with_chain("bob", chain("user:bob", "agent:b")),
        );
        let room = AnswerRoom::new(WHOLE, SessionPool::named("whole", None, max), each);
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse()?,
            vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
        )
        .with_answer_room(room.clone());
        let proxy = spawn_router(router(config, authorizer.clone())).await?;
        Ok(Self {
            upstream,
            _up: up,
            proxy,
            authorizer,
            room,
        })
    }

    async fn listen(&self, bearer: &str) -> anyhow::Result<reqwest::Response> {
        let request = reqwest::Client::new()
            .get(self.proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "text/event-stream")
            .bearer_auth(bearer);
        Ok(request.send().await?)
    }

    async fn call(&self, bearer: &str) -> anyhow::Result<reqwest::Response> {
        let request = reqwest::Client::new()
            .post(self.proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(bearer)
            .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": "read_file", "arguments": {}}}));
        Ok(request.send().await?)
    }

    /// The answer to a call of `bearer`, a stream that stays open ([`streaming`]).
    async fn watch(&self, bearer: &str) -> anyhow::Result<reqwest::Response> {
        let request = reqwest::Client::new()
            .post(self.proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(bearer)
            .json(&json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                          "params": {"name": "watch", "arguments": {}}}));
        Ok(request.send().await?)
    }

    /// The streams open, once they are `n`.
    async fn open(&self, n: usize) {
        for _ in 0..500 {
            if self.room.now().2 == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} streams are open, not {n}", self.room.now().2);
    }
}

/// An upstream with listen streams, whose tool `watch` is answered by a stream that stays open.
fn streaming() -> FakeMcpServer {
    FakeMcpServer::new(&["read_file", "watch"])
        .with_listen_stream(true)
        .with_hanging_tool("watch")
}

/// `refused` is the refusal of one stream more, with `code`, `reason` and the id `id`.
async fn assert_refused(refused: reqwest::Response, id: Value, status: u16, code: i64, why: &str) {
    assert_eq!(refused.status().as_u16(), status);
    assert_eq!(refused.headers()["retry-after"], "1");
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["error"]["code"], code, "{body}");
    assert_eq!(body["error"]["data"]["reason"], why, "{body}");
    assert_eq!(body["id"], id, "{body}");
}

/// A principal with as many streams open as it may have is refused one more, and a call too,
/// whose answer could be one: nothing of it is decided or sent. Another principal goes on. A
/// stream that its client left makes room for the next.
#[tokio::test]
async fn a_principal_at_its_streams_leaves_those_of_others() -> anyhow::Result<()> {
    let h = Harness::start(streaming(), 8, 2).await?;
    let first = h.listen("alice").await?;
    let _second = h.watch("alice").await?;
    assert_eq!(first.status(), 200);
    h.open(2).await;
    let decided = h.authorizer.decisions().len();
    let too_many = REASON_TOO_MANY_STREAMS;
    let third = h.listen("alice").await?;
    assert_refused(third, Value::Null, 429, CODE_TOO_MANY, too_many).await;
    let call = h.call("alice").await?;
    assert_refused(call, json!(7), 429, CODE_TOO_MANY, too_many).await;
    assert_eq!(h.upstream.recorded_calls().len(), 1);
    assert_eq!(h.authorizer.decisions().len(), decided);

    assert_eq!(h.call("bob").await?.status(), 200);
    assert_eq!(h.upstream.recorded_calls().len(), 2);
    assert_eq!(h.listen("bob").await?.status(), 200);

    drop(first);
    h.open(1).await;
    assert_eq!(h.call("alice").await?.status(), 200);
    Ok(())
}

/// When all streams of the server are open, one more of anybody is refused as an overloaded
/// server refuses.
#[tokio::test]
async fn a_server_at_its_streams_refuses_one_more() -> anyhow::Result<()> {
    let h = Harness::start(streaming(), 1, 2).await?;
    let open = h.watch("alice").await?;
    h.open(1).await;
    let call = h.call("bob").await?;
    assert_refused(call, json!(7), 503, CODE_UNAVAILABLE, REASON_OVERLOADED).await;
    let listen = h.listen("bob").await?;
    assert_refused(
        listen,
        Value::Null,
        503,
        CODE_UNAVAILABLE,
        REASON_OVERLOADED,
    )
    .await;
    assert_eq!(h.upstream.recorded_calls().len(), 1);
    drop(open);
    h.open(0).await;
    assert_eq!(h.call("bob").await?.status(), 200);
    Ok(())
}

/// Listen streams alone never stand in the way of a call: one more of them is refused, of a
/// principal and of the server, while calls of the same principal and of another go on, also
/// those answered by a stream. Every place comes back.
#[tokio::test]
async fn listen_streams_leave_places_for_calls() -> anyhow::Result<()> {
    let h = Harness::start(streaming(), 6, 4).await?;
    let calls_pass = |open: usize| {
        let h = &h;
        async move {
            for caller in ["alice", "bob"] {
                let answer = h.call(caller).await?;
                assert_eq!(answer.status(), 200, "{caller}");
                answer.bytes().await?;
                let stream = h.watch(caller).await?;
                assert_eq!(stream.status(), 200, "{caller}");
                h.open(open + 1).await;
                drop(stream);
                h.open(open).await;
            }
            anyhow::Ok(())
        }
    };
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(h.listen("alice").await?);
    }
    h.open(3).await;
    let one_more = h.listen("alice").await?;
    let too_many = REASON_TOO_MANY_STREAMS;
    assert_refused(one_more, Value::Null, 429, CODE_TOO_MANY, too_many).await;
    calls_pass(3).await?;
    open.push(h.listen("bob").await?);
    h.open(4).await;
    assert!(open.iter().all(|stream| stream.status() == 200));
    let one_more = h.listen("bob").await?;
    let overloaded = REASON_OVERLOADED;
    assert_refused(one_more, Value::Null, 503, CODE_UNAVAILABLE, overloaded).await;
    calls_pass(4).await?;
    drop(open);
    h.open(0).await;
    assert_eq!(h.listen("bob").await?.status(), 200);
    Ok(())
}

/// Every end of an answer gives back what it had: a plain one, an event stream that ends, a
/// refusal of the upstream, and one that no upstream gave.
#[tokio::test]
async fn an_answer_that_ends_gives_its_place_back() -> anyhow::Result<()> {
    for sse in [false, true] {
        let upstream = FakeMcpServer::new(&["read_file"]).with_sse(sse);
        let h = Harness::start(upstream, 1, 1).await?;
        for _ in 0..3 {
            let answer = h.call("alice").await?;
            assert_eq!(answer.status(), 200, "sse: {sse}");
            answer.bytes().await?;
            h.open(0).await;
        }
        h.upstream
            .set_answer("tools/call", Some(("text/plain", "no such thing")));
        h.call("alice").await?.bytes().await?;
        h.open(0).await;
        let Harness {
            _up, proxy, room, ..
        } = h;
        drop(_up);
        let gone = reqwest::Client::new()
            .post(proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice")
            .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}));
        assert_ne!(gone.send().await?.status(), 200);
        assert_eq!(room.now(), (WHOLE.medium, WHOLE.large, 0, 0));
    }
    Ok(())
}

/// A long answer reaches its client whole, with its length said before, and its places are free
/// afterwards. A client that leaves in the middle of one frees them too.
#[tokio::test]
async fn a_long_answer_takes_its_places_until_it_is_taken() -> anyhow::Result<()> {
    // More than the socket buffers of the two sides take while the client reads nothing.
    let text = "ab cd ".repeat(1_700_000);
    let message = json!({"jsonrpc": "2.0", "id": 7, "result": {
        "content": [{"type": "text", "text": text}], "isError": false}});
    let free = (WHOLE.medium, WHOLE.large, 0, 0);
    for sse in [false, true] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let (media, body) = match sse {
            false => ("application/json", message.to_string()),
            true => (
                "text/event-stream",
                format!("event: message\ndata: {message}\n\n"),
            ),
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream, 4, 4).await?;
        let answer = h.call("alice").await?;
        assert_eq!(answer.status(), 200);
        let length = answer.content_length();
        let taken = answer.bytes().await?;
        if !sse {
            assert_eq!(length, Some(taken.len() as u64));
        }
        let text = String::from_utf8(taken.to_vec())?;
        let json = match sse {
            false => text.as_str(),
            true => text.split_once("data: ").unwrap().1.trim_end(),
        };
        assert_eq!(serde_json::from_str::<Value>(json)?, message);

        let left = h.call("alice").await?;
        assert_ne!(h.room.now(), free, "sse: {sse}");
        drop(left);
        for _ in 0..500 {
            if h.room.now() == free {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(h.room.now(), free, "sse: {sse}");
    }
    Ok(())
}

/// The record of a long message that is not written yet keeps the places of the message, whether
/// or not its answer was taken.
#[tokio::test]
async fn a_record_that_is_not_written_keeps_the_places_of_its_message() -> anyhow::Result<()> {
    let message = json!({"jsonrpc": "2.0", "id": 7, "result": {
        "content": [{"type": "text", "text": "ab cd ".repeat(50_000)}], "isError": false}});
    for (media, body) in [
        ("application/json", message.to_string()),
        ("text/event-stream", format!("data: {message}\n\n")),
    ] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream, 4, 4).await?;
        h.authorizer.keep_message_rooms(true);
        h.call("alice").await?.bytes().await?;
        h.open(0).await;
        assert_eq!(h.room.now().0, WHOLE.medium - 1, "{media}");
        h.authorizer.keep_message_rooms(false);
        assert_eq!(h.room.now().0, WHOLE.medium, "{media}");
    }
    Ok(())
}

/// A `DELETE` is not refused for want of a stream.
#[tokio::test]
async fn a_delete_goes_through_when_no_stream_is_free() -> anyhow::Result<()> {
    let h = Harness::start(streaming(), 1, 1).await?;
    let delete = || {
        reqwest::Client::new()
            .delete(h.proxy.url(&format!("/mcp/{SERVER}")))
            .bearer_auth("alice")
            .send()
    };
    let free = delete().await?.status();
    let _open = h.watch("alice").await?;
    h.open(1).await;
    assert_eq!(h.listen("alice").await?.status(), 429);
    assert_eq!(delete().await?.status(), free);
    Ok(())
}

/// An answer to a `DELETE` that is a stream is left out when none is free.
#[tokio::test]
async fn a_stream_to_a_delete_is_left_out_when_none_is_free() -> anyhow::Result<()> {
    let (proxy, _up, room, _) = relaying_with(false, || {
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message",
            "params": {"level": "info", "data": "x"}});
        let first = Ok::<_, std::io::Error>(format!("data: {note}\n\n"));
        let open = futures_util::stream::iter([first]).chain(futures_util::stream::pending());
        axum::response::Response::builder()
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from_stream(open))
            .unwrap()
    })
    .await?;
    let client = reqwest::Client::new();
    let url = proxy.url(&format!("/mcp/{SERVER}"));
    let send = |method: axum::http::Method| {
        let request = client.request(method, &url).bearer_auth("alice");
        request.header("accept", "text/event-stream").send()
    };
    let mut open = Vec::new();
    for n in 1..=4 {
        let mut answer = send(axum::http::Method::DELETE).await?;
        assert!(answer.chunk().await?.is_some());
        assert_eq!(room.now().2, n);
        open.push(answer);
    }
    assert_eq!(send(axum::http::Method::GET).await?.status(), 429);
    let left_out = send(axum::http::Method::DELETE).await?;
    assert_eq!(left_out.status(), 200);
    let body = tokio::time::timeout(Duration::from_secs(20), left_out.bytes()).await??;
    assert!(body.is_empty(), "{body:?}");
    assert_eq!(room.now().2, 4);
    Ok(())
}

/// A caller whose token is not live gets the refusal of its token when no stream is free, as it
/// does when one is.
#[tokio::test]
async fn a_caller_without_a_live_lease_learns_nothing_of_the_streams() -> anyhow::Result<()> {
    let h = Harness::start(streaming(), 1, 1).await?;
    let _open = h.watch("alice").await?;
    h.open(1).await;
    assert_eq!(h.call("bob").await?.status(), 503);
    h.authorizer.revoke("bob");
    assert_eq!(h.call("bob").await?.status(), 401);
    Ok(())
}

/// A proxy of an upstream that gives `answer` to everything, and has a credential.
async fn relaying(
    answer: impl Fn() -> axum::response::Response + Clone + Send + Sync + 'static,
) -> anyhow::Result<(Spawned, Spawned, Arc<AnswerRoom>)> {
    let (proxy, up, room, _) = relaying_with(true, answer).await?;
    Ok((proxy, up, room))
}

async fn relaying_with(
    credential: bool,
    answer: impl Fn() -> axum::response::Response + Clone + Send + Sync + 'static,
) -> anyhow::Result<(Spawned, Spawned, Arc<AnswerRoom>, Arc<StaticAuthorizer>)> {
    use attenuo_proxy::{
        CredentialConfig, CredentialKind, UpstreamCredential, UpstreamCredentials,
    };
    let all = move || {
        let answer = answer.clone();
        async move { answer() }
    };
    let up = spawn_router(axum::Router::new().fallback(all)).await?;
    let url = up.url("/mcp");
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
    ));
    let room = AnswerRoom::new(WHOLE, SessionPool::named("whole", None, 4), 4);
    let kind = CredentialKind::Bearer;
    let mut credentials = UpstreamCredentials::new();
    let mut upstream = UpstreamConfig::new(SERVER, &url);
    if credential {
        let credential = UpstreamCredential::new(kind, None, "not-in-any-answer", &url)?;
        credentials.insert(SERVER, credential);
        let source = CredentialConfig::new(kind).with_secret_env("UNUSED_IN_THE_PROXY");
        upstream = upstream.with_credential(source);
    }
    let config = ProxyConfig::new("127.0.0.1:0".parse()?, vec![upstream])
        .with_credentials(credentials)
        .with_max_upstream_body_bytes(1 << 20)
        .with_answer_room(room.clone());
    let proxy = spawn_router(router(config, authorizer.clone())).await?;
    Ok((proxy, up, room, authorizer))
}

/// So does the record of a long message that an upstream sends on its own in its answer to a
/// `DELETE`: a plain one, a stream, and a stream that is read whole.
#[tokio::test]
async fn the_record_of_a_message_to_a_delete_keeps_its_places() -> anyhow::Result<()> {
    let message = json!({"jsonrpc": "2.0", "method": "notifications/message",
        "params": {"level": "info", "data": "ab cd ".repeat(50_000)}});
    let event = format!("data: {message}\n\n");
    for (credential, media, body) in [
        (true, "application/json", message.to_string()),
        (true, "text/event-stream", event.clone()),
        (false, "text/event-stream", event),
    ] {
        let (proxy, _up, room, authorizer) = relaying_with(credential, move || {
            axum::response::Response::builder()
                .header("content-type", media)
                .body(axum::body::Body::from(body.clone()))
                .unwrap()
        })
        .await?;
        authorizer.keep_message_rooms(true);
        let delete = reqwest::Client::new()
            .delete(proxy.url(&format!("/mcp/{SERVER}")))
            .bearer_auth("alice");
        let taken = delete.send().await?.bytes().await?;
        assert!(taken.len() > 300_000, "{media}: {}", taken.len());
        for _ in 0..500 {
            if room.now().2 == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(room.now().0, WHOLE.medium - 1, "{media}, {credential}");
        authorizer.keep_message_rooms(false);
        assert_eq!(room.now().0, WHOLE.medium, "{media}, {credential}");
    }
    Ok(())
}

/// A plain answer takes its places by the length its head declares, before any of it came, and
/// gives them back when its client leaves.
#[tokio::test]
async fn a_declared_length_takes_its_place_before_the_answer_came() -> anyhow::Result<()> {
    let (proxy, _up, room) = relaying(|| {
        let nothing = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        axum::response::Response::builder()
            .header("content-type", "application/json")
            .header("content-length", "500000")
            .body(axum::body::Body::from_stream(nothing))
            .unwrap()
    })
    .await?;
    let call = reqwest::Client::new()
        .post(proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth("alice")
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}));
    let call = tokio::spawn(call.send());
    let places = |n| {
        let room = room.clone();
        async move {
            for _ in 0..500 {
                if room.now().0 == n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("{} medium places are free, not {n}", room.now().0);
        }
    };
    places(WHOLE.medium - 1).await;
    call.abort();
    places(WHOLE.medium).await;
    Ok(())
}

/// A body that is read whole is refused as too large when its values cost more than a message
/// may, as the kind of body that it is: a quote in a line of an event stream opens no string.
#[tokio::test]
async fn a_body_of_too_many_values_is_refused_as_too_large() -> anyhow::Result<()> {
    use axum::http::Method;
    let lists = "[".repeat(200_000);
    for (method, media, body) in [
        (Method::GET, "application/json", lists.clone()),
        (
            Method::DELETE,
            "text/event-stream",
            format!(": a \" comment\ndata: {lists}\n\n"),
        ),
    ] {
        let (proxy, _up, room) = relaying(move || {
            axum::response::Response::builder()
                .status(405)
                .header("content-type", media)
                .body(axum::body::Body::from(body.clone()))
                .unwrap()
        })
        .await?;
        let answer = reqwest::Client::new()
            .request(method, proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "text/event-stream")
            .bearer_auth("alice")
            .send()
            .await?;
        assert_eq!(answer.status(), 502, "{media}");
        let body: Value = answer.json().await?;
        let reason = &body["error"]["data"]["reason"];
        assert_eq!(reason, "upstream_body_too_large", "{media}");
        assert_eq!(room.now(), (WHOLE.medium, WHOLE.large, 0, 0), "{media}");
    }
    Ok(())
}
