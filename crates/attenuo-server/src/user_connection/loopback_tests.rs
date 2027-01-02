//! The source with the real client of a tool ([`ProviderClient`]), which asks a server on
//! loopback: what the tool is sent, and what its answers do to the memory and the row.
//!
//! The clock is paused, and [`stand_still`] keeps it from running ahead while a socket is waited
//! for.

use attenuo_proxy::{UserCredentialError, UserCredentialSource};
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::*;

/// The clock moves only when a test moves it, until this is dropped.
fn stand_still() -> std::sync::mpsc::Sender<()> {
    let (keep, wait) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = wait.recv();
    });
    keep
}

/// What the tool answers to a refresh token. `None` is no answer at all.
type Gives = fn(&str) -> Option<(u16, Value)>;

/// The token address of a tool.
#[derive(Clone)]
struct Address {
    base: String,
    /// The refresh tokens it was sent.
    got: Arc<Mutex<Vec<String>>>,
}

impl Address {
    async fn start(gives: Gives) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let it = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            got: Arc::default(),
        };
        let got = it.got.clone();
        let app = axum::Router::new().route(
            "/token",
            axum::routing::post(move |body: String| async move {
                let fields: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
                    .into_owned()
                    .collect();
                assert_eq!(fields["grant_type"], "refresh_token");
                let token = fields["refresh_token"].clone();
                got.lock().unwrap().push(token.clone());
                let Some((status, answer)) = gives(&token) else {
                    std::future::pending::<()>().await;
                    unreachable!()
                };
                (StatusCode::from_u16(status).unwrap(), answer.to_string())
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        it
    }

    fn got(&self) -> Vec<String> {
        self.got.lock().unwrap().clone()
    }

    /// A bed whose `tracker` is this tool, and the source that asks it.
    fn bed(&self) -> (Bed, Arc<UserConnections<ProviderClient>>) {
        let here = |c: &mut Config| tracker(c).token_url = Some(format!("{}/token", self.base));
        let (bed, settings) = (bed_with(here), settings(here));
        let client = |(name, provider): (&String, &Arc<ProviderSettings>)| {
            let secret = Zeroizing::new("a secret of a test".to_owned());
            let client = ProviderClient::new(&provider.entry, secret).unwrap();
            (name.clone(), client)
        };
        let tools = settings.providers.iter().map(client).collect();
        let logins = Logins::new(
            bed.tenant.clone(),
            settings,
            tools,
            bed.connections.clone(),
            bed.store.clone(),
            bed.host.clone(),
        );
        (bed, Arc::new(UserConnections::new(logins)))
    }
}

/// The answer of a tool that gives a new refresh token at each refresh.
fn rotates(token: &str) -> Option<(u16, Value)> {
    let next = next(token);
    let answer = json!({
        "access_token": format!("access+{next}"), "token_type": "Bearer", "expires_in": 3600,
        "refresh_token": next,
    });
    Some((200, answer))
}

/// Is `credential` the token `text` for `key`?
fn is(credential: &UserCredential, key: &CredentialKey, text: &str) -> bool {
    UserCredential::new(key, text, None).is_ok_and(|other| other == *credential)
}

/// The first token of a user who signed in is got with the stored refresh token. The new one is
/// stored, and the next call finds the access token in memory.
#[tokio::test(start_paused = true)]
async fn the_first_token_after_a_sign_in() {
    let _still = stand_still();
    let tool = Address::start(rotates).await;
    let (bed, source) = tool.bed();
    bed.sign_in(&alice(), 1);
    let key = bed.key("tracker", &alice(), "planner");
    for _ in 0..2 {
        source.credential(&key).await.unwrap();
        let newest = source.newest(&key).unwrap();
        assert!(is(&newest, &key, "access+tracker+alice+2"));
        assert!(source.is_still_good(&newest));
    }
    assert_eq!(tool.got(), ["tracker+alice+1"]);
    let row = bed.store.token(&alice());
    assert_eq!(row.as_deref(), Some("tracker+alice+2"));
}

/// When the access token is over, the refresh token that the tool gave last is sent.
#[tokio::test(start_paused = true)]
async fn a_token_that_is_over_is_refreshed() {
    let _still = stand_still();
    let tool = Address::start(rotates).await;
    let (bed, source) = tool.bed();
    bed.sign_in(&alice(), 1);
    let key = bed.key("tracker", &alice(), "planner");
    source.credential(&key).await.unwrap();
    advance(secs(3600)).await;
    assert!(source.newest(&key).is_none());
    source.credential(&key).await.unwrap();
    let newest = source.newest(&key).unwrap();
    assert!(is(&newest, &key, "access+tracker+alice+3"));
    assert_eq!(tool.got(), ["tracker+alice+1", "tracker+alice+2"]);
    let row = bed.store.token(&alice());
    assert_eq!(row.as_deref(), Some("tracker+alice+3"));
}

/// A refresh token that the tool refuses ends the connection: the row is marked, there is one
/// record, the user is told to sign in, and the tool is not asked again.
#[tokio::test(start_paused = true)]
async fn a_refused_refresh_token() {
    let _still = stand_still();
    let tool = Address::start(|_| Some((400, json!({"error": "invalid_grant"})))).await;
    let (bed, source) = tool.bed();
    bed.sign_in(&alice(), 1);
    let key = bed.key("tracker", &alice(), "planner");
    for _ in 0..2 {
        let error = source.credential(&key).await.unwrap_err();
        assert!(matches!(error, UserCredentialError::SignInRequired(_)));
        assert!(source.sign_in_needed(&key).await.is_some());
    }
    assert_eq!(tool.got(), ["tracker+alice+1"]);
    let (_, version, token) = bed.store.state(&alice()).unwrap();
    assert_eq!((version, token), (2, None));
    assert_eq!(bed.host.ended().len(), 1);
}

/// A tool that does not answer has 10 seconds for each try. The row stays, and once two users
/// got no answer in time the tool is paused for everyone.
#[tokio::test(start_paused = true)]
async fn a_tool_that_does_not_answer_in_time() {
    let _still = stand_still();
    let tool = Address::start(|_| None).await;
    let (bed, source) = tool.bed();
    let carol = who("tracker", "carol");
    for who in [&alice(), &bob(), &carol] {
        bed.sign_in(who, 1);
    }
    let unavailable = |seconds| UserCredentialError::Unavailable {
        retry_after_seconds: seconds,
    };
    for (user, tries) in [(alice(), 2), (bob(), 1)] {
        let before = (tool.got().len(), Instant::now());
        let key = bed.key("tracker", &user, "planner");
        let source = source.clone();
        let call = tokio::spawn(async move { source.credential(&key).await });
        while !call.is_finished() {
            // Real time for the sockets between two steps of the paused clock.
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(2)))
                .await
                .unwrap();
            advance(Duration::from_millis(100)).await;
        }
        assert_eq!(call.await.unwrap().unwrap_err(), unavailable(10));
        assert_eq!(tool.got().len() - before.0, tries);
        let least = secs(if tries == 2 { 22 } else { 10 });
        let took = before.1.elapsed();
        assert!((least..least + secs(3)).contains(&took), "{took:?}");
    }
    let key = bed.key("tracker", &carol, "planner");
    let error = source.credential(&key).await.unwrap_err();
    // Part of the 5 seconds may be over, by the steps of the clock.
    assert!((1..=5).any(|left| error == unavailable(left)), "{error:?}");
    assert_eq!(tool.got().len(), 3);
    for user in [&alice(), &bob()] {
        assert_eq!(bed.store.state(user).unwrap().1, 1, "the row stays");
    }
}
