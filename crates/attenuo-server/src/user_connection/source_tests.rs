//! Tests of [`super`]: whose token a key gets, and what the agent is told.

use attenuo_core::Capability;
use attenuo_proxy::testing::test_chain;

use super::super::refresh::refresh_tests::{alice, bed, secs, who, Bed};
use super::super::settings::settings_tests::OTHER_IDP;
use super::*;

const TEXT: &str = "attenuo: the user has to sign in at `tracker` before this server can be used";

impl Bed {
    /// The text of the token that the source gives for a key.
    async fn token(&self, key: &CredentialKey) -> Result<String, UserCredentialError> {
        self.source.credential(key).await?;
        let newest = self.source.newest(key).expect("it is in memory now");
        Ok(self.text(key, &newest))
    }
}

/// Every upstream of one provider gets the user's one token there, and each other part of the key
/// has one of its own.
#[tokio::test(start_paused = true)]
async fn whose_token_a_key_gets() {
    let bed = bed();
    let bob = who("tracker", "bob");
    let partner = Who {
        issuer: OTHER_IDP.into(),
        ..who("tracker", "partner")
    };
    for who in [&alice(), &bob, &partner, &who("code", "alice")] {
        bed.sign_in(who, 1);
    }
    let cases = [
        (
            bed.key("tracker", &alice(), "planner"),
            "access+tracker+alice+2",
        ),
        (
            bed.key("board", &alice(), "planner"),
            "access+tracker+alice+2",
        ),
        (
            bed.key("board", &alice(), "triage"),
            "access+tracker+alice+2",
        ),
        (bed.key("tracker", &bob, "planner"), "access+tracker+bob+2"),
        (
            bed.key("tracker", &partner, "planner"),
            "access+tracker+partner+2",
        ),
        (bed.key("code", &alice(), "planner"), "access+code+alice+2"),
    ];
    for (key, token) in &cases {
        assert_eq!(bed.token(key).await.as_deref(), Ok(*token), "{key:?}");
        assert!(bed
            .source
            .to_search_for(key.user())
            .appears_in(token.as_bytes()));
    }
    assert_eq!(bed.tool.asked().len(), 4);
}

/// A name with another URL is not the upstream: no token, no question, nothing to search for.
#[tokio::test(start_paused = true)]
async fn the_url_is_a_part_of_the_upstream() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    let chain = {
        let mut chain = test_chain("alice", "planner", [Capability::new("*", "*")]);
        chain.originating_user.issuer = alice().issuer;
        chain
    };
    let key = |url| CredentialKey::of(&*bed.source, "tracker", url, &chain).unwrap();
    let good = key("https://tracker.test/mcp");
    bed.token(&good).await.unwrap();
    let credential = bed.source.newest(&good).unwrap();
    let other = key("https://tracker.test/mcp/");
    let unusable = UserCredentialError::BrokerUnusable;
    assert_eq!(bed.source.credential(&other).await.unwrap_err(), unusable);
    assert_eq!(bed.source.newest(&other), None);
    assert_eq!(bed.source.sign_in_needed(&other).await, None);
    assert!(bed.source.to_search_for(other.user()).is_empty());
    let moved = UserCredential::new(&other, "access+tracker+alice+2", None).unwrap();
    assert!(!bed.source.is_still_good(&moved) && bed.source.is_still_good(&credential));
    assert_eq!(bed.source.refused(&moved), None);
    assert!(bed.source.newest(&good).is_some());
}

/// With no connection the agent is told that the user has to sign in, and where, with no page.
/// The question before the decision says the same and asks no tool.
#[tokio::test(start_paused = true)]
async fn a_user_with_no_connection_has_to_sign_in() {
    let bed = bed();
    let key = bed.key("tracker", &alice(), "planner");
    let sign_in = SignIn::new(key.user(), TEXT).unwrap();
    let needed = bed.source.sign_in_needed(&key).await;
    assert_eq!(needed.as_ref(), Some(&sign_in));
    assert_eq!(needed.unwrap().page(), None);
    let error = bed.source.credential(&key).await.unwrap_err();
    assert_eq!(error, UserCredentialError::SignInRequired(sign_in));
    assert!(bed.source.has_sign_in());
    assert_eq!(bed.source.record_value(), "user_connection");
    bed.sign_in(&alice(), 1);
    assert_eq!(bed.source.sign_in_needed(&key).await, None);
    assert!(bed.tool.asked().is_empty(), "the question asks no tool");
    assert_eq!(bed.source.newest(&key), None, "and puts nothing in memory");
    assert!(bed.source.credential(&key).await.is_ok());
}

/// A `401` for a token that ends drops that token, and not a newer one. The next call makes one
/// refresh, and no other within 10 seconds.
#[tokio::test(start_paused = true)]
async fn a_refused_token_that_ends() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    let key = bed.key("tracker", &alice(), "planner");
    bed.token(&key).await.unwrap();
    let first = bed.source.newest(&key).unwrap();
    tokio::time::sleep(secs(11)).await;
    assert_eq!(bed.source.refused(&first), None);
    assert_eq!(bed.source.newest(&key), None);
    assert_eq!(bed.source.sign_in_needed(&key).await, None);
    assert_eq!(bed.token(&key).await.unwrap(), "access+tracker+alice+3");
    let second = bed.source.newest(&key).unwrap();
    // A late answer to a request with the first.
    assert_eq!(bed.source.refused(&first), None);
    assert!(bed.source.newest(&key).is_some());
    // The same token, sent for another agent, is this one.
    let triage = bed
        .source
        .newest(&bed.key("board", &alice(), "triage"))
        .unwrap();
    assert!(triage.has_same_token(&second));
    assert_eq!(bed.source.refused(&triage), None);
    let wait = |seconds| UserCredentialError::Unavailable {
        retry_after_seconds: seconds,
    };
    assert_eq!(bed.token(&key).await, Err(wait(10)));
    tokio::time::sleep(secs(4)).await;
    assert_eq!(bed.token(&key).await, Err(wait(6)));
    assert_eq!(bed.tool.asked().len(), 2);
    tokio::time::sleep(secs(6)).await;
    assert_eq!(bed.token(&key).await.unwrap(), "access+tracker+alice+4");
    assert!(
        bed.store.state(&alice()).unwrap().2.is_some(),
        "nothing is marked"
    );
}

/// A `401` for a token that never ends leaves the row. The answer is that the user has to sign
/// in, and so is the question for 10 seconds. Then the token is tried again.
#[tokio::test(start_paused = true)]
async fn a_refused_token_that_never_ends() {
    let bed = bed();
    let who = who("code", "alice");
    bed.sign_in_for_ever(&who, "a-token-for-ever");
    let before = bed.store.state(&who);
    let key = bed.key("code", &who, "planner");
    for _ in 0..2 {
        assert_eq!(bed.token(&key).await.unwrap(), "a-token-for-ever");
        let credential = bed.source.newest(&key).unwrap();
        let sign_in = bed.source.refused(&credential).unwrap();
        assert!(sign_in.text().contains("sign in at `code`"));
        let needed = bed.source.sign_in_needed(&key).await;
        assert_eq!(needed.as_ref(), Some(&sign_in));
        let error = bed.source.credential(&key).await.unwrap_err();
        assert_eq!(error, UserCredentialError::SignInRequired(sign_in));
        tokio::time::sleep(secs(9)).await;
        assert!(bed.source.sign_in_needed(&key).await.is_some());
        tokio::time::sleep(secs(1)).await;
        assert_eq!(bed.source.sign_in_needed(&key).await, None);
        assert_eq!(bed.store.state(&who), before);
    }
    let refused = bed.host.counted();
    let refused = refused.iter().filter(|o| **o == Outcome::RefusedByUpstream);
    assert_eq!(refused.count(), 2);
}

/// Seconds are rounded up, and never 0.
#[test]
fn whole_seconds() {
    assert_eq!(seconds(Duration::ZERO), 1);
    assert_eq!(seconds(Duration::from_millis(1001)), 2);
    assert_eq!(seconds(secs(10)), 10);
}
