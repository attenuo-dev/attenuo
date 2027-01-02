//! Rules of a refresh that hold whoever calls: when a tool is paused, how long a token is good,
//! which build may use one, and what stays in the row.

use super::*;

// --- a tool that does not answer -----------------------------------------------------------

/// The answers of a tool that hangs for each user in `hangs`: no answer after 10 seconds.
fn hangs_for(bed: &Bed, hangs: &'static [&'static str]) {
    bed.tool.answer(move |token, _| async move {
        if hangs.iter().any(|user| token.contains(user)) {
            sleep(secs(10)).await;
            return Err(AskError::TimedOut);
        }
        Ok(rotated(&token))
    });
}

/// Time-outs of two users pause the tool for everyone, for 5 seconds, and each further one does
/// until it answers again. Those of one user do not, and another tool is not held up.
#[tokio::test(start_paused = true)]
async fn time_outs_of_two_users_pause_the_tool() {
    let bed = Arc::new(bed());
    let carol = who("tracker", "carol");
    for who in [&alice(), &bob(), &carol, &who("code", "alice")] {
        bed.sign_in(who, 1);
    }
    hangs_for(&bed, &["tracker+alice", "tracker+bob"]);
    // Twice for one user: 10 seconds, 2 between the tries, and 10 again.
    assert_eq!(bed.get(&alice()).await, later(10));
    assert_eq!(bed.tool.asked().len(), 2);
    assert_eq!(
        bed.connections
            .may_send(&carol, &bed.settings_of("tracker")),
        Ok(0)
    );
    // The first time-out of the second user is enough, and there is no second try.
    let call = bed.call(&bob());
    sleep(secs(11)).await;
    assert_eq!(bed.tool.asked().len(), 3);
    assert_eq!(bed.get(&carol).await, later(4));
    assert_eq!(
        bed.get(&who("code", "alice")).await,
        token("access+code+alice+2")
    );
    assert_eq!(call.await.unwrap(), later(10));
    assert_eq!(bed.tool.asked().len(), 4);
    sleep(secs(5)).await;
    // It did not answer since, so one more is enough.
    assert_eq!(bed.get(&alice()).await, later(10));
    assert_eq!(bed.tool.asked().len(), 5);
    assert_eq!(bed.get(&carol).await, later(3));
    sleep(secs(3)).await;
    assert_eq!(bed.get(&carol).await, token("access+tracker+carol+2"));
    // An answer ends the count, whatever it was.
    assert_eq!(bed.get(&bob()).await, later(10));
    assert_eq!(bed.tool.asked().len(), 8);
    assert_eq!(
        bed.connections
            .may_send(&carol, &bed.settings_of("tracker")),
        Ok(1)
    );
}

/// Every answer ends the count of users, also a refusal. A request that was sent before the last
/// answer does not count, and neither does a connection that the tool closed.
#[tokio::test(start_paused = true)]
async fn what_counts_as_no_answer() {
    let bed = bed();
    let settings = bed.settings_of("tracker");
    let connections = &bed.connections;
    let answers = || connections.may_send(&alice(), &settings);
    let heard = |who: &In, heard, answers| connections.heard(who, &settings, heard, answers);
    heard(&alice(), Heard::TimedOut, 0);
    heard(&alice(), Heard::TimedOut, 0);
    heard(&bob(), Heard::Closed, 0);
    assert_eq!(answers(), Ok(0));
    heard(&bob(), Heard::Answer, 0);
    assert_eq!(answers(), Ok(1));
    heard(&bob(), Heard::TimedOut, 1);
    heard(&alice(), Heard::TimedOut, 0);
    assert_eq!(answers(), Ok(1), "sent before the answer");
    // A build with other settings says nothing about the tool in force.
    let other = settings_with_another_secret();
    connections.heard(&alice(), &other, Heard::TimedOut, 1);
    connections.heard(&alice(), &other, Heard::NoConnection, 1);
    assert_eq!(answers(), Ok(1));
    heard(&alice(), Heard::TimedOut, 1);
    assert_eq!(answers(), Err(No::NotNow(secs(5))));

    for refusal in [
        AskError::Refused,
        AskError::NotAccepted,
        AskError::Unreadable,
        AskError::Busy {
            retry_after_seconds: None,
        },
        AskError::NoAnswer,
    ] {
        let bed = self::bed();
        bed.sign_in(&alice(), 1);
        bed.tool.answer(move |_, _| async move { Err(refusal) });
        let settings = bed.settings_of("tracker");
        bed.connections.heard(&bob(), &settings, Heard::TimedOut, 0);
        let _ = bed.get(&alice()).await;
        let answered = u64::from(refusal != AskError::NoAnswer);
        assert_eq!(
            bed.connections.may_send(&bob(), &settings),
            Ok(answered),
            "{refusal:?}"
        );
        bed.connections
            .heard(&alice(), &settings, Heard::TimedOut, answered);
        let paused = bed.connections.may_send(&bob(), &settings).is_err();
        assert_eq!(paused, answered == 0, "{refusal:?}");
    }
}

fn settings_with_another_secret() -> Arc<ProviderSettings> {
    settings(|c| tracker(c).pkce = Some(false)).providers["tracker"].clone()
}

/// A pause is that of the tool, so a tenants reload that leaves the entry as it was keeps it, and
/// so are the 64 places.
#[tokio::test(start_paused = true)]
async fn a_reload_keeps_the_pause_and_the_places() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    let settings = bed.settings_of("tracker");
    bed.connections
        .heard(&alice(), &settings, Heard::NoConnection, 0);
    let places = bed.connections.places_at_tool(&alice()).unwrap();
    let again = bed.again(|_| ());
    assert_eq!(again.get(&alice()).await, later(5));
    assert!(bed.tool.asked().is_empty());
    let now = bed.connections.places_at_tool(&alice()).unwrap();
    assert!(Arc::ptr_eq(&places, &now));
}

/// A pause that begins while a refresh waits for a place at the tool holds for it.
#[tokio::test(start_paused = true)]
async fn a_pause_stops_who_waits_for_a_place() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let places = bed.connections.places_at_tool(&alice()).unwrap();
    let all = u32::try_from(PLACES).unwrap();
    let all = places.acquire_many_owned(all).await.unwrap();
    let call = bed.call(&alice());
    sleep(secs(2)).await;
    let settings = bed.settings_of("tracker");
    bed.connections
        .heard(&bob(), &settings, Heard::NoConnection, 0);
    drop(all);
    assert_eq!(call.await.unwrap(), later(5));
    assert!(bed.tool.asked().is_empty());
}

/// The rest after a refresh is that of the settings it was made with, and that of the login: a
/// reload that changes how the tool is asked ends it, and so does a new sign-in.
#[tokio::test(start_paused = true)]
async fn a_rest_ends_with_a_reload_and_with_a_sign_in() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        sleep(secs(1)).await;
        match n {
            1 => Err(AskError::NotAccepted),
            _ => Ok(rotated(&token)),
        }
    });
    let call = bed.call(&alice());
    settle().await;
    let newer = bed.again(|c| tracker(c).client_secret_path = "/none/new.secret".into());
    assert_eq!(call.await.unwrap(), SOON);
    assert_eq!(newer.get(&alice()).await, token("access+tracker+alice+2"));

    let bed = self::bed();
    let settings = bed.settings_of("tracker");
    let rest = secs(10);
    bed.connections
        .rest(&alice(), &settings, No::NotNow(rest), rest);
    assert_eq!(bed.get(&alice()).await, later(10));
    let place = bed.connections.place(&alice()).await;
    let id = bed.sign_in(&alice(), 1);
    let kept = bed.kept(&alice());
    let opening = Opening {
        id,
        token: Secret::new("access+tracker+alice+1".into()),
        life: Life::Ends {
            expires_in: Some(secs(3600)),
            sent: bed.connections.now(),
        },
        signed_in: bed.wall(),
        stored_end: Some(kept.ends_at),
        settings: kept.settings,
    };
    bed.connections.signed_in(&place, opening);
    drop(place);
    // The keys go and come back, and the access token went with them.
    bed.connections.drop_open();
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
}

// --- which build, and how long ----------------------------------------------------------------

/// A build from before a reload is given no token from memory, though the digest is the same: the
/// reload may have taken `allow_non_expiring` back.
#[tokio::test(start_paused = true)]
async fn an_old_build_is_given_nothing_from_memory() {
    let bed = bed();
    let who = who("code", "alice");
    bed.sign_in_for_ever(&who, "a-token-for-ever");
    assert_eq!(bed.get(&who).await, token("a-token-for-ever"));
    let _new = bed.again(|c| c.upstream_providers[1].allow_non_expiring = false);
    assert_eq!(bed.get(&who).await, SOON);
}

/// The life of an access token counts from the request and not from the answer.
#[tokio::test(start_paused = true)]
async fn a_life_counts_from_the_request() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(9)).await;
        let mut refreshed = rotated(&token);
        refreshed.access.expires_in = Some(secs(60));
        Ok(refreshed)
    });
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    advance(secs(22)).await;
    // 31 seconds after the request, and 22 after the answer.
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
}

/// A refresh without a value in the file keeps the day that the sign-in stored, also when that is
/// not the default.
#[tokio::test(start_paused = true)]
async fn a_refresh_keeps_the_stored_day() {
    let bed = bed();
    let mut kept = bed.kept(&alice());
    kept.ends_at = bed.wall() + time::Duration::days(30);
    let refresh = Zeroizing::new("tracker+alice+1".into());
    let credential = kept
        .with_token(CredentialKind::RefreshToken, refresh)
        .unwrap();
    bed.store.put(&bed.tenant, &alice(), credential, bed.wall());
    bed.get(&alice()).await.unwrap();
    let row = bed.store.row(&alice()).unwrap().credential.unwrap();
    assert_eq!(row.token(), "tracker+alice+2");
    assert_eq!(Kept::of(&row).unwrap().ends_at, kept.ends_at);
}

/// A token that was dropped to make room does not wait out the rest of its refresh.
#[tokio::test(start_paused = true)]
async fn a_token_dropped_for_room_is_had_again_at_once() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.get(&alice()).await.unwrap();
    for n in 0..10_000 {
        let other = who("tracker", &format!("user{n}"));
        let place = bed.connections.place(&other).await;
        let kept = bed.kept(&other);
        let opening = Opening {
            id: n.to_string(),
            token: Secret::new(format!("access+other+{n}")),
            life: Life::Ends {
                expires_in: Some(secs(7200)),
                sent: bed.connections.now(),
            },
            signed_in: bed.wall(),
            stored_end: Some(kept.ends_at),
            settings: kept.settings,
        };
        let keys = bed.connections.keys();
        assert!(bed.connections.open(&place, opening, keys));
    }
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
}

/// A refresh of an earlier term holds the place of its connection until it ends. Its end is not
/// that of the newer one, which waits for the place: a call after it joins the newer one.
#[tokio::test(start_paused = true)]
async fn an_old_refresh_does_not_end_the_wait_for_a_newer_one() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(3)).await;
        Ok(rotated(&token))
    });
    let first = bed.call(&alice());
    sleep(secs(1)).await;
    bed.host.term.fetch_add(1, Ordering::SeqCst);
    let second = bed.call(&alice());
    sleep(secs(3)).await;
    assert_eq!(first.await.unwrap(), SOON);
    let third = bed.call(&alice());
    assert_eq!(second.await.unwrap(), token("access+tracker+alice+3"));
    assert_eq!(third.await.unwrap(), token("access+tracker+alice+3"));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+alice+2"]);
}

// --- a node that does not lead ------------------------------------------------------------------

/// A node that lost the lead gives nothing out of memory, and has dropped what it held when it
/// leads again, in whatever term. What is searched for stays.
#[tokio::test(start_paused = true)]
async fn a_node_without_the_lead_gives_nothing_from_memory() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    let (credential, _) = bed.ask(&alice(), "planner").await.unwrap();
    let settings = bed.settings_of("tracker");
    assert!(bed.connections.is_still_good(&alice(), &credential));
    bed.host.no_term.store(true, Ordering::SeqCst);
    assert_eq!(bed.get(&alice()).await, SOON);
    let key = bed.key("tracker", &alice(), "planner");
    assert!(bed.connections.newest(&alice(), &key, &settings).is_none());
    assert_eq!(
        bed.connections.usable(&alice(), &settings),
        Usable::NotKnown
    );
    assert!(!bed.connections.is_still_good(&alice(), &credential));
    assert!(bed.searched(&alice(), "access+tracker+alice+2"));
    assert_eq!(bed.tool.asked().len(), 1);
    bed.host.no_term.store(false, Ordering::SeqCst);
    assert_eq!(bed.connections.usable(&alice(), &settings), Usable::AskRow);
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
}
