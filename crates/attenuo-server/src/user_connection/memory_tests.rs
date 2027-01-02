//! Tests of [`super`] without a tool and a store: what is in memory, for how long, and who may
//! open and drop it. Time is tokio's paused time.

use std::sync::atomic::Ordering;

use tokio::time::advance;

use super::super::refresh::refresh_tests::{alice, bed, bed_with, secs, who, Bed};
use super::super::settings::settings_tests::tracker;
use super::*;

/// `token` with a length that a token has to have at least.
fn full(token: &str) -> String {
    format!("access+token+{token}")
}

/// An access token of the connection `id` that lives for an hour.
fn opening(bed: &Bed, who: &Who, id: &str, token: &str) -> Opening {
    Opening {
        id: id.into(),
        token: Secret::new(full(token)),
        life: Life::Ends {
            expires_in: Some(secs(3600)),
            sent: bed.connections.now(),
        },
        signed_in: bed.wall(),
        stored_end: None,
        settings: bed.kept(who).settings,
    }
}

impl Bed {
    /// Put a token in memory as a refresh does.
    async fn opens(&self, who: &Who, id: &str, token: &str) -> bool {
        let keys = self.connections.keys();
        let place = self.connections.place(who).await;
        self.connections
            .open(&place, opening(self, who, id, token), keys)
    }

    fn provider(&self, who: &Who) -> Arc<ProviderSettings> {
        self.settings_of(&who.provider)
    }

    /// Is the token of `who` in memory `token`? It is given out by this.
    fn has(&self, who: &Who, token: &str) -> bool {
        let key = self.key(&who.provider, who, "planner");
        let newest = self.connections.newest(who, &key, &self.provider(who));
        newest.is_some_and(|c| c == UserCredential::new(&key, &full(token), None).unwrap())
    }

    fn usable(&self, who: &Who) -> Usable {
        self.connections.usable(who, &self.provider(who))
    }

    fn searches(&self, who: &Who, token: &str) -> bool {
        let list = self.connections.to_search_for(who);
        list.appears_in(format!("before {} after", full(token)).as_bytes())
    }
}

/// Only a sign-in opens a closed entry, and only the one who closed it last drops it.
#[tokio::test(start_paused = true)]
async fn who_opens_and_who_drops_a_closed_entry() {
    let bed = bed();
    let connections = &bed.connections;
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    let first = connections.close(&alice());
    assert!(first.token.is_none());
    assert_eq!(bed.usable(&alice()), Usable::No);
    assert!(!bed.opens(&alice(), "a", "one").await);
    let second = connections.close(&alice());
    connections.drop_closed(&alice(), first.number);
    assert_eq!(bed.usable(&alice()), Usable::No, "closed by another since");
    connections.drop_closed(&alice(), second.number);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    assert!(bed.opens(&alice(), "a", "one").await);
    assert!(bed.has(&alice(), "one"));

    // Closing gives the token to the one who closes, once.
    let third = connections.close(&alice());
    assert!(!bed.has(&alice(), "one"));
    let token = third.token.unwrap();
    assert_eq!(
        (token.id.as_str(), token.token.expose()),
        ("a", &*full("one"))
    );
    assert!(!token.has_ended(connections.now()));
    assert!(bed.searches(&alice(), "one"));
    let place = connections.place(&alice()).await;
    connections.signed_in(&place, opening(&bed, &alice(), "b", "two"));
    assert!(bed.has(&alice(), "two"));
    connections.drop_closed(&alice(), third.number);
    assert!(bed.has(&alice(), "two"), "the sign-in opened it");
    assert!(bed.searches(&alice(), "one") && bed.searches(&alice(), "two"));
}

/// The token of a closed entry is as good for a request to the tool as it was for a call: not in
/// its last 30 seconds.
#[tokio::test(start_paused = true)]
async fn the_token_of_a_closed_entry_ends_with_its_time() {
    let bed = bed();
    assert!(bed.opens(&alice(), "a", "one").await);
    let token = bed.connections.close(&alice()).token.unwrap();
    advance(secs(3569)).await;
    assert!(!token.has_ended(bed.connections.now()));
    advance(secs(1)).await;
    assert!(token.has_ended(bed.connections.now()));
}

/// While a disconnect is at work the entry is closed, whoever closes and drops it meanwhile. The
/// last one lets it go. Of those that try again only the last one goes on.
#[tokio::test(start_paused = true)]
async fn an_entry_stays_closed_while_a_disconnect_is_at_work() {
    let bed = bed();
    let connections = &bed.connections;
    assert!(bed.opens(&alice(), "a", "one").await);
    let first = connections.disconnect(&alice()).unwrap();
    assert_eq!(first.token.unwrap().id, "a");
    let first = first.number;
    assert_eq!(bed.usable(&alice()), Usable::No);
    let another = connections.close(&alice()).number;
    connections.drop_closed(&alice(), another);
    assert_eq!(bed.usable(&alice()), Usable::No);

    // One that only works does not take the tries of the earlier one over.
    assert!(!connections.still_tries(&alice(), first));
    connections.tries_again(&alice(), first);
    assert!(connections.still_tries(&alice(), first));
    let later = connections.disconnect(&alice()).unwrap().number;
    assert!(connections.still_tries(&alice(), first));
    connections.tries_again(&alice(), later);
    assert!(!connections.still_tries(&alice(), first));
    assert!(connections.still_tries(&alice(), later));

    // They end in any order.
    connections.disconnected(&alice(), later);
    assert_eq!(bed.usable(&alice()), Usable::No);
    assert!(connections.still_tries(&alice(), first));
    let later = connections.disconnect(&alice()).unwrap().number;
    connections.disconnected(&alice(), first);
    assert_eq!(bed.usable(&alice()), Usable::No);
    // What another has closed since is that one's to drop.
    let another = connections.close(&alice()).number;
    connections.disconnected(&alice(), later);
    assert_eq!(bed.usable(&alice()), Usable::No);
    connections.drop_closed(&alice(), another);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    assert!(connections.with(|state, _| state.disconnects.is_empty()));
}

/// A sign-in that is stored opens the entry and ends the tries of the disconnects from before it.
/// Their end leaves the entry alone. One that finds that connection to be the one to delete closes
/// it again and gets its token, and no other one.
#[tokio::test(start_paused = true)]
async fn a_sign_in_ends_the_tries_of_a_disconnect() {
    let bed = bed();
    let connections = &bed.connections;
    let trying = connections.disconnect(&alice()).unwrap().number;
    connections.tries_again(&alice(), trying);
    let works = connections.disconnect(&alice()).unwrap().number;
    let place = connections.place(&alice()).await;
    connections.signed_in(&place, opening(&bed, &alice(), "b", "two"));
    assert!(bed.has(&alice(), "two"));
    assert!(!connections.still_tries(&alice(), trying));
    connections.tries_again(&alice(), trying);
    assert!(!connections.still_tries(&alice(), trying));
    connections.disconnected(&alice(), trying);
    assert!(bed.has(&alice(), "two"));

    assert!(connections.close_for(&alice(), works, "a").is_none());
    assert!(bed.has(&alice(), "two"));
    let token = connections.close_for(&alice(), works, "b").unwrap();
    assert_eq!(token.id, "b");
    assert_eq!(token.token.expose(), full("two"));
    assert_eq!(bed.usable(&alice()), Usable::No);
    let another = connections.close(&alice()).number;
    connections.drop_closed(&alice(), another);
    assert_eq!(bed.usable(&alice()), Usable::No, "it holds the entry again");
    assert!(connections.close_for(&alice(), works, "b").is_none());
    connections.disconnected(&alice(), works);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);

    // The entry that it closed again goes with it.
    let works = connections.disconnect(&alice()).unwrap().number;
    connections.signed_in(&place, opening(&bed, &alice(), "c", "three"));
    assert!(connections.close_for(&alice(), works, "c").is_some());
    connections.disconnected(&alice(), works);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
}

/// An operator's delete holds the entry closed as a disconnect does, whichever of them ends first,
/// and stops none of their tries. A sign-in opens the entry, until the delete closes it again.
#[tokio::test(start_paused = true)]
async fn an_entry_stays_closed_while_an_operators_delete_is_at_work() {
    let bed = bed();
    let connections = &bed.connections;
    assert!(bed.opens(&alice(), "a", "one").await);
    let all = connections.delete_all_of(&alice().issuer, &alice().user_key);
    let own = all.into_iter().find(|(who, _)| *who == alice()).unwrap().1;
    assert_eq!(own.token.unwrap().id, "a");
    let own = own.number;
    // It is none of the disconnects, and neither ends the other's hold or tries.
    let all: Vec<u64> = (0..MAX_DISCONNECTS)
        .map(|_| connections.disconnect(&alice()).unwrap().number)
        .collect();
    connections.tries_again(&alice(), all[0]);
    assert!(connections.still_tries(&alice(), all[0]));
    for number in all {
        connections.disconnected(&alice(), number);
        assert_eq!(bed.usable(&alice()), Usable::No);
    }
    let works = connections.disconnect(&alice()).unwrap().number;
    connections.deleted(&alice(), own);
    assert_eq!(bed.usable(&alice()), Usable::No);
    connections.disconnected(&alice(), works);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);

    // A sign-in opens the entry, and the hold is over until the delete closes it again.
    let own = connections
        .close_deleted(&alice(), None, "b")
        .unwrap()
        .number;
    assert_eq!(bed.usable(&alice()), Usable::No);
    let place = connections.place(&alice()).await;
    connections.signed_in(&place, opening(&bed, &alice(), "b", "two"));
    assert!(bed.has(&alice(), "two"));
    assert!(connections
        .close_deleted(&alice(), Some(own), "a")
        .is_none());
    assert!(bed.has(&alice(), "two"));
    let another = connections.close(&alice()).number;
    connections.drop_closed(&alice(), another);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    connections.signed_in(&place, opening(&bed, &alice(), "b", "two"));
    let closing = connections.close_deleted(&alice(), Some(own), "b").unwrap();
    assert_eq!(
        (closing.number, closing.token.unwrap().id),
        (own, "b".to_owned())
    );
    let another = connections.close(&alice()).number;
    connections.drop_closed(&alice(), another);
    assert_eq!(bed.usable(&alice()), Usable::No, "it holds the entry again");
    connections.deleted(&alice(), own);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);

    // One that leaves a newer entry open.
    connections.signed_in(&place, opening(&bed, &alice(), "c", "three"));
    let own = connections.hold_deleted(&alice());
    assert!(bed.has(&alice(), "three"));
    connections.deleted(&alice(), own);
    assert!(bed.has(&alice(), "three"));
}

/// Four disconnects of one user and tool are at work at once, also when a sign-in ended the tries
/// of some. Another user, and the same one at another tool, are not in the way.
#[tokio::test(start_paused = true)]
async fn four_disconnects_of_a_user_are_at_work_at_once() {
    let bed = bed();
    let connections = &bed.connections;
    let first = connections.disconnect(&alice()).unwrap().number;
    for _ in 1..MAX_DISCONNECTS {
        assert!(connections.disconnect(&alice()).is_some());
    }
    assert!(connections.disconnect(&alice()).is_none());
    assert!(connections.disconnect(&who("tracker", "bob")).is_some());
    assert!(connections.disconnect(&who("code", "alice")).is_some());
    let place = connections.place(&alice()).await;
    connections.signed_in(&place, opening(&bed, &alice(), "b", "two"));
    assert!(connections.disconnect(&alice()).is_none());
    assert!(
        bed.has(&alice(), "two"),
        "one that is refused closes nothing"
    );
    connections.disconnected(&alice(), first);
    assert!(connections.disconnect(&alice()).is_some());
    assert!(connections.disconnect(&alice()).is_none());
}

/// The requests that end a login have places of their own at each tool, and wait ten seconds for
/// one. A refresh has its place meanwhile.
#[tokio::test(start_paused = true)]
async fn the_ends_of_logins_have_places_of_their_own() {
    let bed = bed();
    let connections = &bed.connections;
    let mut held = Vec::new();
    for _ in 0..ENDS {
        held.push(connections.place_to_end(&alice()).await.unwrap());
    }
    let places = connections.places_at_tool(&alice()).unwrap();
    assert_eq!(places.available_permits(), PLACES);
    let began = tokio::time::Instant::now();
    assert!(connections.place_to_end(&alice()).await.is_none());
    assert_eq!(began.elapsed(), END_WAIT);
    let other = who("code", "alice");
    assert!(connections.place_to_end(&other).await.is_some());
    // They stay those of the tool when the tenant is built again.
    let now = bed.again(|_| {});
    let who = alice();
    let (last, waits) = (held.pop(), now.connections.place_to_end(&who));
    let (_, waited) = tokio::join!(async { drop(last) }, waits);
    assert!(waited.is_some());
    drop(held);
    now.connections.shut_down();
    assert!(now.connections.place_to_end(&alice()).await.is_none());
}

/// A refresh opens no entry of another connection, and closes none.
#[tokio::test(start_paused = true)]
async fn an_entry_belongs_to_one_connection() {
    let bed = bed();
    assert!(bed.opens(&alice(), "a", "one").await);
    assert!(!bed.opens(&alice(), "b", "two").await);
    assert!(bed.has(&alice(), "one"));
    let place = bed.connections.place(&alice()).await;
    assert!(bed.connections.close_id(&place, "b").is_none());
    assert!(bed.has(&alice(), "one"));
    let closing = bed.connections.close_id(&place, "a").unwrap();
    assert!(!bed.has(&alice(), "one"));
    // Closed by another, it is that one's to drop.
    assert!(bed.connections.close_id(&place, "a").is_none());
    bed.connections.drop_closed(&alice(), closing.number);
    assert!(
        bed.connections.close_id(&place, "c").is_some(),
        "with no entry it makes one"
    );
    assert_eq!(bed.usable(&alice()), Usable::No);
}

/// A new sign-in replaces the open entry of the old one at once, and is not used when the
/// settings it was made with are not in force any more.
#[tokio::test(start_paused = true)]
async fn a_sign_in_replaces_what_is_there() {
    let bed = bed();
    assert!(bed.opens(&alice(), "a", "one").await);
    let place = bed.connections.place(&alice()).await;
    bed.connections
        .signed_in(&place, opening(&bed, &alice(), "b", "two"));
    assert!(bed.has(&alice(), "two"));
    let old = opening(&bed, &alice(), "c", "three");
    let now = bed.again(|c| tracker(c).client_id = "another".into());
    let closing = bed.connections.close(&alice());
    bed.connections.signed_in(&place, old);
    assert_eq!(now.usable(&alice()), Usable::AskRow, "the row counts");
    bed.connections.drop_closed(&alice(), closing.number);
    assert!(!now.has(&alice(), "three"));
}

/// The place goes to those who wait for it in the order they came, one at a time, and one who
/// gives up is not in the way. Nothing is left of it after the last.
#[tokio::test(start_paused = true)]
async fn the_place_is_taken_in_turn() {
    let bed = bed();
    let first = bed.connections.place(&alice()).await;
    let turns = Arc::new(Mutex::new(Vec::new()));
    let wait = |n: usize| {
        let (connections, turns) = (bed.connections.clone(), turns.clone());
        tokio::spawn(async move {
            let _place = connections.place(&alice()).await;
            turns.lock().unwrap().push(n);
            tokio::time::sleep(secs(1)).await;
        })
    };
    let mut waiting = Vec::new();
    for n in 0..4 {
        waiting.push(wait(n));
        tokio::task::yield_now().await;
    }
    waiting.remove(1).abort();
    // Another user does not wait.
    let bob = who("tracker", "bob");
    let other = bed.connections.place(&bob);
    drop(tokio::time::timeout(secs(1), other).await.unwrap());
    assert!(turns.lock().unwrap().is_empty());
    drop(first);
    for task in waiting {
        task.await.unwrap();
    }
    assert_eq!(*turns.lock().unwrap(), [0, 2, 3]);
    assert!(bed.connections.with(|state, _| state.places.is_empty()));
}

/// A full memory drops the open entries that end first, and never a closed one.
#[tokio::test(start_paused = true)]
async fn a_full_memory_keeps_the_closed_entries() {
    let bed = bed();
    let closed = who("tracker", "closed");
    let _ = bed.connections.close(&closed);
    for n in 0..MAX_OPEN + 5 {
        let who = who("tracker", &format!("u{n}"));
        assert!(bed.opens(&who, "a", "one").await);
        advance(Duration::from_millis(1)).await;
    }
    let (open, bytes) = bed
        .connections
        .with(|state, _| (state.open.len(), state.open_bytes));
    assert_eq!((open, bytes), (MAX_OPEN, 16 * MAX_OPEN));
    assert_eq!(bed.usable(&closed), Usable::No);
    assert_eq!(bed.usable(&who("tracker", "u4")), Usable::AskRow);
    assert!(bed.has(&who("tracker", "u5"), "one"));
    // By their size too.
    let long = "l".repeat(16 * 1024);
    for n in 0..MAX_OPEN_BYTES / long.len() + 5 {
        let who = who("code", &format!("u{n}"));
        assert!(bed.opens(&who, "a", &long).await);
    }
    let (open, bytes) = bed.connections.with(|state, _| {
        let bytes = state
            .open
            .keys()
            .map(|who| state.open.get(who).unwrap().1.token.expose().len());
        (bytes.sum::<usize>(), state.open_bytes)
    });
    assert!(open == bytes && bytes <= MAX_OPEN_BYTES, "{open} {bytes}");
    assert_eq!(bed.usable(&closed), Usable::No);
}

/// The keys of the tenant go: no open entry is left, a closed one is, and a token that was got
/// with the keys from before is not put in memory.
#[tokio::test(start_paused = true)]
async fn the_keys_go() {
    let bed = bed();
    let bob = who("tracker", "bob");
    assert!(bed.opens(&alice(), "a", "one").await);
    assert!(bed.has(&alice(), "one"));
    let _ = bed.connections.close(&bob);
    let before = bed.connections.keys();
    bed.connections.drop_open();
    assert!(!bed.has(&alice(), "one"));
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    assert_eq!(bed.usable(&bob), Usable::No);
    assert!(
        bed.searches(&alice(), "one"),
        "an upstream may still repeat it"
    );
    let place = bed.connections.place(&alice()).await;
    let opening = |token| opening(&bed, &alice(), "a", token);
    assert!(!bed.connections.open(&place, opening("two"), before));
    let now = bed.connections.keys();
    assert!(bed.connections.open(&place, opening("two"), now));
}

/// Another node may have led since: with a new term every entry goes, open or closed, and the
/// tokens are still searched for.
#[tokio::test(start_paused = true)]
async fn a_new_term_begins_with_no_entry() {
    let bed = bed();
    let bob = who("tracker", "bob");
    assert!(bed.opens(&alice(), "a", "one").await);
    assert!(bed.has(&alice(), "one"));
    let closing = bed.connections.disconnect(&bob).unwrap();
    let carol = who("tracker", "carol");
    let all = bed
        .connections
        .delete_all_of(&carol.issuer, &carol.user_key);
    assert!(all.iter().any(|(who, _)| *who == carol));
    assert_eq!(bed.usable(&carol), Usable::No);
    let before = bed.connections.keys();
    bed.host.term.fetch_add(1, Ordering::SeqCst);
    assert_eq!(bed.usable(&alice()), Usable::AskRow);
    assert_eq!(bed.usable(&bob), Usable::AskRow);
    assert!(!bed.has(&alice(), "one") && bed.searches(&alice(), "one"));
    let place = bed.connections.place(&alice()).await;
    let late = opening(&bed, &alice(), "a", "two");
    assert!(!bed.connections.open(&place, late, before));
    drop(place);
    // What is closed in the new term is not dropped by who closed it in the old one.
    let _ = bed.connections.close(&bob);
    bed.connections.drop_closed(&bob, closing.number);
    assert_eq!(bed.usable(&bob), Usable::No);
    // Nor does a disconnect of the old one hold it.
    let now = bed.connections.close(&bob).number;
    bed.connections.drop_closed(&bob, now);
    assert_eq!(bed.usable(&bob), Usable::AskRow);
    // And no operator's delete of the old one.
    let now = bed.connections.close(&carol).number;
    bed.connections.drop_closed(&carol, now);
    assert_eq!(bed.usable(&carol), Usable::AskRow);
    assert!(bed.opens(&alice(), "b", "three").await);
}

/// A tenant that is no longer served has nothing in memory, for good.
#[tokio::test(start_paused = true)]
async fn a_tenant_that_is_gone_has_nothing() {
    let bed = bed();
    assert!(bed.opens(&alice(), "a", "one").await);
    bed.connections.shut_down();
    assert!(!bed.has(&alice(), "one"));
    assert!(!bed.opens(&alice(), "a", "one").await);
    let again = bed.again(|_| ());
    assert!(!again.opens(&alice(), "a", "one").await);
    assert_eq!(again.usable(&alice()), Usable::NotKnown);
}

/// Settings that keep the digest keep the tokens. Others drop those of their provider only.
#[tokio::test(start_paused = true)]
async fn a_reload_keeps_what_did_not_move() {
    let bed = bed();
    let other = who("code", "alice");
    assert!(bed.opens(&alice(), "a", "one").await);
    assert!(bed.opens(&other, "b", "two").await);
    let same = bed.again(|c| tracker(c).client_secret_path = "/none/new.secret".into());
    assert!(same.has(&alice(), "one") && same.has(&other, "two"));
    // The build from before gets nothing any more, though the token is there.
    assert!(!bed.has(&alice(), "one"));
    let moved = bed.again(|c| tracker(c).scopes.clear());
    assert_eq!(moved.usable(&alice()), Usable::AskRow);
    assert!(moved.has(&other, "two"));
    let gone = bed.again(|c| {
        c.upstreams.truncate(2);
        c.upstream_providers.truncate(1);
    });
    assert!(!gone
        .connections
        .with(|state, _| state.open.get(&other).is_some()));
}

/// A stream may go on for as long as the connection it was opened with is there: also when its
/// token was replaced by a refresh, and not after a disconnect or a new sign-in.
#[tokio::test(start_paused = true)]
async fn a_stream_ends_with_its_connection() {
    for never_ends in [false, true] {
        let bed = bed();
        let user = who("code", "alice");
        let key = bed.key("code", &user, "planner");
        let settings = bed.provider(&user);
        let place = bed.connections.place(&user).await;
        let with = |id: &str, token: &str| {
            let mut opening = opening(&bed, &user, id, token);
            if never_ends {
                opening.life = Life::NeverEnds;
            }
            opening
        };
        let newest = || bed.connections.newest(&user, &key, &settings).unwrap();
        let good = |c: &UserCredential| bed.connections.is_still_good(&user, c);
        let keys = bed.connections.keys();
        assert!(bed.connections.open(&place, with("a", "one"), keys));
        let one = newest();
        assert!(good(&one));
        assert!(bed.connections.open(&place, with("a", "two"), keys));
        let two = newest();
        assert!(good(&one) && good(&two), "a refresh");
        bed.connections.signed_in(&place, with("b", "three"));
        let three = newest();
        assert!(!good(&one) && !good(&two) && good(&three), "a sign-in");
        let closing = bed.connections.close(&user);
        assert!(!good(&three), "a disconnect");
        bed.connections.drop_closed(&user, closing.number);
        assert!(!good(&three));
        // For as long as a stream with it can live.
        advance(secs(3599)).await;
        bed.connections.with(|state, now| state.sweep(now.boot));
        assert!(!good(&three));
        advance(secs(2)).await;
        bed.connections.with(|state, now| state.sweep(now.boot));
        bed.connections.with(|state, now| state.sweep(now.boot));
        let left = bed
            .connections
            .with(|state, _| (state.known.users.len(), state.ended.len()));
        assert_eq!(left, (0, 0), "{never_ends}: nothing is kept for ever");
    }
}

/// The end of a stream is that of its token, and an hour for a token that never ends.
#[tokio::test(start_paused = true)]
async fn when_a_stream_ends() {
    let bed = bed_with(|_| ());
    let user = who("code", "alice");
    let key = bed.key("code", &user, "planner");
    let place = bed.connections.place(&user).await;
    for (life, end) in [
        (Life::NeverEnds, 3600),
        (
            Life::Ends {
                expires_in: Some(secs(600)),
                sent: bed.connections.now(),
            },
            600,
        ),
        (
            Life::Ends {
                expires_in: None,
                sent: bed.connections.now(),
            },
            3600,
        ),
    ] {
        let mut opening = opening(&bed, &user, "a", "one");
        opening.life = life;
        bed.connections.signed_in(&place, opening);
        let newest = bed.connections.newest(&user, &key, &bed.provider(&user));
        let ends = newest.unwrap().stream_end().unwrap();
        assert_eq!(ends, bed.wall() + time::Duration::seconds(end));
    }
}

/// A stream ends when the tenant is gone, and when the connection is past its age or may not be
/// used any more by the settings in force.
#[tokio::test(start_paused = true)]
async fn a_stream_ends_with_the_tenant_and_with_the_age() {
    let days = |days: u32| {
        move |c: &mut crate::config::Config| {
            c.connect.as_mut().unwrap().max_connection_days = Some(days);
        }
    };
    let bed = bed_with(days(2));
    assert!(bed.opens(&alice(), "a", "one").await);
    let key = bed.key("tracker", &alice(), "planner");
    let settings = bed.provider(&alice());
    let one = bed.connections.newest(&alice(), &key, &settings).unwrap();
    let good = |bed: &Bed| bed.connections.is_still_good(&alice(), &one);
    advance(secs(86_400 + 1)).await;
    assert!(good(&bed));
    let bed = bed.again(days(1));
    assert!(!good(&bed));
    let bed = bed.again(days(2));
    assert!(good(&bed));
    bed.connections.shut_down();
    assert!(!good(&bed));

    // One that never ends, once the entry does not allow it any more.
    let bed = self::bed();
    let who = who("code", "alice");
    let place = bed.connections.place(&who).await;
    let mut for_ever = opening(&bed, &who, "a", "one");
    for_ever.life = Life::NeverEnds;
    let keys = bed.connections.keys();
    assert!(bed.connections.open(&place, for_ever, keys));
    let key = bed.key("code", &who, "planner");
    let settings = bed.provider(&who);
    let one = bed.connections.newest(&who, &key, &settings).unwrap();
    assert!(bed.connections.is_still_good(&who, &one));
    let bed = bed.again(|c| c.upstream_providers[1].allow_non_expiring = false);
    assert!(!bed.connections.is_still_good(&who, &one));
}

/// The end of a stream is not later than that of the connection, also for one whose entry is
/// dropped meanwhile.
#[tokio::test(start_paused = true)]
async fn a_stream_does_not_outlive_its_connection() {
    let bed = bed_with(|c| c.connect.as_mut().unwrap().max_connection_days = Some(1));
    let mut late = opening(&bed, &alice(), "a", "one");
    late.signed_in = bed.wall() - time::Duration::hours(24) + time::Duration::minutes(10);
    let place = bed.connections.place(&alice()).await;
    let keys = bed.connections.keys();
    assert!(bed.connections.open(&place, late, keys));
    let key = bed.key("tracker", &alice(), "planner");
    let settings = bed.provider(&alice());
    let one = bed.connections.newest(&alice(), &key, &settings).unwrap();
    let end = bed.wall() + time::Duration::minutes(10);
    assert_eq!(one.stream_end(), Some(end));
}

/// Entries whose token has ended do not stay in memory: each call drops some.
#[tokio::test(start_paused = true)]
async fn ended_tokens_leave_the_memory() {
    let bed = bed();
    for n in 0..20 {
        let who = who("tracker", &format!("u{n}"));
        assert!(bed.opens(&who, "a", "one").await);
    }
    let open = || {
        let of = |state: &mut State, _| (state.open.keys().count(), state.open_bytes);
        bed.connections.with(of)
    };
    assert_eq!(open().0, 20);
    advance(secs(3600)).await;
    let key = bed.key("tracker", &alice(), "planner");
    for left in [4, 0] {
        let _ = bed
            .connections
            .look(&alice(), &key, &bed.provider(&alice()));
        assert_eq!(open().0, left);
    }
    assert_eq!(open().1, 0);
}

/// A node that does not lead takes nothing into memory.
#[tokio::test(start_paused = true)]
async fn a_node_without_the_lead_puts_nothing_in_memory() {
    let bed = bed();
    let no_term = |on| bed.host.no_term.store(on, Ordering::SeqCst);
    no_term(true);
    assert!(!bed.opens(&alice(), "a", "one").await);
    let settings = bed.provider(&alice());
    assert!(!bed.connections.same_digest(&alice(), &settings));
    no_term(false);
    assert!(bed.opens(&alice(), "a", "one").await);
}
