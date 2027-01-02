//! The page sessions and their limits, on a clock that is a number.

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::oidc_client::places::Group;
use crate::oidc_client::sha256;

const NOW: i64 = 1_800_000_000;
const TERM: u64 = 3;
const SETTINGS: SettingsDigest = [7; 32];

/// The `n`th id.
fn id(n: usize) -> IdDigest {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

/// The user `key` of `issuer`, who came through the entry `company`.
fn of(issuer: &str, key: &str) -> SignedIn {
    SignedIn {
        user: ConnectionUser::new(issuer, key).unwrap(),
        shown: "Alice Example".into(),
        entry: "company".into(),
        settings: SETTINGS,
    }
}

fn user(n: usize) -> SignedIn {
    of("https://idp.test", &format!("user-{n}"))
}

/// A flow of its own for each end.
fn flow(ends_at: i64) -> Flow {
    Flow {
        id: sha256(&ends_at.to_be_bytes()),
        cookie: [1; 32],
        provider: "tracker".into(),
        settings: "digest".into(),
        ends_at,
        taken: false,
    }
}

/// What is in force: these entries, and no tool.
fn entries(sign_ins: &[(&str, SettingsDigest)]) -> Option<InForce> {
    let owned = |(entry, digest): &(&str, SettingsDigest)| ((*entry).to_owned(), *digest);
    Some(InForce {
        sign_ins: sign_ins.iter().map(owned).collect(),
        ..InForce::default()
    })
}

/// Sessions with one tenant.
struct Bed {
    sessions: Sessions,
    place: Arc<Place>,
}

impl Bed {
    fn new() -> Self {
        let sessions = Sessions::default();
        let place = sessions.place_of("acme");
        Self { sessions, place }
    }

    fn begin(&self, now: i64, old: Option<usize>, n: usize, who: SignedIn) {
        self.begin_at(&self.place, now, old, n, who).unwrap();
    }

    fn begin_at(
        &self,
        place: &Arc<Place>,
        now: i64,
        old: Option<usize>,
        n: usize,
        who: SignedIn,
    ) -> Result<(), NoSession> {
        let old = old.map(id);
        self.sessions
            .begin(place, TERM, now, old.as_ref(), id(n), who)
    }

    /// The session `n` begins `flow`.
    fn begin_flow(&self, place: &Arc<Place>, now: i64, n: usize, flow: Flow) {
        assert!(self.sessions.begin_flow(place, TERM, now, &id(n), flow));
    }

    fn who(&self, now: i64, n: usize) -> Option<SignedIn> {
        self.who_at(&self.place, TERM, now, n)
    }

    fn who_at(&self, place: &Arc<Place>, term: u64, now: i64, n: usize) -> Option<SignedIn> {
        let in_force =
            |entry: &str, digest: &SettingsDigest| entry == "company" && *digest == SETTINGS;
        self.sessions.who(place, term, now, &id(n), in_force)
    }

    /// Which of the first `n` sessions are there. No use of any.
    fn there(&self, n: usize) -> Vec<usize> {
        let is = |n: &usize| self.sessions.flows(&self.place, &id(*n)).is_some();
        (0..n).filter(is).collect()
    }
}

/// A session is over 15 minutes after its last use, and 1 hour after its sign-in however much it
/// is used.
#[test]
fn a_session_ends_when_it_is_not_used_and_after_an_hour() {
    let bed = Bed::new();
    bed.begin(NOW, None, 0, user(0));
    assert_eq!(bed.who(NOW + IDLE_SECONDS - 1, 0), Some(user(0)));
    // The use counts from here.
    let used = NOW + IDLE_SECONDS - 1;
    assert_eq!(bed.who(used + IDLE_SECONDS - 1, 0), Some(user(0)));
    assert_eq!(bed.who(used + 2 * IDLE_SECONDS - 1, 0), None);

    bed.begin(NOW, None, 1, user(1));
    for minutes in (10..60).step_by(10) {
        assert!(bed.who(NOW + minutes * 60, 1).is_some(), "{minutes}");
    }
    assert!(bed.who(NOW + LIFE_SECONDS - 1, 1).is_some());
    assert_eq!(bed.who(NOW + LIFE_SECONDS, 1), None);
    // It is gone, and does not come back with the clock.
    assert_eq!(bed.who(NOW + LIFE_SECONDS - 1, 1), None);
}

/// A clock that went back by more than a minute ends the sessions it cannot place.
#[test]
fn a_clock_that_went_back_ends_a_session() {
    let bed = Bed::new();
    bed.begin(NOW, None, 0, user(0));
    assert!(bed.who(NOW - CLOCK_STEP_SECONDS, 0).is_some());
    bed.begin(NOW, None, 1, user(1));
    assert_eq!(bed.who(NOW - CLOCK_STEP_SECONDS - 1, 1), None);
}

/// A session is of one tenant and of one term of the leader, and a term that is over makes none.
#[test]
fn a_session_is_of_one_tenant_and_one_term() {
    let bed = Bed::new();
    let other = bed.sessions.place_of("globex");
    bed.begin(NOW, None, 0, user(0));
    assert_eq!(bed.who_at(&other, TERM, NOW, 0), None);
    assert!(bed.who(NOW, 0).is_some());
    assert_eq!(bed.who_at(&bed.place, TERM + 1, NOW, 0), None);
    assert_eq!(bed.who(NOW, 0), None, "it went with the term");

    bed.sessions
        .begin(&bed.place, TERM + 1, NOW, None, id(1), user(1))
        .unwrap();
    // A sign-in that began in the term before.
    let late = bed.begin_at(&bed.place, NOW, None, 2, user(2));
    assert_eq!(late, Err(NoSession::Closed));
    assert!(bed.who_at(&bed.place, TERM + 1, NOW, 1).is_some());
}

/// Settings that are no longer in force end a session, at its next use and when the tenants in
/// force change.
#[test]
fn changed_settings_end_a_session() {
    let bed = Bed::new();
    let other = |digest| SignedIn {
        settings: digest,
        ..user(1)
    };
    bed.begin(NOW, None, 0, user(0));
    bed.begin(NOW, None, 1, other([8; 32]));
    assert_eq!(bed.who(NOW, 1), None);
    bed.begin(NOW, None, 1, other([8; 32]));
    bed.sessions
        .follow(|| |_: &str| entries(&[("company", SETTINGS), ("else", [8; 32])]));
    assert_eq!(bed.there(2), [0]);
    assert!(!bed.place.is_closed());
}

/// An entry keeps its mark for as long as its settings are in force. It gets another one when they
/// were changed and put back, when the entry was away, and when the tenant was not served.
#[test]
fn a_mark_goes_with_its_settings() {
    let bed = Bed::new();
    let follow = |now: &[(&str, SettingsDigest)]| {
        bed.sessions.follow(|| |_: &str| entries(now));
    };
    let marks = || [("company", 7), ("else", 8)].map(|(e, d)| bed.place.mark_of(e, &[d; 32]));
    let both = [("company", [7; 32]), ("else", [8; 32])];
    let [first, other] = marks();
    assert_ne!(first, other);
    assert_ne!(first, [0; 32]);
    follow(&both);
    assert_eq!(marks(), [first, other]);
    // A build of the settings that come next does not end those in force.
    assert_ne!(bed.place.mark_of("company", &[9; 32]), first);
    assert_eq!(marks(), [first, other]);

    follow(&[("company", [9; 32]), ("else", [8; 32])]);
    follow(&both);
    let [second, still] = marks();
    assert_ne!(second, first);
    assert_eq!(still, other);

    follow(&[("company", [7; 32])]);
    follow(&both);
    let [still, third] = marks();
    assert_eq!(still, second);
    assert_ne!(third, other);

    bed.sessions.follow(|| |_: &str| None);
    let again = bed.sessions.place_of("acme");
    assert_ne!(again.mark_of("company", &[7; 32]), second);
}

/// Sixteen codes are sent at once and 32 wait, also when all come from one address. One more is
/// refused at once. One from another address takes the room of the newest that waits and has the
/// second turn, and who has no turn in ten seconds is refused.
#[tokio::test(start_paused = true)]
async fn the_codes_of_an_entry_wait_in_a_queue_with_an_end() {
    let bed = Bed::new();
    let code = |from: &'static str| {
        let lane = bed.place.lane_of("company");
        tokio::spawn(async move { lane.place(Group::Main, from).await })
    };
    let shortly = || tokio::time::sleep(Duration::from_millis(1));
    let mut sent = Vec::new();
    for _ in 0..16 {
        sent.push(code("one").await.unwrap().unwrap());
    }
    let began = Instant::now();
    let waiting: Vec<_> = (0..32).map(|_| code("one")).collect();
    shortly().await;
    let ended = || waiting.iter().filter(|w| w.is_finished()).count();
    assert_eq!(ended(), 0);
    let more = code("one");
    shortly().await;
    assert!(more.is_finished());
    assert_eq!(more.await.unwrap().unwrap_err().retry_after, 10);
    let other = code("another");
    shortly().await;
    assert_eq!((ended(), other.is_finished()), (1, false));

    sent.truncate(14);
    shortly().await;
    assert_eq!((ended(), other.is_finished()), (2, true));
    assert!(other.await.unwrap().is_ok());
    // The place that the other one had goes on to the next.
    shortly().await;
    assert_eq!(ended(), 3);
    // Those that got a place keep it.
    let all = futures_util::future::join_all(waiting).await;
    assert_eq!(began.elapsed().as_secs(), 10);
    assert_eq!(
        all.iter().filter(|a| a.as_ref().unwrap().is_ok()).count(),
        2
    );
}

/// After 32 codes at once the next ones start at the rate the console has when it is not set: three
/// in a second.
#[tokio::test(start_paused = true)]
async fn the_codes_of_an_entry_have_a_rate() {
    let bed = Bed::new();
    let lane = bed.place.lane_of("company");
    let began = Instant::now();
    for _ in 0..32 {
        drop(lane.place(Group::Main, "one").await.unwrap());
    }
    assert_eq!(began.elapsed(), Duration::ZERO);
    for _ in 0..3 {
        drop(lane.place(Group::Main, "one").await.unwrap());
    }
    let took = began.elapsed();
    let second = Duration::from_millis(990)..Duration::from_millis(1_400);
    assert!(second.contains(&took), "{took:?}");
}

/// The place of a tenant that is not served is closed for good: a sign-in that is under way makes
/// no session there, also when the tenant is served again.
#[test]
fn a_tenant_that_is_not_served_has_no_session() {
    let bed = Bed::new();
    let other = bed.sessions.place_of("globex");
    bed.begin(NOW, None, 0, user(0));
    bed.begin_at(&other, NOW, None, 1, user(0)).unwrap();
    bed.sessions
        .follow(|| |name: &str| entries(&[("company", SETTINGS)]).filter(|_| name == "globex"));
    assert!(bed.place.is_closed() && !other.is_closed());
    assert_eq!(bed.who(NOW, 0), None);
    let late = |n| bed.begin_at(&bed.place, NOW, None, n, user(0));
    assert_eq!(late(2), Err(NoSession::Closed));

    let again = bed.sessions.place_of("acme");
    assert!(!again.is_closed());
    assert_eq!(late(3), Err(NoSession::Closed));
    assert_eq!(bed.who_at(&again, TERM, NOW, 0), None);
    assert_eq!(
        bed.sessions.counts(),
        [("acme".into(), 0), ("globex".into(), 1)].into()
    );
}

/// A sign-in in the same browser ends the session it had. The flows of the same user go on, and
/// those of another end: another key, or the same key at another issuer.
#[test]
fn a_new_sign_in_takes_the_flows_of_the_same_user() {
    let bed = Bed::new();
    let flows = |n| bed.sessions.flows(&bed.place, &id(n));
    let alice = || of("https://idp.test", "1001");
    let mut n = 0;
    let mut then = |who: SignedIn| {
        bed.begin(NOW, None, n, alice());
        bed.begin_flow(&bed.place, NOW, n, flow(NOW + 600));
        bed.begin(NOW, Some(n), n + 1, who);
        assert_eq!(flows(n), None, "the old one is over");
        n += 2;
        flows(n - 1).unwrap()
    };
    assert_eq!(then(alice()), [flow(NOW + 600)]);
    assert_eq!(then(of("https://idp.test", "1002")), []);
    assert_eq!(then(of("https://other.test", "1001")), []);
}

/// The fifth session of a user ends the one that was not used for the longest time, also when each
/// has an unfinished flow. Another user is not touched.
#[test]
fn a_user_has_four_sessions() {
    let bed = Bed::new();
    bed.begin(NOW, None, 9, user(9));
    for n in 0..PER_USER {
        bed.begin(NOW, None, n, user(0));
        bed.begin_flow(&bed.place, NOW, n, flow(NOW + 600));
    }
    assert_eq!(bed.there(10), [0, 1, 2, 3, 9]);
    assert!(bed.who(NOW, 0).is_some());
    bed.begin(NOW, None, 4, user(0));
    assert_eq!(bed.there(10), [0, 2, 3, 4, 9]);
    // A user with the same key at another issuer has four too.
    bed.begin(NOW, None, 5, of("https://other.test", "user-0"));
    assert_eq!(bed.there(10), [0, 2, 3, 4, 5, 9]);
}

/// One more session than a tenant may have ends the least used one with no unfinished flow. When
/// each has one, nobody is signed in and nobody loses anything.
#[test]
fn a_tenant_has_two_thousand_sessions() {
    let bed = Bed::new();
    for n in 0..PER_TENANT {
        bed.begin(NOW, None, n, user(n));
        if n != 5 {
            let ends = if n == 7 { NOW } else { NOW + 600 };
            bed.begin_flow(&bed.place, NOW, n, flow(ends));
        }
    }
    let all = |without: &[usize]| -> Vec<usize> {
        (0..PER_TENANT).filter(|n| !without.contains(n)).collect()
    };
    bed.begin(NOW, None, PER_TENANT, user(PER_TENANT));
    assert_eq!(bed.there(PER_TENANT), all(&[5]));
    // The time of its flow is over.
    let next = PER_TENANT + 1;
    bed.begin(NOW, None, next, user(next));
    assert_eq!(bed.there(PER_TENANT), all(&[5, 7]));
    for n in [PER_TENANT, next] {
        bed.begin_flow(&bed.place, NOW, n, flow(NOW + 600));
    }
    let full = bed.begin_at(&bed.place, NOW, None, next + 1, user(next + 1));
    assert_eq!(full, Err(NoSession::TenantFull));
    assert_eq!(bed.sessions.counts()["acme"], PER_TENANT);
    // A user who has four signs in all the same.
    let bed = Bed::new();
    for n in 0..PER_TENANT {
        bed.begin(NOW, None, n, user(n / PER_USER));
        bed.begin_flow(&bed.place, NOW, n, flow(NOW + 600));
    }
    bed.begin(NOW, None, PER_TENANT, user(0));
    assert_eq!(bed.there(PER_TENANT), all(&[0]));
}

/// With 10,000 sessions in five tenants, each with an unfinished flow, a user of a sixth can sign
/// in: the tenant with the most loses its least used one, and of five with as many, it is the
/// one whose least used session is the oldest.
#[test]
fn ten_thousand_sessions_of_others_keep_nobody_out() {
    let bed = Bed::new();
    let names = ["a", "b", "c", "d", "e"];
    let places = names.map(|name| bed.sessions.place_of(name));
    for n in 0..IN_ALL {
        let place = &places[n % 5];
        bed.begin_at(place, NOW, None, n, user(n)).unwrap();
        bed.begin_flow(place, NOW, n, flow(NOW + 600));
    }
    // The first of `a` is used again, so the oldest one is of `b`.
    assert!(bed.who_at(&places[0], TERM, NOW, 0).is_some());
    let has = |place: &Arc<Place>, n| bed.sessions.flows(place, &id(n)).is_some();
    bed.begin(NOW, None, IN_ALL, user(IN_ALL));
    assert!(has(&bed.place, IN_ALL));
    assert!(!has(&places[1], 1) && has(&places[1], 6));
    let counts = |of_b, of_c| {
        let of = [
            ("a", 2_000),
            ("b", of_b),
            ("c", of_c),
            ("d", 2_000),
            ("e", 2_000),
        ];
        let mut of: BTreeMap<String, usize> = of.map(|(name, n)| (name.to_owned(), n)).into();
        of.insert("acme".into(), 10_000 - of.values().sum::<usize>());
        of
    };
    assert_eq!(bed.sessions.counts(), counts(1_999, 2_000));
    // `b` has fewer than the others now.
    bed.begin(NOW, None, IN_ALL + 1, user(IN_ALL + 1));
    assert!(!has(&places[2], 2));
    assert_eq!(bed.sessions.counts(), counts(1_999, 1_999));
}

/// Sessions that are over are not counted.
#[test]
fn sessions_that_are_over_take_no_place() {
    let bed = Bed::new();
    for n in 0..PER_TENANT {
        bed.begin(NOW, None, n, user(n));
    }
    let later = NOW + IDLE_SECONDS;
    bed.begin(later, None, PER_TENANT, user(PER_TENANT));
    assert_eq!(bed.sessions.counts()["acme"], 1);
}

/// Signing out ends the session and no other.
#[test]
fn a_sign_out_ends_one_session() {
    let bed = Bed::new();
    bed.begin(NOW, None, 0, user(0));
    bed.begin(NOW, None, 1, user(0));
    bed.sessions.end(&bed.place, &id(0));
    assert_eq!(bed.there(2), [1]);
}

/// The codes of an entry have one lane for as long as the tenant is served with that entry, whatever
/// is built anew and whatever its settings are; another entry and another tenant have their own.
#[test]
fn the_places_for_codes_are_the_tenants_own() {
    let bed = Bed::new();
    let first = bed.place.lane_of("company");
    let is_first = |lane: &Arc<Lane>| Arc::ptr_eq(lane, &first);
    assert!(is_first(&bed.sessions.place_of("acme").lane_of("company")));
    assert!(!is_first(&bed.place.lane_of("partner")));
    assert!(!is_first(
        &bed.sessions.place_of("globex").lane_of("company")
    ));
    let weak = Arc::downgrade(&first);
    let in_force = |entry: &'static str, settings| {
        move || move |name: &str| (name == "acme").then(|| entries(&[(entry, settings)]).unwrap())
    };
    bed.sessions.follow(in_force("company", [9; 32]));
    assert!(is_first(&bed.place.lane_of("company")));
    // A state that was built before the entry went still has its lane.
    bed.sessions.follow(in_force("partner", SETTINGS));
    assert!(is_first(&bed.place.lane_of("company")));
    drop(first);
    bed.sessions.follow(in_force("company", SETTINGS));
    assert!(weak.upgrade().is_some());
    bed.sessions.follow(in_force("partner", SETTINGS));
    assert!(weak.upgrade().is_none());
}

/// The name of a user is not in what `Debug` shows.
#[test]
fn debug_shows_no_user() {
    let shown = format!("{:?}", of("https://idp.test", "key-1001"));
    assert_eq!(shown, "SignedIn { entry: \"company\", .. }");
}

/// The unfinished flows of the first `n` sessions, by their ends.
fn ends(bed: &Bed, n: usize) -> Vec<Vec<i64>> {
    let of = |n| bed.sessions.flows(&bed.place, &id(n)).unwrap_or_default();
    let ends = |n| of(n).iter().map(|f| f.ends_at - NOW).collect();
    (0..n).map(ends).collect()
}

/// A user has four flows in all sessions together. The fifth ends the one that ends first, and one
/// whose callback has begun only when there is no other. Another user's are not touched.
#[test]
fn a_user_has_four_flows() {
    let bed = Bed::new();
    bed.begin(NOW, None, 0, user(0));
    bed.begin(NOW, None, 1, user(0));
    bed.begin(NOW, None, 2, user(2));
    let begin = |n, after| bed.begin_flow(&bed.place, NOW, n, flow(NOW + after));
    let take = |after| {
        let taken = bed
            .sessions
            .take_flow(&bed.place, TERM, NOW, &flow(NOW + after).id);
        taken.is_some()
    };
    for (n, after) in [(0, 100), (1, 101), (0, 102), (1, 103), (2, 50)] {
        begin(n, after);
    }
    assert_eq!(ends(&bed, 3), [vec![100, 102], vec![101, 103], vec![50]]);
    begin(1, 104);
    assert_eq!(ends(&bed, 3), [vec![102], vec![101, 103, 104], vec![50]]);
    // The callback of the one that ends first has begun.
    assert!(take(101));
    begin(0, 105);
    assert_eq!(ends(&bed, 3), [vec![105], vec![101, 103, 104], vec![50]]);
    assert!(!take(102), "it has ended");
    for after in [103, 104, 105] {
        assert!(take(after));
    }
    begin(0, 106);
    assert_eq!(ends(&bed, 3), [vec![105, 106], vec![103, 104], vec![50]]);
}

/// One callback gets a flow, in the time it has. It is counted until that callback has ended, also
/// when its time is over.
#[test]
fn a_flow_is_taken_once_and_counts_until_its_callback_has_ended() {
    let bed = Bed::new();
    let it = flow(NOW + 600);
    let take = |now| bed.sessions.take_flow(&bed.place, TERM, now, &it.id);
    let new = |n| {
        bed.begin(NOW, None, n, user(n));
        bed.begin_flow(&bed.place, NOW, n, it.clone());
    };
    new(0);
    let taken = take(NOW + 599).unwrap();
    assert!(taken.session == id(0) && taken.flow.taken && taken.flow.ends_at == it.ends_at);
    assert!(take(NOW + 599).is_none());
    // Another flow of the user, after the time of this one.
    bed.who(NOW + 599, 0).unwrap();
    bed.begin_flow(&bed.place, NOW + 700, 0, flow(NOW + 1300));
    assert_eq!(ends(&bed, 1), [[600, 1300]]);
    let whose = |now| bed.sessions.whose_flow(&bed.place, TERM, now, &it.id);
    assert_eq!(whose(NOW + 700), Some(user(0)));
    assert_eq!(whose(NOW + 599 + IDLE_SECONDS), None, "the session is over");
    bed.sessions.end_flow(&bed.place, &it.id);
    assert_eq!(ends(&bed, 1), [[1300]]);
    assert_eq!(whose(NOW + 700), None);
    bed.sessions.end(&bed.place, &id(0));

    new(1);
    assert!(take(NOW + 600).is_none(), "its time is over");
    new(2);
    bed.sessions.end(&bed.place, &id(1));
    bed.sessions.end(&bed.place, &id(2));
    assert!(take(NOW).is_none(), "its session has ended");
    // A session that was not used, one of another term, and no session.
    new(3);
    let begin = |term, now, n| {
        bed.sessions
            .begin_flow(&bed.place, term, now, &id(n), flow(NOW + 5000))
    };
    assert!(
        !begin(TERM, NOW + IDLE_SECONDS, 3) && !begin(TERM + 1, NOW, 3) && !begin(TERM, NOW, 4)
    );
    assert!(bed
        .sessions
        .take_flow(&bed.place, TERM + 1, NOW, &it.id)
        .is_none());
    assert!(take(NOW).is_some());
}

/// A callback finds its flow in the session the user signed in with meanwhile, and in none after
/// another user did.
#[test]
fn a_flow_goes_on_in_the_next_session_of_its_user_while_its_callback_runs() {
    for (next, found) in [(user(0), Some(user(0))), (user(1), None)] {
        let bed = Bed::new();
        let it = flow(NOW + 600);
        bed.begin(NOW, None, 0, user(0));
        bed.begin_flow(&bed.place, NOW, 0, it.clone());
        assert!(bed
            .sessions
            .take_flow(&bed.place, TERM, NOW, &it.id)
            .is_some());
        bed.begin(NOW, Some(0), 1, next);
        let whose = bed.sessions.whose_flow(&bed.place, TERM, NOW, &it.id);
        assert_eq!(whose, found);
        // Nobody else gets it.
        assert!(bed
            .sessions
            .take_flow(&bed.place, TERM, NOW, &it.id)
            .is_none());
    }
}

/// At a tenant's limit a session stays while the callback of its flow runs, also after the time of
/// the flow.
#[test]
fn a_session_whose_callback_runs_stays_at_the_limit() {
    let bed = Bed::new();
    for n in 0..PER_TENANT {
        bed.begin(NOW, None, n, user(n));
        if n > 1 {
            bed.begin_flow(&bed.place, NOW, n, flow(NOW + 600));
        }
    }
    let it = flow(NOW + 1);
    bed.begin_flow(&bed.place, NOW, 0, it.clone());
    bed.begin_flow(&bed.place, NOW, 1, flow(NOW + 2));
    assert!(bed
        .sessions
        .take_flow(&bed.place, TERM, NOW, &it.id)
        .is_some());
    bed.begin(NOW + 3, None, PER_TENANT, user(PER_TENANT));
    let there = bed.there(PER_TENANT);
    assert!(there.contains(&0) && !there.contains(&1));
}

/// The access tokens go with the tenant, and the settings in force are those of the last build.
#[test]
fn a_place_that_closes_shuts_its_connections_down() {
    let bed = Bed::new();
    let connections = Arc::clone(bed.place.connections());
    bed.sessions.follow(|| |_: &str| entries(&[]));
    assert!(!connections.is_shut_down());
    bed.sessions.follow(|| |_: &str| None);
    assert!(connections.is_shut_down());
    assert!(!bed.sessions.place_of("acme").connections().is_shut_down());
}

/// The places for the codes to a tool are not those of a sign-in entry of the same name.
#[test]
fn a_tool_has_places_for_codes_of_its_own() {
    let bed = Bed::new();
    let (tool, entry) = (bed.place.lane_to("company"), bed.place.lane_of("company"));
    assert!(!Arc::ptr_eq(&tool, &entry));
    assert!(Arc::ptr_eq(&tool, &bed.place.lane_to("company")));
}

/// A tool has its places for as long as a code is on its way, also when the tenant's settings are read
/// again and no state has them.
#[test]
fn the_places_of_a_tool_stay_while_a_code_is_on_its_way() {
    let bed = Bed::new();
    let of_a_code = bed.place.lane_to("tracker");
    for _ in 0..2 {
        bed.sessions
            .follow(|| |_: &str| entries(&[("company", SETTINGS)]));
        assert!(Arc::ptr_eq(&of_a_code, &bed.place.lane_to("tracker")));
    }
    let weak = Arc::downgrade(&of_a_code);
    drop(of_a_code);
    bed.sessions
        .follow(|| |_: &str| entries(&[("company", SETTINGS)]));
    assert!(weak.upgrade().is_none());
}

/// The codes to a tool have no rate: a place that has come back is there for the next code at once.
#[tokio::test(start_paused = true)]
async fn the_codes_to_a_tool_have_no_rate() {
    let lane = Bed::new().place.lane_to("tracker");
    let began = tokio::time::Instant::now();
    for _ in 0..1000 {
        let place = lane.place(Group::Main, "alice").await;
        assert!(place.is_ok());
    }
    assert!(began.elapsed().is_zero());
}
