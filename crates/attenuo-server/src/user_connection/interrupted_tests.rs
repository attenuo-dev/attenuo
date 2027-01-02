//! What a refresh and a mark do when something ends or fails under them: the keys, the store, the
//! tenant, the lead or the server.

use std::collections::HashSet;

use super::*;

/// A tool that takes a refresh token once and ends the login when a used one comes again.
#[derive(Default)]
struct Once {
    /// The number of the good token of each login, or `None` when it has ended.
    good: Mutex<HashMap<String, Option<u64>>>,
    reused: Mutex<Vec<String>>,
}

impl Once {
    fn take(&self, token: &str) -> Answer {
        let (login, n) = token.rsplit_once('+').unwrap();
        let n: u64 = n.parse().unwrap();
        let mut good = self.good.lock().unwrap();
        let now = good.entry(login.to_owned()).or_insert(Some(n));
        if *now == Some(n) {
            *now = Some(n + 1);
            return Ok(rotated(token));
        }
        if now.take().is_some() {
            self.reused.lock().unwrap().push(token.to_owned());
        }
        Err(AskError::Refused)
    }

    /// `bed` asks it from now on.
    fn at(bed: &Bed) -> Arc<Self> {
        let once = Arc::new(Self::default());
        let tool = once.clone();
        bed.tool.answer(move |token, _| {
            let answer = tool.take(&token);
            async move { answer }
        });
        once
    }
}

/// Calls of the store of the kind `op` fail with `error` while the flag is set.
fn broken_at(bed: &Bed, op: Op, error: fn() -> AuditError) -> Arc<AtomicBool> {
    let broken = Arc::new(AtomicBool::new(true));
    let is_broken = broken.clone();
    bed.store.on(move |_, at, _| {
        (at == op && is_broken.load(Ordering::SeqCst)).then(|| Fault::Before(error()))
    });
    broken
}

// --- before the second try ----------------------------------------------------------------

/// The keys go while a refresh waits to ask once more. The tool is not asked, since the store
/// could not take what it gives, and the login is as it was when the keys are back.
#[tokio::test(start_paused = true)]
async fn the_store_is_asked_before_the_second_try() {
    for forgotten in [false, true] {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let away = Arc::new(AtomicBool::new(false));
        let is_away = away.clone();
        bed.store.on(move |_, _, _| {
            let away = is_away.load(Ordering::SeqCst);
            away.then(|| Fault::Before(sealing(SealingFault::Unavailable)))
        });
        let once = Arc::new(Once::default());
        let (tool, goes, connections) = (once.clone(), away.clone(), bed.connections.clone());
        bed.tool.answer(move |token, n| {
            // The first request never got there.
            let answer = if n == 1 {
                goes.store(true, Ordering::SeqCst);
                if forgotten {
                    connections.drop_open();
                }
                Err(AskError::NoAnswer)
            } else {
                tool.take(&token)
            };
            async move { answer }
        });
        assert_eq!(bed.get(&alice()).await, Err(No::Keys), "{forgotten}");
        assert_eq!(bed.tool.asked().len(), 1, "{forgotten}");
        assert_eq!(bed.host.counted(), [Outcome::NotReady]);
        away.store(false, Ordering::SeqCst);
        // Something was sent, so the connection rests.
        sleep(secs(9)).await;
        assert_eq!(bed.get(&alice()).await, Err(No::Keys), "{forgotten}");
        assert_eq!(bed.tool.asked().len(), 1, "{forgotten}");
        sleep(secs(1)).await;
        assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
        assert!(once.reused.lock().unwrap().is_empty());
    }
}

/// The keys go and are back before the second try. It is made, its new refresh token is stored,
/// and its access token is not used, because the row was read before the keys went.
#[tokio::test(start_paused = true)]
async fn keys_that_went_and_came_back_before_the_second_try() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let connections = bed.connections.clone();
    bed.tool.answer(move |token, n| {
        if n == 1 {
            connections.drop_open();
        }
        async move {
            match n {
                1 => Err(AskError::NoAnswer),
                _ => Ok(rotated(&token)),
            }
        }
    });
    assert_eq!(bed.get(&alice()).await, SOON);
    assert_eq!(bed.store.calls(Op::Ready), 2);
    let stored = bed.store.token(&alice());
    assert_eq!(stored.as_deref(), Some("tracker+alice+2"));
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
}

/// A tool that is paused between the two tries is not asked, and the connection rests for as long
/// as after any other request.
#[tokio::test(start_paused = true)]
async fn a_pause_between_the_two_tries() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.sign_in(&bob(), 1);
    bed.tool.answer(|token, n| async move {
        match n {
            1 => Err(AskError::NoAnswer),
            2 => Err(AskError::NoConnection),
            _ => Ok(rotated(&token)),
        }
    });
    let call = bed.call(&alice());
    sleep(secs(1)).await;
    assert_eq!(bed.get(&bob()).await, later(10));
    assert_eq!(call.await.unwrap(), later(10));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+bob+1"]);
    // The pause is over after 5 seconds and the rest after 10.
    sleep(secs(9)).await;
    assert_eq!(bed.get(&alice()).await, later(1));
    sleep(secs(1)).await;
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
}

/// The connection is closed between the two tries, and its row stays after all. The next call
/// need not wait: the tool is asked at once.
#[tokio::test(start_paused = true)]
async fn an_entry_that_is_closed_between_the_two_tries() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        match n {
            1 => Err(AskError::NoAnswer),
            _ => Ok(rotated(&token)),
        }
    });
    let call = bed.call(&alice());
    sleep(secs(1)).await;
    let closing = bed.connections.close(&alice());
    assert_eq!(call.await.unwrap(), Err(No::SignIn));
    bed.connections.drop_closed(&alice(), closing.number);
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    assert_eq!(bed.tool.asked().len(), 2);
}

// --- a store that takes the token and cannot be read --------------------------------------

/// After a fault the same call is made again, with the same version. A reading needs every index
/// key and the storing none, so a key that is away does not lose the new token.
#[tokio::test(start_paused = true)]
async fn a_new_token_is_stored_though_the_row_cannot_be_read() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.store.on(|_, op, n| match (op, n) {
        (Op::Replace, 1) => Some(Fault::Before(storage())),
        (Op::Read, 2..) => Some(Fault::Before(sealing(SealingFault::Unavailable))),
        _ => None,
    });
    assert_eq!(bed.get(&alice()).await, later(5));
    sleep(secs(1)).await;
    let stored = bed.store.token(&alice());
    assert_eq!(stored.as_deref(), Some("tracker+alice+2"));
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    assert_eq!(bed.store.calls(Op::Read), 1);
    assert_eq!(bed.host.counted(), [Outcome::Refreshed]);
}

/// The same when the row was sealed again, or the answer to the commit was lost: "changed" is
/// followed by the id, which needs no index key either.
#[tokio::test(start_paused = true)]
async fn a_changed_row_is_read_by_its_id() {
    for committed in [false, true] {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        bed.store.on(move |store, op, n| match (op, n) {
            (Op::Replace, 1) if committed => Some(Fault::After(storage())),
            (Op::Replace, 1) => {
                store.seal_again();
                None
            }
            (Op::Read, 2..) => Some(Fault::Before(sealing(SealingFault::Unavailable))),
            _ => None,
        });
        let _ = bed.get(&alice()).await;
        sleep(secs(1)).await;
        let stored = bed.store.token(&alice());
        assert_eq!(stored.as_deref(), Some("tracker+alice+2"), "{committed}");
        assert_eq!(bed.host.counted(), [Outcome::Refreshed], "{committed}");
        assert_eq!(bed.tool.asked().len(), 1);
    }
}

// --- a tenant that goes, and is served again ----------------------------------------------

/// A tenant goes while a refresh holds a new refresh token that the store does not take, and is
/// served again. The next call waits for that refresh and reads the row, so the tool never sees
/// the used token again.
#[tokio::test(start_paused = true)]
async fn a_tenant_served_again_waits_for_the_old_refresh() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let once = Once::at(&bed);
    let unavailable = || sealing(SealingFault::Unavailable);
    let broken = broken_at(&bed, Op::Replace, unavailable);
    assert_eq!(bed.get(&alice()).await, Err(No::Keys));
    bed.connections.shut_down();
    sleep(secs(2)).await;
    let again = Arc::new(bed.served_again());
    let call = again.call(&alice());
    settle().await;
    assert!(!call.is_finished());
    assert_eq!(bed.tool.asked().len(), 1);
    broken.store(false, Ordering::SeqCst);
    assert_eq!(call.await.unwrap(), token("access+tracker+alice+3"));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+alice+2"]);
    assert!(once.reused.lock().unwrap().is_empty());
}

/// The old refresh goes on for longer than the new one waits for it: the tool is not asked, and
/// a sign-in gets the place in less than the 30 seconds that it waits.
#[tokio::test(start_paused = true)]
async fn a_refresh_waits_twenty_seconds_for_the_old_one() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let _broken = broken_at(&bed, Op::Replace, storage);
    assert_eq!(bed.get(&alice()).await, later(5));
    bed.connections.shut_down();
    let again = Arc::new(bed.served_again());
    let began = Instant::now();
    let first = again.call(&alice());
    settle().await;
    let place = tokio::spawn({
        let connections = again.connections.clone();
        async move { connections.place(&alice()).await }
    });
    settle().await;
    assert_eq!(first.await.unwrap(), SOON);
    let waited = began.elapsed();
    assert!((secs(20)..secs(22)).contains(&waited), "{waited:?}");
    // The sign-in is before a call that comes now.
    let second = again.call(&alice());
    settle().await;
    assert!(place.is_finished());
    drop(place.await.unwrap());
    assert_eq!(second.await.unwrap(), SOON);
    assert_eq!(bed.host.counted(), [Outcome::NotSent; 2]);
    assert_eq!(bed.tool.asked().len(), 1);
}

/// The old refresh ends with nothing: the new one rests in its place. The token that was sent is
/// sent again after that, as it is without a tenant that goes.
#[tokio::test(start_paused = true)]
async fn what_the_old_refresh_leaves() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let broken = broken_at(&bed, Op::Replace, storage);
    assert_eq!(bed.get(&alice()).await, later(5));
    bed.connections.shut_down();
    let again = bed.served_again();
    sleep(secs(45)).await;
    // The minute for the store ends while this one waits.
    assert_eq!(again.get(&alice()).await, later(10));
    assert_eq!(bed.host.counted(), [Outcome::Lost, Outcome::NotSent]);
    broken.store(false, Ordering::SeqCst);
    sleep(secs(9)).await;
    assert_eq!(again.get(&alice()).await, later(1));
    assert_eq!(bed.tool.asked().len(), 1);
    sleep(secs(1)).await;
    assert_eq!(again.get(&alice()).await, token("access+tracker+alice+2"));
}

/// A refresh that ended while the row was read may have changed it, so it is read again.
#[tokio::test(start_paused = true)]
async fn a_row_from_before_the_end_of_another_refresh_is_read_again() {
    for ends in [false, true] {
        let bed = Arc::new(bed());
        let id = bed.sign_in(&alice(), 1);
        let (under_way, tenant) = (bed.connections.under_way().clone(), bed.tenant.clone());
        bed.store.on(move |_, op, n| {
            if ends && (op, n) == (Op::Read, 1) {
                let begun = under_way.begin(&tenant, &id, under_way.ended());
                assert!(matches!(begun, Begun::Now { read_again, .. } if !read_again));
            }
            None
        });
        assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
        assert_eq!(bed.store.calls(Op::Read), 1 + usize::from(ends));
    }
}

/// Connections of two tenants with one id do not wait for each other.
#[tokio::test(start_paused = true)]
async fn a_tenant_waits_for_its_own_refreshes_only() {
    let bed = bed();
    let id = bed.sign_in(&alice(), 1);
    let under_way = bed.connections.under_way();
    let acme = TenantId::parse("acme").unwrap();
    let other = under_way.begin(&acme, &id, 0);
    assert!(matches!(other, Begun::Now { .. }));
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    let second = under_way.begin(&acme, &id, 0);
    assert!(matches!(second, Begun::Another(_)));
}

// --- one mark ------------------------------------------------------------------------------

/// While a mark is tried again, a sign-in that stores nothing drops the closed entry. The login is
/// known to be refused all the same: the tool is not asked again, and there is one record.
#[tokio::test(start_paused = true)]
async fn one_mark_and_one_record_for_a_connection() {
    let bed = Arc::new(bed());
    let id = bed.sign_in(&alice(), 1);
    let broken = broken_at(&bed, Op::Mark, storage);
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    let place = bed.connections.place(&alice()).await;
    let closing = bed.connections.close(&alice());
    bed.connections.drop_closed(&alice(), closing.number);
    drop(place);
    assert!(!bed.connections.is_closed(&alice()));
    assert!(bed.needs_sign_in(&alice()).await);
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert_eq!(bed.tool.asked().len(), 1);
    broken.store(false, Ordering::SeqCst);
    sleep(secs(90)).await;
    let ended: Vec<_> = bed.host.ended().into_iter().map(|e| e.id).collect();
    assert_eq!(ended, [id]);
    assert_eq!(bed.store.token(&alice()), None);
    assert_eq!(bed.connections.under_way().stop(secs(0)).await, 0);
}

/// A mark whose end cannot be known here stops, with a log line and a count: the tenant is gone,
/// or this node leads no more. It names no user and no token.
#[tokio::test(start_paused = true)]
async fn a_mark_that_ends_without_a_record_is_logged_and_counted() {
    for (gone, committed) in [(true, false), (true, true), (false, false), (false, true)] {
        let logged = Logged::default();
        let _guard = tracing::subscriber::set_default(logged.subscriber());
        let bed = Arc::new(bed());
        let id = bed.sign_in(&alice(), 1);
        bed.store.on(move |_, op, n| {
            let fault = match committed && n == 1 {
                true => Fault::After(storage()),
                false => Fault::Before(storage()),
            };
            (op == Op::Mark).then_some(fault)
        });
        bed.tool
            .answer(|_, _| async move { Err(AskError::Refused) });
        assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
        if gone {
            bed.connections.shut_down();
        } else {
            bed.host.follows.store(true, Ordering::SeqCst);
        }
        sleep(secs(DAY)).await;
        let case = format!("{gone} {committed}");
        assert_eq!(bed.store.calls(Op::Mark), 1, "{case}");
        assert!(bed.host.ended().is_empty(), "{case}");
        let counted = [Outcome::Refused, Outcome::EndNotRecorded];
        assert_eq!(bed.host.counted(), counted, "{case}");
        let lines = logged.lines("there is no record of its end");
        assert_eq!(lines.len(), 1, "{case}");
        let why = if gone {
            "the tenant is not served any more"
        } else {
            "this node does not lead any more"
        };
        assert!(
            lines[0].contains(why) && lines[0].contains(&id),
            "{lines:?}"
        );
        for secret in ["alice", IDP, "access+"] {
            assert_eq!(logged.lines(secret), Vec::<String>::new());
        }
        assert_eq!(bed.connections.under_way().stop(secs(0)).await, 0);
    }
}

/// The store says itself that this node does not lead, in the answer to a mark that is tried
/// again.
#[tokio::test(start_paused = true)]
async fn a_mark_ends_when_the_store_says_who_leads() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.store.on(|_, op, n| {
        (op == Op::Mark).then(|| match n {
            1 => Fault::After(storage()),
            _ => Fault::Before(AuditError::LeaderFenced { epoch: None }),
        })
    });
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    let _ = bed.get(&alice()).await;
    sleep(secs(DAY)).await;
    assert_eq!(bed.store.calls(Op::Mark), 2);
    let counted = [Outcome::Refused, Outcome::EndNotRecorded];
    assert_eq!(bed.host.counted(), counted);
    assert!(!bed.connections.is_closed(&alice()));
}

/// Between two tries of a mark the row is sealed again, and the reading after that may fail: the
/// mark goes on with the new version, and its record is that of a row that was marked.
#[tokio::test(start_paused = true)]
async fn a_row_sealed_again_between_two_marks() {
    for read_fails in [false, true] {
        let bed = bed();
        bed.sign_in(&alice(), 1);
        bed.store.on(move |store, op, n| match (op, n) {
            (Op::Mark, 1) => Some(Fault::Before(storage())),
            (Op::Mark, 2) => {
                store.seal_again();
                None
            }
            (Op::ReadId, 1) if read_fails => Some(Fault::Before(storage())),
            _ => None,
        });
        bed.tool
            .answer(|_, _| async move { Err(AskError::Refused) });
        let _ = bed.get(&alice()).await;
        sleep(secs(60)).await;
        assert_eq!(bed.store.token(&alice()), None, "{read_fails}");
        assert_eq!(bed.host.ended().len(), 1, "{read_fails}");
    }
}

// --- an orderly stop ------------------------------------------------------------------------

/// A stop waits for a refresh whose caller is gone, so its new refresh token is stored, and lets
/// no other begin.
#[tokio::test(start_paused = true)]
async fn a_stop_waits_for_what_is_under_way() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.sign_in(&bob(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(3)).await;
        Ok(rotated(&token))
    });
    let call = bed.call(&alice());
    settle().await;
    call.abort();
    let under_way = bed.connections.under_way();
    let began = Instant::now();
    assert_eq!(under_way.stop(secs(1)).await, 1);
    assert_eq!(began.elapsed(), secs(1));
    assert_eq!(bed.get(&bob()).await, SOON);
    assert_eq!(under_way.stop(secs(30)).await, 0);
    assert_eq!(began.elapsed(), secs(3));
    let stored = bed.store.token(&alice());
    assert_eq!(stored.as_deref(), Some("tracker+alice+2"));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1"]);
}

/// A stop begins while a refresh waits for a place at the tool: it sends nothing, although a place
/// comes free before the time of the stop is over. The refresh token is as good as before.
#[tokio::test(start_paused = true)]
async fn a_refresh_that_has_sent_nothing_sends_nothing_after_a_stop() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let places = bed.connections.places_at_tool(&alice()).unwrap();
    let all = u32::try_from(PLACES).unwrap();
    let all = places.acquire_many_owned(all).await.unwrap();
    let call = bed.call(&alice());
    settle().await;
    let under_way = bed.connections.under_way().clone();
    let stop = tokio::spawn(async move { under_way.stop(secs(10)).await });
    sleep(secs(4)).await;
    assert!(!call.is_finished());
    drop(all);
    assert_eq!(stop.await.unwrap(), 0);
    assert_eq!(call.await.unwrap(), SOON);
    assert!(bed.tool.asked().is_empty());
    assert_eq!(bed.host.counted(), [Outcome::NotSent]);
}

/// A refresh whose first try was sent before the stop makes its second one.
#[tokio::test(start_paused = true)]
async fn a_second_try_is_made_during_a_stop() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        match n {
            1 => Err(AskError::NoAnswer),
            _ => Ok(rotated(&token)),
        }
    });
    let call = bed.call(&alice());
    settle().await;
    assert_eq!(bed.connections.under_way().stop(secs(10)).await, 0);
    assert_eq!(call.await.unwrap(), token("access+tracker+alice+2"));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1"; 2]);
}

/// The process ends while a mark waits for its next try: a line says that there is no record.
#[test]
fn a_mark_that_the_server_leaves_is_logged() {
    let logged = Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let paused = |b: &mut tokio::runtime::Builder| b.enable_all().start_paused(true).build();
    let runtime = paused(&mut tokio::runtime::Builder::new_current_thread()).unwrap();
    let host = runtime.block_on(async {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let _ = broken_at(&bed, Op::Mark, storage);
        bed.tool
            .answer(|_, _| async move { Err(AskError::Refused) });
        assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
        assert_eq!(bed.connections.under_way().stop(secs(10)).await, 1);
        bed.host.clone()
    });
    assert_eq!(logged.lines("there is no record of its end").len(), 0);
    drop(runtime);
    let lines = logged.lines("there is no record of its end");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("the server stopped"), "{lines:?}");
    let counted = [Outcome::Refused, Outcome::EndNotRecorded];
    assert_eq!(host.counted(), counted);
}

/// A host that takes five seconds to write a record.
struct SlowHost(Arc<FakeHost>);

#[async_trait]
impl Host for SlowHost {
    fn leads(&self) -> bool {
        self.0.leads()
    }

    async fn ended(&self, ended: EndedConnection) {
        sleep(secs(5)).await;
        Host::ended(&*self.0, ended).await;
    }

    fn count(&self, provider: &str, outcome: Outcome) {
        self.0.count(provider, outcome);
    }
}

/// The process ends between the mark of a row and its record, with the first mark and with one that
/// was tried again: a line names the connection and says that there is no record, and it is counted.
/// Nothing is said when there was time to write it.
#[test]
fn a_mark_that_is_cut_off_before_its_record_is_logged() {
    for (again, cut) in [(false, true), (true, true), (false, false), (true, false)] {
        let case = format!("again: {again}, cut off: {cut}");
        let logged = Logged::default();
        let _guard = tracing::subscriber::set_default(logged.subscriber());
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().start_paused(true).build().unwrap();
        let (bed, id) = runtime.block_on(async {
            let bed = bed();
            let id = bed.sign_in(&alice(), 1);
            bed.store.on(move |_, op, n| {
                let fails = again && op == Op::Mark && n == 1;
                fails.then(|| Fault::Before(storage()))
            });
            bed.tool
                .answer(|_, _| async move { Err(AskError::Refused) });
            let settings = settings(|_| ());
            let tools = settings.providers.keys();
            let tools = tools.map(|n| (n.clone(), bed.tool.clone())).collect();
            let logins = Logins::new(
                bed.tenant.clone(),
                settings,
                tools,
                bed.connections.clone(),
                bed.store.clone(),
                Arc::new(SlowHost(bed.host.clone())),
            );
            let of = logins.settings().providers["tracker"].clone();
            let key = bed.key("tracker", &alice(), "planner");
            let got = logins.get(&alice(), &key, &of).await;
            assert_eq!(got.map(|_| ()), Err(No::SignIn), "{case}");
            sleep(secs(1)).await;
            assert_eq!(bed.store.token(&alice()), None, "{case}: it is marked");
            assert!(bed.host.ended().is_empty(), "{case}");
            let within = if cut { secs(1) } else { secs(10) };
            let left = bed.connections.under_way().stop(within).await;
            assert_eq!(left, usize::from(cut), "{case}");
            (bed, id)
        });
        drop(runtime);
        let lines = logged.lines("there is no record of its end");
        let uncounted = |o: &&Outcome| **o == Outcome::EndNotRecorded;
        let counted = bed.host.counted().iter().filter(uncounted).count();
        let recorded = bed.host.ended().len();
        assert_eq!(
            (lines.len(), counted, recorded),
            (usize::from(cut), usize::from(cut), usize::from(!cut)),
            "{case}"
        );
        for line in lines {
            assert!(line.contains(&id), "{case}: {line}");
            let why = "the server stopped before the record was written";
            assert!(line.contains(why), "{case}: {line}");
        }
    }
}

/// The process ends right after the stop: nothing is lost that the tool gave.
#[test]
fn a_runtime_that_ends_after_a_stop_loses_nothing() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let store = runtime.block_on(async {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let (asked, mut is_asked) = watch::channel(false);
        bed.tool.answer(move |token, _| {
            asked.send_replace(true);
            async move {
                sleep(Duration::from_millis(100)).await;
                Ok(rotated(&token))
            }
        });
        let call = bed.call(&alice());
        is_asked.wait_for(|asked| *asked).await.unwrap();
        call.abort();
        assert_eq!(bed.connections.under_way().stop(secs(30)).await, 0);
        bed.store.clone()
    });
    drop(runtime);
    assert_eq!(store.token(&alice()).as_deref(), Some("tracker+alice+2"));
}

// --- a disconnect during a refresh ----------------------------------------------------------

/// A login that a disconnect ended and the tool renewed meanwhile is ended at the tool when the
/// digest of the settings is the same, whatever else changed. When it is another one, or this node
/// leads no more, the tool is not asked, and a log line says so.
#[tokio::test(start_paused = true)]
async fn who_ends_a_renewed_login_at_the_tool() {
    type Change = fn(&mut Config);
    let cases: [(Change, bool, usize); 4] = [
        (|_| (), false, 1),
        (|c| tracker(c).pkce = Some(false), false, 1),
        (|c| tracker(c).client_id = "another".into(), false, 0),
        (|_| (), true, 0),
    ];
    for (n, (change, follows, ended)) in cases.into_iter().enumerate() {
        let logged = Logged::default();
        let _guard = tracing::subscriber::set_default(logged.subscriber());
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let (connections, host) = (bed.connections.clone(), bed.host.clone());
        at_step(&bed, Step::Asked, true, move |store| {
            connections.put_in_force(&settings(change));
            host.follows.store(follows, Ordering::SeqCst);
            Bed::disconnect(&connections, store, &alice());
        });
        let _ = bed.get(&alice()).await;
        settle().await;
        assert_eq!(bed.tool.ended().len(), ended, "{n}");
        let lines = logged.lines("the tool is not asked to end it");
        assert_eq!(lines.len(), 1 - ended, "{n}");
        for secret in ["alice", IDP, "access+"] {
            assert_eq!(logged.lines(secret), Vec::<String>::new(), "{n}");
        }
    }
}

/// Everything here lets go of what it held: no entry stays after the work.
#[tokio::test(start_paused = true)]
async fn nothing_stays_under_way() {
    let bed = Arc::new(bed());
    let users: HashSet<String> = (0..20).map(|n| format!("u{n}")).collect();
    bed.tool.answer(|token, _| async move {
        match token.as_str() {
            "tracker+u1+1" => Err(AskError::Refused),
            "tracker+u2+1" => Err(AskError::Unreadable),
            "tracker+u3+1" => panic!("a refresh that breaks"),
            _ => Ok(rotated(&token)),
        }
    });
    for user in &users {
        bed.sign_in(&who("tracker", user), 1);
    }
    let whos: Vec<_> = users.iter().map(|user| who("tracker", user)).collect();
    join_all(whos.iter().map(|who| bed.get(who))).await;
    settle().await;
    assert_eq!(bed.connections.under_way().stop(secs(0)).await, 0);
}

/// The row changed, and it is gone when it is read by its id: the user's newer row is looked for,
/// and with one there the tool is asked to end nothing.
#[tokio::test(start_paused = true)]
async fn a_changed_row_that_is_replaced_before_it_is_read() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let newer = bed.kept(&alice());
    let newer = newer
        .with_token(
            CredentialKind::RefreshToken,
            Zeroizing::new("tracker+alice+50".into()),
        )
        .unwrap();
    let (tenant, wall) = (bed.tenant.clone(), bed.wall());
    bed.store.on(move |store, op, n| {
        match (op, n) {
            (Op::Replace, 1) => store.seal_again(),
            (Op::ReadId, 1) => drop(store.put(&tenant, &alice(), newer.clone(), wall)),
            _ => {}
        }
        None
    });
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+51"));
    assert!(bed.tool.ended().is_empty());
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+alice+50"]);
}

/// The store refuses the mark because another node leads: nothing is marked and nothing is tried
/// again. The agent is not told to sign in, since the row is the other node's.
#[tokio::test(start_paused = true)]
async fn a_mark_that_another_node_forbids() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let not_leader = || AuditError::NotLeader { epoch: None };
    let _broken = broken_at(&bed, Op::Mark, not_leader);
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    assert_eq!(bed.get(&alice()).await, SOON);
    sleep(secs(60)).await;
    assert_eq!(bed.store.calls(Op::Mark), 1);
    assert_eq!(bed.host.counted(), [Outcome::NotSent]);
    assert!(!bed.connections.is_closed(&alice()));
}

/// The user signs in again while the tool is asked, and the tool gives the same refresh token as
/// before. What it then says about the older login does not end the newer one.
#[tokio::test(start_paused = true)]
async fn a_late_refusal_leaves_a_newer_row_with_the_same_token() {
    let bed = Arc::new(bed());
    let first = bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        sleep(secs(1)).await;
        match n {
            1 => Err(AskError::Refused),
            _ => Ok(rotated(&token)),
        }
    });
    let call = bed.call(&alice());
    settle().await;
    assert_eq!(bed.tool.asked().len(), 1);
    let newer = bed.sign_in(&alice(), 1);
    assert_ne!(first, newer);
    assert_eq!(call.await.unwrap(), token("access+tracker+alice+2"));
    assert!(bed.host.ended().is_empty());
    assert_eq!(bed.store.calls(Op::Mark), 0);
    let row = (newer, 2, Some("tracker+alice+2".to_owned()));
    assert_eq!(bed.store.state(&alice()), Some(row));
}

/// A refused login is marked without one of the places at the tool, which others wait for.
#[tokio::test(start_paused = true)]
async fn a_mark_holds_no_place_at_the_tool() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let free = Arc::new(AtomicUsize::new(0));
    let (seen, places) = (
        free.clone(),
        bed.connections.places_at_tool(&alice()).unwrap(),
    );
    bed.store.on(move |_, op, _| {
        if op == Op::Mark {
            seen.store(places.available_permits(), Ordering::SeqCst);
        }
        None
    });
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert_eq!(free.load(Ordering::SeqCst), PLACES);
}
