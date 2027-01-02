//! A tenant's built state goes when it is no longer the one the tenant is served from
//! ([`crate::tenancy::taken_out`]). Each test holds the state weakly and sends nothing between the
//! change and the look at it, so that no request can be what drops it.

use std::sync::mpsc;
use std::sync::Weak;
use std::time::Duration;

use axum::body::Bytes;

use super::*;
use crate::authz::Pipeline;

/// A tenant's state, and the pipeline that its proxy and the open streams of that hold, weakly.
struct Seen {
    state: Weak<TenantState>,
    pipeline: Weak<Pipeline>,
}

impl Seen {
    /// The state of `name`, built when it is not.
    async fn of(state: &Arc<AppState>, name: &str) -> Self {
        let built = tenant(state, name).await;
        Self {
            state: Arc::downgrade(&built),
            pipeline: Arc::downgrade(&built.pipeline),
        }
    }

    fn is_gone(&self) -> bool {
        self.state.strong_count() == 0 && self.pipeline.strong_count() == 0
    }

    async fn goes(&self, after: &str) {
        until(after, || self.is_gone()).await;
    }
}

/// Wait until `there`, at most 20 s.
async fn until(what: &str, there: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !there() {
        assert!(tokio::time::Instant::now() < deadline, "not there: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `what`, which a thing that is held must not hold up.
async fn in_time<T>(what: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .expect("it waits for what is held")
}

fn id(name: &str) -> attenuo_core::TenantId {
    attenuo_core::TenantId::parse(name).unwrap()
}

fn set_hook(state: &AppState, hook: impl Fn(&str) + Send + Sync + 'static) {
    *state.tenants().taken_out_hook.lock().unwrap() = Some(Arc::new(hook));
}

/// Holds the first thread that comes to `at` in a hook: that one is there, and the end of the
/// hold (its drop too).
fn hold(at: &'static str) -> (impl Fn(&str), mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (there, is_there) = mpsc::channel::<()>();
    let (go, wait) = mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(Some(wait));
    let hook = move |now: &str| {
        if now == at {
            let first = wait.lock().unwrap().take();
            if let Some(wait) = first {
                let _ = there.send(());
                let _ = wait.recv();
            }
        }
    };
    (hook, is_there, go)
}

/// [`hold`]'s first end, waited for apart from the async threads.
async fn arrives(is_there: mpsc::Receiver<()>) {
    tokio::task::spawn_blocking(move || is_there.recv_timeout(Duration::from_secs(20)))
        .await
        .unwrap()
        .expect("nothing came to the hook");
}

fn fixture_with_guard() -> (Fixture, std::path::PathBuf) {
    let mut f = fixture_at("http://127.0.0.1:1/mcp");
    let tenants = f.tenant_dir("alpha").parent().unwrap().to_owned();
    let guard = tenants.parent().unwrap().join("guard.cedar");
    std::fs::write(&guard, forbid("push")).unwrap();
    f.config.tenancy.as_mut().unwrap().guard_policies = Some(guard.clone());
    (f, guard)
}

fn forbid(tool: &str) -> String {
    format!(
        "@id(\"no-{tool}\")\nforbid (principal, action, resource) when {{ resource.name == \"{tool}\" }};\n"
    )
}

/// Take the keys of `name` away, as every path that holds a tenant does.
async fn hold_keys(state: &Arc<AppState>, name: &'static str) {
    state
        .blocking(move |s| {
            {
                let _keyring = s.tenants().lock_keyring();
                let why = crate::tenancy::keys::KeyLoadError::Shared("for this test".into());
                crate::tenancy::hold_one(s, name, why);
            }
            crate::tenancy::forget_unserved(s);
        })
        .await;
}

async fn reload_guard(state: &Arc<AppState>) {
    let _answer = crate::tenancy::guard::reload_guard(
        axum::extract::State(state.clone()),
        axum::Extension(crate::takeover::who()),
        crate::routes::extract::Body(axum::body::Bytes::new()),
    )
    .await
    .unwrap();
}

/// After every change that ends what `alpha` was served from, its state is dropped, and that of
/// `beta` is dropped only when the change ends that one too.
#[tokio::test]
async fn a_state_goes_when_a_change_takes_it_out_of_force() {
    for change in [
        "disabled", "changed", "removed", "retired", "held", "policies", "guard", "keys",
    ] {
        let (f, guard) = fixture_with_guard();
        let clock = attenuo_core::clock::system_clock();
        let (_app, state) = f.server_on(clock);
        let (alpha, beta) = (
            Seen::of(&state, "alpha").await,
            Seen::of(&state, "beta").await,
        );
        match change {
            "disabled" => {
                f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
                reload(&state).await;
            }
            "changed" => {
                f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
                reload(&state).await;
            }
            "removed" => {
                std::fs::remove_dir_all(f.tenant_dir("alpha")).unwrap();
                reload(&state).await;
            }
            // What a retire leaves of its tenant, which was disabled before. It takes out a state
            // also when there is one.
            "retired" => {
                let retired = |s: &AppState| {
                    crate::tenancy::names::drop_retired(s, s.tenancy().unwrap(), &id("alpha"), None)
                };
                state.blocking(retired).await;
            }
            "held" => hold_keys(&state, "alpha").await,
            "policies" => {
                forbid_too(&f, "alpha", "push");
                policies_reload(&state, "alpha").await.unwrap().unwrap();
            }
            "guard" => {
                std::fs::write(&guard, forbid("delete_repo")).unwrap();
                reload_guard(&state).await;
            }
            // As a node does that takes over: every tenant's keys entry is made anew.
            _ => crate::tenancy::key_reload::reread_for_takeover(&state)
                .await
                .unwrap(),
        }
        alpha.goes(change).await;
        let of_all = matches!(change, "guard" | "keys");
        if of_all {
            beta.goes(change).await;
        }
        assert_eq!(beta.state.strong_count() > 0, !of_all, "beta, {change}");
    }
}

/// Change the policy file of `name`: it forbids `tool` too.
fn forbid_too(f: &Fixture, name: &str, tool: &str) {
    let file = f.tenant_dir(name).join("policies.cedar");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("{text}\n{}", forbid(tool))).unwrap();
}

/// A policy reload of `name`, in a task of its own.
fn policies_reload(
    state: &Arc<AppState>,
    name: &'static str,
) -> tokio::task::JoinHandle<Result<Value, crate::error::ApiError>> {
    let state = Arc::clone(state);
    let who = crate::takeover::who();
    tokio::spawn(async move {
        crate::tenancy::policy_reload::reload_tenant_policies(&state, name, who).await
    })
}

/// Whether `state` decides with the policy of [`forbid`] for `tool`.
fn forbids(state: &TenantState, tool: &str) -> bool {
    let ids = state.pipeline.policy_snapshot().policy_ids();
    ids.iter().any(|id| *id == format!("no-{tool}"))
}

/// Two tenants reload their policies at once. The look after the first change waits; the reload of
/// the other tenant does not wait for it, and its look takes out both states. The first look then
/// leaves the states that were built since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_states_of_tenants_that_reload_their_policies_at_once_go() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    state.tenancy().unwrap().reload.make_room_for(2);
    let (alpha, beta) = (
        Seen::of(&state, "alpha").await,
        Seen::of(&state, "beta").await,
    );
    let (held, is_there, go) = hold("sweep");
    set_hook(&state, held);
    forbid_too(&f, "alpha", "push");
    forbid_too(&f, "beta", "push");
    let first = policies_reload(&state, "alpha");
    arrives(is_there).await;
    in_time(policies_reload(&state, "beta"))
        .await
        .unwrap()
        .unwrap();
    assert!(!first.is_finished());
    alpha.goes("beta's look, alpha").await;
    beta.goes("beta's look, beta").await;
    let new = [tenant(&state, "alpha").await, tenant(&state, "beta").await];
    go.send(()).unwrap();
    in_time(first).await.unwrap().unwrap();
    for (name, new) in ["alpha", "beta"].into_iter().zip(new) {
        assert!(forbids(&new, "push"), "{name}");
        assert!(Arc::ptr_eq(&new, &tenant(&state, name).await), "{name}");
    }
}

/// The step that puts new policies in force runs to its end when its client goes away, and the
/// look at the built states with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_goes_when_the_client_of_a_policy_reload_has_gone() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let alpha = Seen::of(&state, "alpha").await;
    let (held, is_there, go) = hold("alpha");
    *state.tenancy().unwrap().before_policy_swap.lock().unwrap() = Some(Arc::new(held));
    forbid_too(&f, "alpha", "push");
    let request = policies_reload(&state, "alpha");
    arrives(is_there).await;
    request.abort();
    assert!(in_time(request).await.unwrap_err().is_cancelled());
    assert!(!alpha.is_gone());
    go.send(()).unwrap();
    alpha.goes("the reload that nobody waits for").await;
    assert!(forbids(&*tenant(&state, "alpha").await, "push"));
}

/// A policy reload that is refused, and one that finds the same file, leave the state in its place.
#[tokio::test]
async fn a_policy_reload_that_changes_nothing_leaves_the_state() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let same = in_time(policies_reload(&state, "alpha")).await.unwrap();
    assert_eq!(same.unwrap()["changed"], false);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    let file = f.tenant_dir("alpha").join("policies.cedar");
    std::fs::write(&file, "not a policy").unwrap();
    let refused = in_time(policies_reload(&state, "alpha")).await.unwrap();
    assert!(refused.is_err());
    assert!(!*alpha.when_taken_out().borrow());
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
}

/// A tenant is held while its policy reload runs: its state goes with the hold, and the reload
/// brings none back. Held before the reload's last check, the tenant keeps its policies and the
/// reload is refused; held after its swap, it has the new ones, and is served with them once it has
/// keys again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_reload_of_a_tenant_held_meanwhile_brings_no_state_back() {
    for swapped in [false, true] {
        let f = fixture_at("http://127.0.0.1:1/mcp");
        let (_app, state) = f.server();
        let alpha = Seen::of(&state, "alpha").await;
        let spec = || state.tenants().others().entries["alpha"].spec.clone();
        let before = spec().unwrap();
        forbid_too(&f, "alpha", "push");
        let (held, is_there, go) = hold(if swapped { "sweep" } else { "alpha" });
        if swapped {
            set_hook(&state, held);
        } else {
            let hook = &state.tenancy().unwrap().before_policy_load;
            *hook.lock().unwrap() = Some(Arc::new(held));
        }
        let reloading = policies_reload(&state, "alpha");
        arrives(is_there).await;
        in_time(hold_keys(&state, "alpha")).await;
        alpha.goes("the hold").await;
        go.send(()).unwrap();
        let answer = in_time(reloading).await.unwrap();
        assert_eq!(answer.is_ok(), swapped, "{answer:?}");
        assert!(state.tenants().routable(&id("alpha")).is_none());
        assert_eq!(state.tenants().built_names(), Vec::<String>::new());
        assert_eq!(Arc::ptr_eq(&before, &spec().unwrap()), !swapped);
        reload(&state).await;
        assert!(forbids(&*tenant(&state, "alpha").await, "push"));
    }
}

/// A takeover that fails puts the tenants from before back: what was built from the ones it had
/// read is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_goes_when_a_failed_takeover_puts_the_tenants_back() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    // A node that does not serve, as one whose takeover failed.
    let leadership = Box::new(crate::cluster::Leadership::manual(None));
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        attenuo_core::clock::system_clock(),
        crate::state::Storage::Sqlite(Some(leadership)),
        None,
    );
    let state = Arc::new(state.unwrap());
    let undo = crate::takeover::undo_for_tests(&state);
    let read = state.blocking(|s| {
        let mut others = (*s.tenants().others()).clone();
        let entry = others.entries.get_mut("alpha").unwrap();
        entry.spec = entry.spec.as_deref().cloned().map(Arc::new);
        let put = |c: &crate::in_force::Changing<'_>| {
            s.tenants().put_back_others(c, Arc::new(others));
        };
        assert!(s.leadership.put_back_memory(put).is_some());
        crate::tenancy::forget_unserved(s);
    });
    read.await;
    let (alpha, beta) = (
        Seen::of(&state, "alpha").await,
        Seen::of(&state, "beta").await,
    );
    state.blocking(move |s| undo(s)).await;
    alpha.goes("the put back").await;
    assert!(!beta.is_gone());
}

/// A request that has the state keeps it, and nothing else does: it goes with that request.
#[tokio::test]
async fn a_state_goes_with_the_last_request_that_has_it() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let request = tenant(&state, "alpha").await;
    let seen = Seen::of(&state, "alpha").await;
    let out = request.when_taken_out();
    assert!(!*out.borrow());
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    until("only the request has it", || {
        Arc::strong_count(&request) == 1
    })
    .await;
    // Its streams are told at once, whoever has it still.
    assert!(*out.borrow());
    drop(request);
    assert!(seen.is_gone());
}

/// What a failed build keeps goes too: the tenant's files as they were, and its keys entry.
#[tokio::test]
async fn what_a_failed_build_keeps_goes_when_its_tenant_is_disabled() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(|at: &str| {
        assert_ne!(at, "checked:alpha", "a build that fails");
    }));
    let (spec, keys) = {
        let (spec, keys) = state.tenants().routable(&id("alpha")).unwrap();
        (Arc::downgrade(&spec), Arc::downgrade(&keys))
    };
    assert!(super::super::super::resolve(&state, &id("alpha"))
        .await
        .is_none());
    assert_eq!(state.tenants().built_names(), ["alpha"]);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    until("the failed build's entry", || {
        spec.strong_count() == 0 && keys.strong_count() == 0
    })
    .await;
    assert!(state.tenants().built_names().is_empty());
}

/// A build that ends after its tenant was disabled keeps nothing, wherever the change falls: before
/// the build takes the lock of the built states, and while it has it. Its requester gets no state
/// that was out of force when the build ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_ends_around_a_disable_keeps_nothing() {
    for at in ["keep:alpha", "keeping:alpha"] {
        let f = fixture_at("http://127.0.0.1:1/mcp");
        let (_app, state) = f.server();
        let pipelines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (held, is_there, go) = hold(at);
        set_hook(&state, held);
        let request = {
            let (state, pipelines) = (Arc::clone(&state), Arc::clone(&pipelines));
            tokio::spawn(async move {
                let got = super::super::super::resolve(&state, &id("alpha")).await;
                if let Some(got) = &got {
                    pipelines.lock().unwrap().push(Arc::downgrade(got));
                }
                got.is_some()
            })
        };
        arrives(is_there).await;
        f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
        let reloading = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { reload(&state).await })
        };
        until("the disable", || {
            state.tenants().routable(&id("alpha")).is_none()
        })
        .await;
        if at == "keep:alpha" {
            // The change is over before the build looks at what is in force.
            in_time(reloading).await.unwrap();
            go.send(()).unwrap();
        } else {
            // The change waits for the lock, and sees what the build kept.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!reloading.is_finished(), "the change went by the lock");
            go.send(()).unwrap();
            in_time(reloading).await.unwrap();
        }
        let got = in_time(request).await.unwrap();
        assert_eq!(got, at == "keeping:alpha", "{at}");
        assert_eq!(state.tenants().built_names(), Vec::<String>::new(), "{at}");
        let kept = pipelines.lock().unwrap().clone();
        until(at, || kept.iter().all(|k| k.strong_count() == 0)).await;
    }
}

/// The request whose build ends after its tenant changed gets a state of the tenant as it is now,
/// from one more build, and so do the requests that waited for it. A build that failed is no
/// answer about the changed tenant either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_a_change_overtakes_is_made_again_for_its_requests() {
    for fails in [false, true] {
        let f = fixture_at("http://127.0.0.1:1/mcp");
        let (_app, state) = f.server();
        if fails {
            let first = std::sync::atomic::AtomicBool::new(true);
            *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(move |at: &str| {
                let failing = at == "checked:alpha" && first.swap(false, Ordering::SeqCst);
                assert!(!failing, "a build that fails");
            }));
        }
        let (held, is_there, go) = hold("keep:alpha");
        set_hook(&state, held);
        let ask = || {
            let state = Arc::clone(&state);
            tokio::spawn(async move { super::super::super::resolve(&state, &id("alpha")).await })
        };
        let mut requests = vec![ask()];
        arrives(is_there).await;
        requests.extend([ask(), ask()]);
        f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
        in_time(reload(&state)).await;
        go.send(()).unwrap();
        for request in requests {
            let got = in_time(request)
                .await
                .unwrap()
                .expect("the tenant has routes");
            assert!(crate::tenancy::in_force(&state, &got), "fails: {fails}");
        }
        assert_eq!(super::super::builds(&state), 2, "fails: {fails}");
    }
}

/// Builds that a change overtakes each time do not go on for ever: after three the request is
/// answered with no state, and the next one builds at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_does_not_build_for_ever() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let weak = Arc::downgrade(&state);
    set_hook(&state, move |at| {
        if at == "keep:alpha" {
            // The tenant's entry anew, as after a change of its files.
            let state = weak.upgrade().unwrap();
            let mut others = (*state.tenants().others()).clone();
            let entry = others.entries.get_mut("alpha").unwrap();
            entry.spec = entry.spec.as_deref().cloned().map(Arc::new);
            let put = |c: &crate::in_force::Changing<'_>| {
                state.tenants().replace_others(c, others);
            };
            state.leadership.change_memory(put).unwrap();
        }
    });
    let got = in_time(super::super::super::resolve(&state, &id("alpha"))).await;
    assert!(got.is_none());
    assert_eq!(super::super::builds(&state), 3);
    *state.tenants().taken_out_hook.lock().unwrap() = None;
    let _alpha = tenant(&state, "alpha").await;
    assert_eq!(super::super::builds(&state), 4);
}

/// Changes of `beta` leave the state of `alpha` in its place, with the sessions of its proxy.
#[tokio::test]
async fn a_tenant_that_did_not_change_keeps_its_state_and_its_sessions() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let _beta = tenant(&state, "beta").await;
    let (a, _) = mint_root(&state, &alpha);
    let session = opened(&app, "/t/alpha/mcp/github", &a).await;
    f.edit_tenant("beta", |t| format!("display_name = \"Beta\"\n{t}"));
    reload(&state).await;
    let _beta = tenant(&state, "beta").await;
    hold_keys(&state, "beta").await;
    f.edit_tenant("beta", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        Some(&session),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// The look that follows one change can come after the next change and the build that follows that
/// one: it goes by what is in force when it looks, and leaves the new state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_look_that_comes_late_leaves_the_state_of_a_later_change() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let _alpha = tenant(&state, "alpha").await;
    let (held, is_there, go) = hold("sweep");
    set_hook(&state, held);
    // As the look after a guard reload, which holds none of the locks that a tenants reload takes.
    let first = {
        let state = Arc::clone(&state);
        tokio::task::spawn_blocking(move || crate::tenancy::drop_out_of_force(&state))
    };
    arrives(is_there).await;
    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    in_time(reload(&state)).await;
    let new = tenant(&state, "alpha").await;
    go.send(()).unwrap();
    in_time(first).await.unwrap();
    assert!(Arc::ptr_eq(&new, &tenant(&state, "alpha").await));
}

/// A state that takes long to drop holds up nothing: the reload that took it out ends, another
/// tenant is changed and built, and the lock of every change is free, all while the drop goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_drop_holds_up_no_change_and_no_request() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let alpha = Seen::of(&state, "alpha").await;
    let (held, is_there, go) = hold("drop");
    set_hook(&state, held);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    in_time(reload(&state)).await;
    arrives(is_there).await;
    assert!(state.shares_lock.try_lock().is_ok());
    assert!(!state.tenants().keyring_locked());
    in_time(tenant(&state, "beta")).await;
    f.edit_tenant("beta", |t| format!("display_name = \"Beta\"\n{t}"));
    in_time(reload(&state)).await;
    in_time(tenant(&state, "beta")).await;
    assert!(!alpha.is_gone(), "the drop is held");
    go.send(()).unwrap();
    alpha.goes("the drop").await;
}

/// Nor does the drop of a build that is not kept, or of what a build replaces: the request is
/// answered while it goes on.
#[tokio::test]
async fn the_drop_of_a_build_that_is_not_kept_is_not_on_an_async_thread() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let weak = Arc::downgrade(&state);
    let (held, is_there, go) = hold("drop");
    set_hook(&state, move |at| {
        if at == "keep:alpha" {
            let state = weak.upgrade().unwrap();
            let mut others = (*state.tenants().others()).clone();
            others.entries.remove("alpha");
            let put = |c: &crate::in_force::Changing<'_>| {
                state.tenants().replace_others(c, others);
            };
            state.leadership.change_memory(put).unwrap();
        }
        held(at);
    });
    // One async thread: a drop on it would be held with everything else.
    let got = in_time(super::super::super::resolve(&state, &id("alpha"))).await;
    assert!(got.is_none());
    arrives(is_there).await;
    in_time(tenant(&state, "beta")).await;
    go.send(()).unwrap();
}

/// The files that the notifiers are read from may hang; the state does not wait for that.
#[tokio::test]
async fn a_state_goes_before_the_workers_are_looked_at() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let alpha = Seen::of(&state, "alpha").await;
    let gone_first = state
        .blocking(move |s| {
            let mut others = (*s.tenants().others()).clone();
            others.entries.remove("alpha");
            let put = |c: &crate::in_force::Changing<'_>| {
                s.tenants().replace_others(c, others);
            };
            s.leadership.change_memory(put).unwrap();
            let (say, said) = mpsc::channel();
            crate::tenancy::workers::WHILE_BUILDING.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !alpha.is_gone() && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    say.send(alpha.is_gone()).unwrap();
                }));
            });
            crate::tenancy::forget_unserved(s);
            said.recv().unwrap()
        })
        .await;
    assert!(gone_first);
}

/// A tenant that is disabled and served again finds the build that began before, and waits for it:
/// two builds of one tenant never run at once. A lock that nothing uses goes with its tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_served_again_is_not_built_beside_the_build_from_before() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let (held, is_there, go) = hold("alpha");
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(held));
    let ask = || {
        let state = Arc::clone(&state);
        tokio::spawn(async move { super::super::super::resolve(&state, &id("alpha")).await })
    };
    let first = ask();
    arrives(is_there).await;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    in_time(reload(&state)).await;
    f.edit_tenant("alpha", |t| t.replace("enabled = false\n", ""));
    in_time(reload(&state)).await;
    let second = ask();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(super::super::builds(&state), 1, "beside the first");
    go.send(()).unwrap();
    for request in [first, second] {
        let got = in_time(request).await.unwrap().expect("alpha has routes");
        assert!(crate::tenancy::in_force(&state, &got));
    }
    assert_eq!(super::super::builds(&state), 2);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    in_time(reload(&state)).await;
    assert_eq!(state.tenants().built_names(), Vec::<String>::new());
}

/// What a tenant holds after an undo that failed outlives its state: a tenant that is disabled and
/// served again still refuses the lease.
#[tokio::test]
async fn the_holds_of_a_tenant_outlive_its_disable() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let (alpha, lease) = {
        let alpha = tenant(&state, "alpha").await;
        let (_, lease) = mint_root(&state, &alpha);
        let now = state.now();
        let held_until = now + time::Duration::hours(1);
        alpha
            .pipeline
            .quarantine()
            .hold_unrevoked(&lease, held_until, now);
        (Seen::of(&state, "alpha").await, lease)
    };
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    alpha.goes("the disable").await;
    f.edit_tenant("alpha", |t| t.replace("enabled = false\n", ""));
    reload(&state).await;
    let again = tenant(&state, "alpha").await;
    assert!(again.pipeline.quarantine().lease_held(&lease, state.now()));
}

/// A stream that is open when its tenant is disabled ends at its re-check, and with it goes what
/// it held of the state: the upstream's credential, the keys and the policies.
#[tokio::test]
async fn an_open_stream_ends_and_then_the_state_is_gone() {
    let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.stream_recheck_seconds = 1;
    with_credential(&f, "alpha");
    let (app, state) = f.server();
    let (alpha, token) = {
        let alpha = tenant(&state, "alpha").await;
        (Seen::of(&state, "alpha").await, mint_root(&state, &alpha).0)
    };
    let session = opened(&app, "/t/alpha/mcp/github", &token).await;
    let open = listen(&app, &token, &session).await;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    until("the state", || alpha.state.strong_count() == 0).await;
    assert!(alpha.pipeline.strong_count() > 0, "the stream is open");
    let ended = read_to_end(open).await;
    assert!(ended.contains("tenant_changed"), "{ended}");
    alpha.goes("the end of the stream").await;
}

/// A stream whose client keeps it and reads nothing holds that no longer than a while: the proxy
/// checks it itself once the client is half a re-check late, and closes it, and the client that
/// reads on gets an error. One of a tenant that did not change stays.
#[tokio::test]
async fn a_stream_that_nobody_reads_is_closed() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_listen_stream(true)
        .with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.stream_recheck_seconds = 3;
    let (app, state) = f.server();
    let mut streams = Vec::new();
    let opened_at = tokio::time::Instant::now();
    for name in ["alpha", "beta"] {
        let seen = Seen::of(&state, name).await;
        let token = mint_root(&state, &*tenant(&state, name).await).0;
        let path = format!("/t/{name}/mcp/github");
        let session = opened(&app, &path, &token).await;
        let request = Request::builder()
            .uri(&path)
            .header("accept", "text/event-stream")
            .header("authorization", bearer(&token))
            .header("mcp-session-id", session)
            .body(Body::empty())
            .unwrap();
        let answer = app.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        streams.push((seen, answer.into_body().into_data_stream()));
    }
    let (beta, mut of_beta) = streams.pop().unwrap();
    let (alpha, mut of_alpha) = streams.pop().unwrap();
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    let changed = tokio::time::Instant::now();
    alpha.goes("the close of the stream").await;
    assert!(opened_at.elapsed() >= Duration::from_millis(4_500));
    // The close that needs no check comes later still.
    let without = Duration::from_secs(3) + crate::tenancy::taken_out::UNREAD_MARGIN;
    assert!(changed.elapsed() < without);
    // The server ended it, not its client.
    let shown = state.metrics.render();
    for (cause, n) in [("recheck_unavailable", 1), ("client_disconnect", 0)] {
        let line = format!("attenuo_proxy_streams_ended_total{{cause=\"{cause}\"}} {n}\n");
        assert!(shown.contains(&line), "{line}");
    }
    let last = in_time(of_alpha.next()).await.expect("an error first");
    let last = last.expect_err("it says that it was cut").to_string();
    assert!(last.contains("tenant_changed"), "{last}");
    assert!(in_time(of_alpha.next()).await.is_none());
    assert!(!beta.is_gone());
    let first = in_time(of_beta.next())
        .await
        .expect("beta's stream")
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("notifications/message"));
}

/// `body` as the answer of alpha's proxy that is bound to `out`.
fn bound(
    out: tokio::sync::watch::Receiver<bool>,
    after: Duration,
    body: Body,
) -> axum::body::BodyDataStream {
    let answer = axum::response::Response::new(body);
    crate::tenancy::taken_out::bound(&id("alpha"), out, after, answer)
        .into_body()
        .into_data_stream()
}

/// A client that waits for the next part of a stream when it is closed is told so.
#[tokio::test]
async fn the_close_of_a_stream_wakes_who_waits_for_it() {
    let (out, is_out) = tokio::sync::watch::channel(false);
    let silent = futures_util::stream::pending::<Result<axum::body::Bytes, axum::Error>>();
    let mut body = bound(is_out, Duration::from_millis(50), Body::from_stream(silent));
    let waits = tokio::spawn(async move { body.next().await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waits.is_finished(), "it is in force");
    out.send_replace(true);
    assert!(in_time(waits).await.unwrap().unwrap().is_err());
}

/// The log says of which tenant a stream was closed, and nothing of one that its client dropped
/// before.
#[tokio::test]
async fn the_log_names_the_tenant_of_a_closed_stream() {
    let logged = super::proxy_tests::Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let (out, is_out) = tokio::sync::watch::channel(false);
    let stream = |name: &str| {
        let silent = futures_util::stream::pending::<Result<axum::body::Bytes, axum::Error>>();
        let answer = axum::response::Response::new(Body::from_stream(silent));
        let after = Duration::from_millis(50);
        crate::tenancy::taken_out::bound(&id(name), is_out.clone(), after, answer)
            .into_body()
            .into_data_stream()
    };
    drop(stream("alpha"));
    let mut of_beta = stream("beta");
    out.send_replace(true);
    assert!(in_time(of_beta.next()).await.unwrap().is_err());
    let lines = logged.lines("was not read to its end: closed");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(" INFO ") && lines[0].contains("tenant=beta"),
        "{lines:?}"
    );
}

/// The watch over a stream ends with it, so a long life of a state does not gather them.
#[tokio::test]
async fn a_stream_that_ended_is_not_watched_any_more() {
    let (out, is_out) = tokio::sync::watch::channel(false);
    let silent = futures_util::stream::pending::<Result<axum::body::Bytes, axum::Error>>();
    let body = bound(is_out, Duration::from_millis(50), Body::from_stream(silent));
    assert_eq!(out.receiver_count(), 1);
    drop(body);
    until("the end of the watch", || out.receiver_count() == 0).await;
}

/// An answer that is whole in memory goes out as it is: its length is known, and nothing watches
/// it.
#[tokio::test]
async fn an_answer_that_is_whole_in_memory_is_left_as_it_is() {
    use axum::body::HttpBody as _;
    let (out, is_out) = tokio::sync::watch::channel(false);
    let answer = axum::response::Response::new(Body::from("whole"));
    let after = Duration::from_millis(50);
    let answer = crate::tenancy::taken_out::bound(&id("alpha"), is_out, after, answer);
    assert_eq!(answer.body().size_hint().exact(), Some(5));
    assert_eq!(out.receiver_count(), 0);
}

/// What the next look at a stream gives, `None` when it waits.
fn now_of(body: &mut axum::body::BodyDataStream) -> Option<Option<Result<Bytes, axum::Error>>> {
    futures_util::FutureExt::now_or_never(body.next())
}

/// The time counts from the change and not from the start of the stream, so a stream that has been
/// open for long has its re-check first. One that a request opens on a state that is out of force
/// already, or gone, has the same time.
#[tokio::test(start_paused = true)]
async fn the_time_of_an_unread_stream_counts_from_the_change() {
    let after = Duration::from_secs(10);
    for before in [true, false] {
        let (out, is_out) = tokio::sync::watch::channel(!before);
        let silent = futures_util::stream::pending::<Result<Bytes, axum::Error>>();
        let mut body = bound(is_out, after, Body::from_stream(silent));
        if before {
            tokio::time::sleep(Duration::from_secs(100)).await;
            assert!(now_of(&mut body).is_none(), "it is in force");
            out.send_replace(true);
        }
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(now_of(&mut body).is_none(), "open before: {before}");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let last = now_of(&mut body).expect("it is closed").expect("an error");
        assert!(last.is_err(), "open before: {before}");
    }
}

/// Of two that waited for a stream, one after the other, the last is the one that is told.
#[tokio::test(start_paused = true)]
async fn the_reader_that_came_last_is_woken() {
    #[derive(Default)]
    struct Told(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Told {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (out, is_out) = tokio::sync::watch::channel(false);
    let silent = futures_util::stream::pending::<Result<Bytes, axum::Error>>();
    let mut body = bound(is_out, Duration::from_secs(1), Body::from_stream(silent));
    let readers = [Arc::new(Told::default()), Arc::new(Told::default())];
    for reader in &readers {
        let waker = std::task::Waker::from(Arc::clone(reader));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(body.poll_next_unpin(&mut cx).is_pending());
    }
    out.send_replace(true);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(readers.map(|r| r.0.load(Ordering::SeqCst)), [0, 1]);
}

/// A stream that ended is over: what it held is dropped, it is not asked again, and a change that
/// comes later adds no error.
#[tokio::test(start_paused = true)]
async fn a_stream_that_ended_stays_ended() {
    let (out, is_out) = tokio::sync::watch::channel(false);
    let held = Arc::new(());
    let mut parts = vec![Bytes::from_static(b"one")];
    let inner = futures_util::stream::poll_fn({
        let held = Arc::clone(&held);
        let mut ended = false;
        move |_| {
            let _ = &held;
            assert!(!ended, "asked again after its end");
            let part = parts.pop();
            ended = part.is_none();
            std::task::Poll::Ready(part.map(Ok::<_, axum::Error>))
        }
    });
    let mut body = bound(is_out, Duration::from_secs(1), Body::from_stream(inner));
    assert_eq!(body.next().await.unwrap().unwrap(), "one");
    assert!(body.next().await.is_none());
    assert_eq!(Arc::strong_count(&held), 1, "it is dropped at its end");
    out.send_replace(true);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(body.next().await.is_none());
}

/// What a closed stream held may be large, so it is not dropped on an async thread.
#[tokio::test]
async fn what_a_closed_stream_held_is_dropped_apart() {
    struct Held(mpsc::Sender<std::thread::ThreadId>);
    impl Drop for Held {
        fn drop(&mut self) {
            let _ = self.0.send(std::thread::current().id());
        }
    }
    let (say, said) = mpsc::channel();
    let held = Held(say);
    let (_out, is_out) = tokio::sync::watch::channel(true);
    let silent = futures_util::stream::poll_fn(move |_| {
        let _ = &held;
        std::task::Poll::<Option<Result<Bytes, axum::Error>>>::Pending
    });
    let body = bound(is_out, Duration::from_millis(10), Body::from_stream(silent));
    // The one async thread is this one.
    let wait = move || said.recv_timeout(Duration::from_secs(20));
    let dropped_on = tokio::task::spawn_blocking(wait).await.unwrap();
    assert_ne!(dropped_on.expect("closed"), std::thread::current().id());
    drop(body);
}

/// A build that fails after its tenant was disabled keeps nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_fails_after_a_disable_keeps_nothing() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(|at: &str| {
        assert_ne!(at, "checked:alpha", "a build that fails");
    }));
    let (held, is_there, go) = hold("keep:alpha");
    set_hook(&state, held);
    let request = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { super::super::super::resolve(&state, &id("alpha")).await })
    };
    arrives(is_there).await;
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    in_time(reload(&state)).await;
    go.send(()).unwrap();
    assert!(in_time(request).await.unwrap().is_none());
    assert_eq!(state.tenants().built_names(), Vec::<String>::new());
}

/// A request can build its tenant anew after a change and before the look that follows it. The
/// state that this build replaces is let go like every other one: its streams are told, and it is
/// dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_that_a_build_replaces_before_the_look_goes_too() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let old = Seen::of(&state, "alpha").await;
    let out = old.state.upgrade().unwrap().when_taken_out();
    let (held, is_there, go) = hold("sweep");
    set_hook(&state, held);
    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    let reloading = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { reload(&state).await })
    };
    arrives(is_there).await;
    let new = in_time(tenant(&state, "alpha")).await;
    // The look is still held.
    assert!(*out.borrow());
    old.goes("the new build").await;
    go.send(()).unwrap();
    in_time(reloading).await.unwrap();
    assert!(Arc::ptr_eq(&new, &tenant(&state, "alpha").await));
}

/// A request that waited for a build of its tenant and finds the tenant disabled then leaves no
/// build lock behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_waited_for_a_build_leaves_no_lock_of_a_disabled_tenant() {
    let f = fixture_at("http://127.0.0.1:1/mcp");
    let (_app, state) = f.server();
    let (held, is_there, go) = hold("alpha");
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(held));
    let ask = || {
        let state = Arc::clone(&state);
        tokio::spawn(async move { super::super::super::resolve(&state, &id("alpha")).await })
    };
    let first = ask();
    arrives(is_there).await;
    let lock = state.tenants().build_lock("alpha");
    let before = Arc::strong_count(&lock);
    let second = ask();
    until("the second request waits", || {
        Arc::strong_count(&lock) > before
    })
    .await;
    drop(lock);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    in_time(reload(&state)).await;
    go.send(()).unwrap();
    for request in [first, second] {
        assert!(in_time(request).await.unwrap().is_none());
    }
    assert_eq!(state.tenants().built_names(), Vec::<String>::new());
}
