//! What the cluster report says a load would refuse is what a load refuses. That it reaches
//! `files.unsettled` and the value that accepts the files is in `cluster_tests.rs`.

use std::sync::atomic::Ordering;

use super::*;
use crate::tenancy::guard::guard_tests::{
    admin_token, sha256_hex, Fixture, GUARD, GUARD_NAMES_ACTION,
};
use crate::tenancy::platform::platform_tests::logged;

/// The tenants the next report names, of the files as they are now.
fn named(state: &AppState) -> Vec<String> {
    let tenancy = state.tenancy().unwrap();
    tenancy.report_checks.forget_the_last();
    named_by_the_next(state)
}

fn named_by_the_next(state: &AppState) -> Vec<String> {
    let tenancy = state.tenancy().unwrap();
    let found = tenancy.files_states().unwrap();
    let changed = changed(&found, &state.tenants().others());
    refused(state, tenancy, &changed).into_iter().collect()
}

/// The tenants a server that starts on the same files refuses.
fn refused_by_a_start(f: &Fixture) -> Vec<String> {
    let (_, state) = f.server();
    let others = state.tenants().others();
    let refused = others
        .entries
        .iter()
        .filter(|(_, e)| e.last_error.is_some());
    refused.map(|(name, _)| name.clone()).collect()
}

fn builds(state: &AppState) -> usize {
    let checks = &state.tenancy().unwrap().policy_checks;
    checks.builds.load(Ordering::Relaxed)
}

/// As when [`KEPT`] is over.
fn forget_refusals(state: &AppState) {
    let checks = &state.tenancy().unwrap().report_checks;
    checks.forget_the_last();
    for kept in checks.kept().values_mut() {
        kept.until = Instant::now();
    }
}

fn edit(path: &std::path::Path, by: impl FnOnce(&str) -> String) {
    let text = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, by(&text)).unwrap();
}

/// Each kind of refusal of a changed tenant, one at a time: by the part that reads the files, by
/// the checks of the sections, by the policies, by the guard on disk, and by the tokens. Files
/// that a load takes are not named, and neither are those in force, which the last one is again.
#[tokio::test]
async fn a_tenant_is_named_when_a_start_refuses_its_files() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    assert!(named(&state).is_empty());
    let found = state.tenancy().unwrap().files_states().unwrap();
    assert!(changed(&found, &state.tenants().others()).is_empty());
    let files = [f.tenant_file("alpha"), f.policy_file("alpha")];
    let before = files.clone().map(|p| std::fs::read_to_string(p).unwrap());
    let operator = |token: &str| {
        let token = sha256_hex(token);
        format!("[[operators]]\nname = \"ops\"\ntoken_sha256 = \"{token}\"\nrole = \"admin\"\n")
    };
    let add = |more: &str| format!("{}{more}", before[0]);
    let cases = [
        (
            "a name",
            0,
            format!("display_name = \"A\"\n{}", before[0]),
            false,
        ),
        (
            "another policy",
            1,
            format!("{}// more\n", before[1]),
            false,
        ),
        ("its own operator", 0, add(&operator("its own")), false),
        (
            "no name",
            0,
            format!("display_name = \"\"\n{}", before[0]),
            true,
        ),
        (
            "a limit above the platform's",
            0,
            add("[limits]\nmax_sessions = 1000000\n"),
            true,
        ),
        (
            "a URL",
            0,
            before[0].replace("mcp.example.com", "127.0.0.1"),
            true,
        ),
        ("a secret", 0, add("[[peps]]\nid = \"p\"\n"), true),
        ("no policy", 1, "no policy".to_owned(), true),
        (
            "the platform's token",
            0,
            add(&operator(&admin_token())),
            true,
        ),
    ];
    for (what, file, text, is_refused) in cases {
        for (path, text) in files.iter().zip(&before) {
            std::fs::write(path, text).unwrap();
        }
        assert!(named(&state).is_empty(), "{what}: the files in force");
        std::fs::write(&files[file], text).unwrap();
        let want: &[&str] = if is_refused { &["alpha"] } else { &[] };
        assert_eq!(named(&state), want, "{what}");
        assert_eq!(named(&state), want, "{what}: again");
        assert_eq!(refused_by_a_start(&f), want, "{what}: a start");
    }
    // A tenant with nothing in memory, and one whose files cannot be read at all: the report
    // says that one itself.
    f.add_tenant("gamma");
    std::fs::write(&files[0], &before[0]).unwrap();
    assert!(named(&state).is_empty());
    std::fs::write(f.policy_file("gamma"), "no policy").unwrap();
    assert_eq!(named(&state), ["gamma"]);
    std::fs::remove_file(f.policy_file("gamma")).unwrap();
    assert!(named(&state).is_empty());
    assert_eq!(refused_by_a_start(&f), ["gamma"]);
}

/// With one node on SQLite no other takes over: its report checks nothing.
#[tokio::test]
async fn a_server_without_a_cluster_checks_nothing() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    std::fs::write(f.policy_file("alpha"), "no policy").unwrap();
    let read = crate::cluster_status::on_disk(&state).await.unwrap();
    assert!(read.unsettled.is_empty());
    assert!(state.tenancy().unwrap().report_checks.kept().is_empty());
    assert_eq!(named(&state), ["alpha"]);
}

/// The guard counts as it is on disk, and the answer is not kept for another one. One that
/// cannot be read or does not parse leaves it unknown.
#[tokio::test]
async fn the_files_are_checked_with_the_guard_on_disk() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    // beta's catalog does not declare the action that the other guard names.
    for name in ["alpha", "beta"] {
        edit(&f.policy_file(name), |text| format!("{text}// changed\n"));
    }
    assert!(named(&state).is_empty());
    std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap();
    assert_eq!(named(&state), ["beta"]);
    assert_eq!(refused_by_a_start(&f), ["beta"]);
    std::fs::write(f.guard_file(), "no guard").unwrap();
    assert_eq!(named(&state), ["alpha", "beta"]);
    std::fs::remove_file(f.guard_file()).unwrap();
    assert_eq!(named(&state), ["alpha", "beta"]);
    // A pass that ends at the guard is one too, so a long one has a pause after it.
    std::fs::write(f.guard_file(), "no guard").unwrap();
    assert_eq!(named(&state), ["alpha", "beta"]);
    last_took(&state, QUICK);
    std::fs::write(f.guard_file(), GUARD).unwrap();
    assert_eq!(named_by_the_next(&state), ["alpha", "beta"]);
    last_is_over(&state);
    assert!(named_by_the_next(&state).is_empty());
}

/// Policies are built once for each change, also those that do not build, and nothing of it is
/// logged. The platform's credentials count as they are in force at the report.
#[tokio::test]
async fn policies_are_built_once_for_each_change_and_quietly() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let at_start = builds(&state);
    let theirs = sha256_hex("theirs");
    let operator =
        format!("[[operators]]\nname = \"ops\"\ntoken_sha256 = \"{theirs}\"\nrole = \"admin\"\n");
    edit(&f.tenant_file("alpha"), |text| format!("{text}{operator}"));
    edit(&f.policy_file("alpha"), |text| {
        format!("{text}// changed\n")
    });
    std::fs::write(f.policy_file("beta"), "permit (principal, action);").unwrap();
    for _ in 0..3 {
        let (found, lines) = logged(|| named(&state));
        assert_eq!(found, ["beta"]);
        assert_eq!(lines, "");
        assert_eq!(builds(&state), at_start + 2);
    }
    let platform = state.admin_credentials.snapshot();
    let text = format!("[[admin.operators]]\n{operator}scope = \"platform\"\n");
    let text = text.replace("[[operators]]\n", "");
    let operators = crate::operators::operators_from_toml(&text).unwrap();
    let with = platform.with_operators(&operators).unwrap();
    let changing = crate::cluster::Changing::for_tests();
    state.admin_credentials.swap(Arc::new(with), &changing);
    assert_eq!(named(&state), ["alpha", "beta"]);
    assert_eq!(builds(&state), at_start + 2);
    state.admin_credentials.swap(platform, &changing);
    forget_refusals(&state);
    assert_eq!(named(&state), ["beta"]);
    assert_eq!(builds(&state), at_start + 3);
}

/// What no digest shows: the mode of a secret file. One that others may read refuses the tenant
/// at once, and a repair counts once the refusal is not kept any more.
#[cfg(unix)]
#[tokio::test]
async fn the_mode_of_a_secret_file_counts() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let secret = f.tenant_file("alpha").with_file_name("secret");
    std::fs::write(&secret, "0123456789".repeat(4)).unwrap();
    let mode = |mode| {
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o600);
    edit(&f.tenant_file("alpha"), |text| {
        text.replace(
            "[approvals]\n",
            "[approvals.notify]\nurl = \"https://mcp.example.com/hook\"\n\
             secret_path = \"secret\"\n[approvals]\n",
        )
    });
    assert!(named(&state).is_empty());
    assert!(refused_by_a_start(&f).is_empty());
    mode(0o644);
    assert_eq!(named(&state), ["alpha"]);
    assert_eq!(refused_by_a_start(&f), ["alpha"]);
    mode(0o600);
    assert_eq!(named(&state), ["alpha"]);
    let checks = &state.tenancy().unwrap().report_checks;
    let left = checks.kept()["alpha"].until - Instant::now();
    assert!(left <= KEPT, "{left:?}");
    forget_refusals(&state);
    assert!(named(&state).is_empty());
}

/// Files that are not those the report read: not known, and looked at again.
#[tokio::test]
async fn files_that_changed_meanwhile_are_not_known() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let tenancy = state.tenancy().unwrap();
    let held = state.tenants().others();
    edit(&f.policy_file("alpha"), |text| format!("{text}// one\n"));
    let one = changed(&tenancy.files_states().unwrap(), &held);
    edit(&f.policy_file("alpha"), |text| format!("{text}// two\n"));
    let all = BTreeSet::from(["alpha".to_owned()]);
    assert_eq!(refused(&state, tenancy, &one), all);
    let kept = || -> Vec<String> { tenancy.report_checks.kept().keys().cloned().collect() };
    assert!(kept().is_empty());
    assert!(named(&state).is_empty());
    // A refusal is of the files it was given for, and goes when they are not there any more.
    for name in ["alpha", "beta"] {
        std::fs::write(f.policy_file(name), "no policy").unwrap();
    }
    assert_eq!(named(&state), ["alpha", "beta"]);
    assert_eq!(kept(), ["alpha", "beta"]);
    std::fs::remove_dir_all(f.tenant_file("alpha").parent().unwrap()).unwrap();
    assert_eq!(named(&state), ["beta"]);
    assert_eq!(kept(), ["beta"]);
    edit(&f.policy_file("beta"), |_| {
        "permit (principal, action, resource);".into()
    });
    assert!(named(&state).is_empty());
    assert!(kept().is_empty());
}

/// As if the last pass had taken `took` and ended now.
fn last_took(state: &AppState, took: Duration) {
    let mut last = state.tenancy().unwrap().report_checks.last.lock().unwrap();
    let last = last.as_mut().unwrap();
    *last = Pass::new(
        &last.changed,
        last.guard.clone(),
        last.refused.clone(),
        took,
    );
    // The test does not depend on how fast this machine is.
    last.until += Duration::from_secs(600);
}

/// As when what the last pass found does not count any more.
fn last_is_over(state: &AppState) {
    let mut last = state.tenancy().unwrap().report_checks.last.lock().unwrap();
    last.as_mut().unwrap().until = Instant::now();
}

/// The passes take a fifth of a core, as long as the pause is not the longest one.
#[test]
fn a_pause_grows_with_the_pass_before_it() {
    let ms = Duration::from_millis;
    assert_eq!(serves_for(ms(0)), ms(0));
    assert_eq!(serves_for(ms(999)), ms(999));
    assert_eq!(serves_for(ms(1_000)), ms(4_000));
    assert_eq!(serves_for(ms(20_000)), ms(80_000));
    assert_eq!(serves_for(ms(75_000)), ms(300_000));
    assert_eq!(serves_for(ms(75_001)), ms(300_000));
    assert_eq!(serves_for(Duration::MAX), ms(300_000));
}

/// One pass runs at a time, and what it found serves those that waited.
#[tokio::test]
async fn a_long_pass_serves_the_reports_that_waited() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let checks = &state.tenancy().unwrap().policy_checks;
    let waiting = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let all_wait = Arc::clone(&waiting);
    checks.on_build.set(move |_| {
        while all_wait.load(Ordering::SeqCst) < 3 {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(QUICK);
    });
    edit(&f.policy_file("alpha"), |text| {
        format!("{text}// changed\n")
    });
    let before = builds(&state);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                waiting.fetch_add(1, Ordering::SeqCst);
                assert!(named_by_the_next(&state).is_empty());
                checks.keep_only(|_| false);
            });
        }
    });
    assert_eq!(builds(&state), before + 1);
    let last = state.tenancy().unwrap().report_checks.last.lock().unwrap();
    let last = last.as_ref().unwrap();
    assert!(!last.quick);
    let left = last.until - Instant::now();
    assert!(left <= LONGEST_PAUSE && left > Duration::ZERO, "{left:?}");
}

/// After a quick pass what it found counts for the same files and guard, and others start the
/// next pass.
#[tokio::test]
async fn a_quick_pass_is_followed_by_the_next_one_when_files_change() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let checks = &state.tenancy().unwrap().policy_checks;
    edit(&f.policy_file("alpha"), |text| {
        format!("{text}// changed\n")
    });
    assert!(named(&state).is_empty());
    let quick = || last_took(&state, QUICK - Duration::from_millis(1));
    quick();
    checks.keep_only(|_| false);
    let before = builds(&state);
    assert!(named_by_the_next(&state).is_empty());
    assert_eq!(builds(&state), before);
    std::fs::write(f.guard_file(), format!("{GUARD}// more\n")).unwrap();
    assert!(named_by_the_next(&state).is_empty());
    assert_eq!(builds(&state), before + 1, "another guard");
    quick();
    std::fs::write(f.policy_file("beta"), "no policy").unwrap();
    assert_eq!(named_by_the_next(&state), ["beta"], "other files");
    quick();
    assert_eq!(named_by_the_next(&state), ["beta"]);
    checks.keep_only(|_| false);
    let before = builds(&state);
    last_is_over(&state);
    assert_eq!(named_by_the_next(&state), ["beta"]);
    assert_eq!(builds(&state), before + 1, "its time is over");
}

/// After a long pass no other starts until the pause is over. Until then a tenant with other
/// files than those it checked is not known, and so is every tenant with another guard. What it
/// found of the others counts.
#[tokio::test]
async fn files_that_change_again_start_no_pass_in_the_pause() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let change = |name: &str| edit(&f.policy_file(name), |text| format!("{text}// changed\n"));
    change("alpha");
    change("beta");
    assert!(named(&state).is_empty());
    last_took(&state, QUICK);
    let before = builds(&state);
    assert!(named_by_the_next(&state).is_empty());
    for _ in 0..3 {
        change("alpha");
        assert_eq!(named_by_the_next(&state), ["alpha"]);
    }
    std::fs::write(f.guard_file(), format!("{GUARD}// more\n")).unwrap();
    assert_eq!(named_by_the_next(&state), ["alpha", "beta"], "its guard");
    std::fs::write(f.guard_file(), GUARD).unwrap();
    assert_eq!(named_by_the_next(&state), ["alpha"]);
    assert_eq!(builds(&state), before);
    last_is_over(&state);
    assert!(named_by_the_next(&state).is_empty());
    assert_eq!(builds(&state), before + 1, "alpha's last change alone");
    // One it refused stays named, also beside another change.
    std::fs::write(f.policy_file("beta"), "no policy").unwrap();
    assert_eq!(named(&state), ["beta"]);
    last_took(&state, QUICK);
    assert_eq!(named_by_the_next(&state), ["beta"]);
    change("alpha");
    assert_eq!(named_by_the_next(&state), ["alpha", "beta"]);
}

/// A check that panics names its tenant, as a load refuses it, and the others are checked.
#[tokio::test]
async fn a_check_that_panics_names_its_tenant() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    for name in ["alpha", "beta"] {
        edit(&f.policy_file(name), |text| format!("{text}// changed\n"));
    }
    let checks = &state.tenancy().unwrap().policy_checks;
    checks
        .on_build
        .set(|name| assert_ne!(name, "alpha", "in a build"));
    assert_eq!(named(&state), ["alpha"]);
}

/// A new directory that leaves the default shares no place is named, as a tenants reload
/// refuses it; those counted before are not.
#[tokio::test]
async fn a_directory_that_does_not_fit_is_named() {
    let mut f = Fixture::new(None);
    f.config.proxy.max_sessions = 10;
    let tenancy = f.config.tenancy.as_mut().unwrap();
    for (name, n) in [("alpha", 4), ("beta", 4)] {
        let share = crate::config::TenantOverride {
            max_sessions: Some(n),
            ..Default::default()
        };
        tenancy.overrides.insert(name.into(), share);
    }
    let (_, state) = f.server();
    let tenancy = state.tenancy().unwrap();
    let held = state.tenants().others();
    let of = |names: &[&str], retired: &[&str]| -> Vec<String> {
        let found = names.iter().map(|&n| (n.to_owned(), Err(String::new())));
        let retired = retired.iter().map(|&n| n.to_owned()).collect();
        let unfit = unfit(&found.collect(), &retired, &held, tenancy);
        unfit.into_iter().collect()
    };
    assert!(of(&["alpha", "beta"], &[]).is_empty());
    assert!(of(&["alpha", "beta", "gamma"], &[]).is_empty());
    assert_eq!(of(&["alpha", "beta", "delta", "gamma"], &[]), ["gamma"]);
    // The directory of a retired name takes its place.
    assert_eq!(of(&["alpha", "beta", "gamma"], &["delta"]), ["gamma"]);
}
