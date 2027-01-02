//! The wait for the callbacks that run.

use futures_util::FutureExt as _;

use super::*;

fn user(issuer: &str, key: &str) -> ConnectionUser {
    ConnectionUser::new(issuer, key).unwrap()
}

/// A wait is for the callbacks of its tenant and user, or for the sign-ins of its tenant, that ran
/// when it began.
#[test]
fn a_wait_is_for_what_runs_now() {
    let all = Callbacks::new();
    let (h, p) = ("https://h.example", "https://p.example");
    let alice = user(h, "alice");
    let others = [
        all.storing("alpha", &user(h, "bob")),
        all.storing("alpha", &user(p, "alice")),
        all.storing("beta", &alice),
        all.sign_in("beta"),
    ];
    assert!(all.sign_ins_end("alpha").now_or_never().is_some());
    assert!(all.stores_end("alpha", &alice).now_or_never().is_some());

    let one = all.storing("alpha", &alice);
    let two = all.storing("alpha", &alice);
    let mut wait = Box::pin(all.stores_end("alpha", &alice));
    assert!(wait.as_mut().now_or_never().is_none());
    assert!(all.sign_ins_end("alpha").now_or_never().is_some());
    let later = all.storing("alpha", &alice);
    drop(one);
    assert!(wait.as_mut().now_or_never().is_none());
    drop(two);
    assert!(wait.as_mut().now_or_never().is_some());
    drop(later);

    let sign_in = all.sign_in("alpha");
    let mut wait = Box::pin(all.sign_ins_end("alpha"));
    assert!(wait.as_mut().now_or_never().is_none());
    assert!(all.stores_end("alpha", &alice).now_or_never().is_some());
    let _later = all.sign_in("alpha");
    drop(sign_in);
    assert!(wait.as_mut().now_or_never().is_some());
    drop(others);
}
