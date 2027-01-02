use super::*;

/// What is known of a user is one for all who work on the user's connections, and it goes with the
/// last of them. The same user of another tenant and another user have their own.
#[test]
fn what_is_known_is_of_one_user_of_one_tenant() {
    let deletes = Deletes::default();
    let user = |issuer, key| ConnectionUser::new(issuer, key).unwrap();
    let alice = user("https://idp.example", "alice");
    let of = deletes.of("alpha", &alice);
    assert!(of.went("a"));
    assert!(!deletes.of("alpha", &alice).went("a"));
    assert!(deletes.of("beta", &alice).went("a"));
    let others = [
        user("https://idp.example", "bob"),
        user("https://other.example", "alice"),
    ];
    for other in others {
        assert!(deletes.of("alpha", &other).went("a"));
    }
    drop(of);
    assert!(deletes.of("alpha", &alice).went("a"));
}
