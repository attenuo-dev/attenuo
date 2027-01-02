//! Tests of [`super`].

use serde_json::json;

use super::*;

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

fn kept() -> Kept {
    Kept {
        settings: "ab".repeat(32),
        scopes: vec!["read:work".into(), "offline_access".into()],
        refresh_ends_at: Some(at(1_800_000_100)),
        ends_at: at(1_800_000_000),
        account: Some("Alice at Work".into()),
    }
}

fn token() -> Zeroizing<String> {
    Zeroizing::new("refresh+1".into())
}

/// What is kept comes back as it was, with and without what is optional, and the token is not in
/// what is kept beside it.
#[test]
fn what_is_kept_comes_back() {
    let bare = Kept {
        scopes: Vec::new(),
        refresh_ends_at: None,
        account: None,
        ..kept()
    };
    for kept in [kept(), bare] {
        let kind = CredentialKind::RefreshToken;
        let credential = kept.with_token(kind, token()).unwrap();
        assert_eq!(Kept::of(&credential), Some(kept));
        assert_eq!(credential.token(), "refresh+1");
        assert_eq!(credential.kind(), kind);
        let data = serde_json::to_string(credential.data()).unwrap();
        assert!(!data.contains("refresh+1"), "{data}");
    }
}

/// A login without what it takes to judge it, or with a value of another type, is not used.
#[test]
fn what_cannot_be_read_is_none() {
    let good = kept().with_token(CredentialKind::RefreshToken, token());
    let good = good.unwrap().data().clone();
    let with = |name: &str, value: Option<Value>| {
        let mut data = good.clone();
        match value {
            Some(value) => data.insert(name.into(), value),
            None => data.remove(name),
        };
        let credential = ConnectionCredential::new(CredentialKind::RefreshToken, token(), data);
        Kept::of(&credential.unwrap())
    };
    for name in [SETTINGS, SCOPES, ENDS_AT] {
        assert_eq!(with(name, None), None, "{name}");
    }
    for name in [SETTINGS, SCOPES, ENDS_AT, REFRESH_ENDS_AT, ACCOUNT] {
        assert_eq!(with(name, Some(json!({}))), None, "{name}");
        assert_eq!(with(name, Some(json!(null))), None, "{name}");
    }
    assert_eq!(with(SCOPES, Some(json!([1]))), None);
    assert_eq!(with(ENDS_AT, Some(json!(i64::MAX))), None);
    // A member that a later version adds does not make it unreadable.
    assert_eq!(with("later", Some(json!(1))), Some(kept()));
}

/// Scopes that would not fit are left out from the end. The token is stored all the same.
#[test]
fn too_many_scopes_do_not_lose_the_token() {
    let kept = Kept {
        // `"` takes two bytes in JSON.
        scopes: (0..3000).map(|n| format!("\"{n}")).collect(),
        ..kept()
    };
    let credential = kept.with_token(CredentialKind::RefreshToken, token());
    let credential = credential.unwrap();
    let back = Kept::of(&credential).unwrap();
    assert!(back.scopes.len() > 100 && kept.scopes.starts_with(&back.scopes));
    let text = serde_json::to_string(&back.scopes).unwrap();
    assert!(
        (4000..=MAX_SCOPES + 1).contains(&text.len()),
        "{}",
        text.len()
    );
    // The one that does not fit ends the list, also when a shorter one follows.
    let kept = Kept {
        scopes: vec!["a".into(), "b".repeat(5000), "c".into()],
        ..kept
    };
    let credential = kept.with_token(CredentialKind::RefreshToken, token());
    assert_eq!(Kept::of(&credential.unwrap()).unwrap().scopes, ["a"]);
}

/// The value in the file counts from the sign-in. Without one the stored day counts.
#[test]
fn the_end_by_age() {
    let (signed_in, day) = (at(1_800_000_000), 86_400);
    let stored = Some(at(1_800_000_500));
    let end = |days, stored| ends_at(signed_in, days, stored).unix_timestamp() - 1_800_000_000;
    assert_eq!(end(Some(3), stored), 3 * day);
    assert_eq!(end(Some(3), None), 3 * day);
    assert_eq!(end(None, stored), 500);
    assert_eq!(end(None, None), 180 * day);
    assert_eq!(end(Some(u32::MAX), None), end(Some(u32::MAX - 1), None));
}
