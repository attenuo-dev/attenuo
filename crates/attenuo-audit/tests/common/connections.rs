//! Connections of users for the tests of SQLite and of Postgres: users and credentials, made at
//! run time, and rows of `user_connections` as SQL, with the values that the schemas of both
//! refuse.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_audit::value_seal::testing::{unavailable, Call, TestSealing};
use attenuo_audit::{
    AuditError, ConnectionCredential, ConnectionRef, ConnectionUser, CredentialKind,
    DeletedConnection, ListedConnection, NewConnectionId, PutError, UserConnectionsIn,
};
use attenuo_core::TenantId;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

/// The issuer that most tests take.
pub const ISSUER: &str = "https://idp.example";

/// The id of a connection that is about to be stored.
pub fn id() -> NewConnectionId {
    NewConnectionId::random().unwrap()
}

/// The user `key` of [`ISSUER`].
pub fn user(key: &str) -> ConnectionUser {
    ConnectionUser::new(ISSUER, key).unwrap()
}

/// A refresh token with the text `text`, and data that names it too.
pub fn credential(text: &str) -> ConnectionCredential {
    let data = Map::from_iter([("scope".to_owned(), json!(format!("scope-of-{text}")))]);
    credential_of(CredentialKind::RefreshToken, text, data)
}

pub fn credential_of(
    kind: CredentialKind,
    text: &str,
    data: Map<String, Value>,
) -> ConnectionCredential {
    ConnectionCredential::new(kind, Zeroizing::new(text.to_owned()), data).unwrap()
}

/// `inner` inside of lists and objects in turn, `levels` levels with its own.
pub fn nested(levels: usize, inner: &Value) -> Value {
    (1..levels).fold(inner.clone(), |v, n| match n % 2 {
        0 => json!({ "d": v }),
        _ => json!([v]),
    })
}

/// Every connection of `tenant`, by pages of two.
pub fn all(store: &(impl UserConnectionsIn + ?Sized), tenant: &TenantId) -> Vec<ListedConnection> {
    let (mut out, mut after) = (Vec::new(), None);
    loop {
        let page = store.list_connections(tenant, after.as_deref(), 2).unwrap();
        out.extend(page.connections);
        after = page.next;
        if after.is_none() {
            return out;
        }
    }
}

/// Delete every connection at `provider`, by steps of two: the ids of what went, in order.
pub fn delete_provider(
    store: &(impl UserConnectionsIn + ?Sized),
    tenant: &TenantId,
    provider: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let step = store
            .delete_provider_connections(tenant, provider, 2)
            .unwrap();
        assert!(step.deleted.len() <= 2);
        assert!(step.deleted.iter().all(|c| c.provider == provider));
        out.extend(step.deleted);
        if !step.more {
            return ids(&out);
        }
    }
}

/// The ids of `deleted`, in order.
pub fn ids(deleted: &[DeletedConnection]) -> Vec<String> {
    let mut ids: Vec<String> = deleted.iter().map(|c| c.id.clone()).collect();
    ids.sort();
    ids
}

/// A row the schema takes, as SQL literals. Its sealed values open under no key: that they do is
/// checked by the store and not by the schema.
const GOOD: [(&str, &str); 10] = [
    ("tenant", "'acme'"),
    ("id", "'00000000000000000000000000000001'"),
    ("provider", "'github'"),
    ("user_tag", "'t1:00000000000000000000000000000001'"),
    ("user_info", "'{\"ct\":\"AA\"}'"),
    ("credential", "'{\"ct\":\"AB\"}'"),
    ("state", "'connected'"),
    ("version", "1"),
    ("created_at", "'2026-12-10T00:00:00Z'"),
    ("updated_at", "'2026-12-10T00:00:00Z'"),
];

/// The insert of the row [`GOOD`] with the values of `changes` in place of its own.
pub fn insert_sql(changes: &[(&str, &str)]) -> String {
    let columns: Vec<&str> = GOOD.iter().map(|(c, _)| *c).collect();
    let values: Vec<&str> = GOOD
        .iter()
        .map(|(c, v)| changes.iter().find(|(n, _)| n == c).map_or(*v, |(_, v)| *v))
        .collect();
    for (c, _) in changes {
        assert!(columns.contains(c), "{c}");
    }
    format!(
        "INSERT INTO user_connections ({}) VALUES ({})",
        columns.join(", "),
        values.join(", ")
    )
}

/// The change that a store makes to the row [`GOOD`] when it replaces the credential.
pub const REPLACE: &str = "UPDATE user_connections SET credential = '{\"ct\":\"AC\"}', \
                           version = version + 1, updated_at = '2026-12-11T00:00:00Z'";

/// The change that marks a row as one whose user has to sign in again.
pub const MARK: &str = "UPDATE user_connections SET credential = NULL, state = 'sign_in_needed', \
                        version = version + 1, updated_at = '2026-12-12T00:00:00Z'";

/// Another value of each column that says whose a row is and when it was made, for an update
/// that must be refused.
pub const OTHER_VALUES: [(&str, &str); 6] = [
    ("tenant", "'zeta'"),
    ("id", "'00000000000000000000000000000009'"),
    ("provider", "'gitlab'"),
    ("user_tag", "'t1:00000000000000000000000000000009'"),
    ("user_info", "'{\"ct\":\"AZ\"}'"),
    ("created_at", "'2026-12-10T00:00:01Z'"),
];

/// A text of `n` bytes that starts as a sealed value does.
fn sealed_of(n: usize) -> String {
    format!("'{{\"ct\":\"{}'", "A".repeat(n - 7))
}

/// Changes of the row that the schema takes: the widest values of each form.
pub fn taken() -> Vec<(&'static str, String)> {
    vec![
        ("tenant", format!("'a{}'", "-9".repeat(19) + "z")),
        ("tenant", "'default'".into()),
        ("id", format!("'{}'", "0123456789abcdef".repeat(2))),
        ("provider", format!("'aZ09-_{}'", "x".repeat(58))),
        ("user_tag", format!("'t1:{}'", "f".repeat(32))),
        ("user_info", sealed_of(8192)),
        ("credential", sealed_of(65536)),
        ("created_at", "'2026-12-10T23:59:59.123456789Z'".into()),
        ("updated_at", "'2026-12-10T00:00:00+15:59'".into()),
    ]
}

/// Changes of the row that the schema refuses, each a column and an SQL literal. Every other
/// column keeps a good value, so one check stands behind each.
pub fn refused() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut add = |column, values: &[&str]| {
        out.extend(values.iter().map(|v| (column, format!("'{v}'"))));
    };
    let hex = "0123456789abcdef".repeat(2);
    add(
        "tenant",
        &["", "Acme", "1a", "a_b", "platform", &"a".repeat(41)],
    );
    add(
        "id",
        &["", &hex[1..], &format!("{hex}0"), &hex.to_uppercase()],
    );
    add("provider", &["", "a b", "a/b", "g\u{f6}", &"x".repeat(65)]);
    // A clear user in the place of the tag: a name, and one of the length of a tag.
    add(
        "user_tag",
        &[
            "",
            "someone",
            &format!("t2:{hex}"),
            &format!("t1:{}", hex.to_uppercase()),
            &format!("t1:{hex}0"),
            &format!("t1:{}", &hex[1..]),
            &"u".repeat(35),
        ],
    );
    // A clear value, and an empty one.
    let clear = ["", "someone", "{}", "{\"token\":\"x\"}", " {\"ct\":\"AA\"}"];
    add("user_info", &clear);
    add("credential", &clear);
    add("state", &["", "Connected", "gone", "sign_in_needed"]);
    for column in ["created_at", "updated_at"] {
        add(
            column,
            &[
                "",
                "yesterday",
                "2026-12-10",
                "2026-12-10T00:00:00",
                "2026-12-10T24:00:00Z",
                "2026-02-30T00:00:00Z",
                "0000-01-01T00:00:00Z",
                "2026-12-10T00:00:00+99:99",
                "2026-12-10T00:00:00.1234567890Z",
                "2026-12-10 00:00:00Z",
            ],
        );
    }
    out.push(("user_info", sealed_of(8193)));
    out.push(("credential", sealed_of(65537)));
    // In bytes, not in characters.
    out.push((
        "user_info",
        format!("'{{\"ct\":\"{}'", "\u{f6}".repeat(4100)),
    ));
    // A new row is at version 1, and connected.
    for version in ["-1", "0", "2"] {
        out.push(("version", version.into()));
    }
    for (column, _) in GOOD {
        out.push((column, "NULL".into()));
    }
    out
}

/// How a commit of a test fails: the store gets an error of it, and it was made or it was not.
pub struct CommitFails {
    pub stands: bool,
    /// Make the next commit fail that inserts, updates or deletes a connection (`INSERT`, `UPDATE`,
    /// `DELETE`), or the next one of any kind where the store cannot tell.
    pub fail: Arc<dyn Fn(&str) + Send + Sync>,
    /// Commits work again.
    pub work: Arc<dyn Fn() + Send + Sync>,
}

/// What each method says when the answer to its commit is an error, and what is stored then. A
/// deletion and a sign-in that replaced a connection never say "nothing was deleted": the error
/// says that some may be gone. What the call was for can be done again.
pub fn failed_commits(s: &impl UserConnectionsIn, t: &TenantId, how: &CommitFails) {
    let (who, at) = (user("someone"), super::t0());
    let failing = |event: &str| {
        (how.work)();
        (how.fail)(event);
    };
    let put = |text: &str| {
        (how.work)();
        let put = s.put_user_connection(t, id(), "github", &who, &credential(text), at);
        put.unwrap().at
    };
    let token = || {
        let got = s.user_connection(t, "github", &who).unwrap()?;
        Some((got.at, got.credential.map(|c| c.token().to_owned())))
    };
    let stored = |at: &ConnectionRef, text: &str| Some((at.clone(), Some(text.to_owned())));
    let next = |at: &ConnectionRef| ConnectionRef {
        id: at.id.clone(),
        version: at.version + 1,
    };

    // The first sign-in: it replaced nothing, and it is taken back.
    failing("INSERT");
    let got = s.put_user_connection(t, id(), "github", &who, &credential("one"), at);
    as_it_is(taken_back(got.unwrap_err()));
    assert_eq!(token(), None);
    // One that replaces another. The one it replaced is named when the new one is found, since
    // the transaction then was made.
    let one = put("one");
    failing("INSERT");
    let got = s.put_user_connection(t, id(), "github", &who, &credential("two"), at);
    let named = may_be_gone(taken_back(got.unwrap_err()));
    let (gone, kept) = if how.stands {
        (vec![one.id.clone()], None)
    } else {
        (vec![], stored(&one, "one"))
    };
    assert_eq!((named, token()), (gone, kept));

    // A change says nothing of what is stored. The version does.
    let one = put("one");
    failing("UPDATE");
    let two = credential("two");
    let got = s.replace_connection_credential(t, "github", &one, &two, at);
    as_it_is(got.unwrap_err());
    let now = if how.stands {
        stored(&next(&one), "two")
    } else {
        stored(&one, "one")
    };
    assert_eq!(token(), now);
    let one = now.unwrap().0;
    failing("UPDATE");
    as_it_is(s.mark_connection_sign_in_needed(t, &one, at).unwrap_err());
    let now = token().unwrap();
    let marked = (next(&one), None);
    assert_eq!(now == marked, how.stands);
    assert_eq!(now.0 == one, !how.stands);

    // Each deletion.
    let left = |id: &str| {
        if how.stands {
            vec![]
        } else {
            vec![id.to_owned()]
        }
    };
    let one = put("one");
    failing("DELETE");
    let named = may_be_gone(s.delete_connection(t, &one.id).unwrap_err());
    assert_eq!(named, [""; 0]);
    (how.work)();
    let again = s.delete_connection(t, &one.id).unwrap();
    assert_eq!(ids(again.as_slice()), left(&one.id));
    let one = put("one");
    failing("DELETE");
    let got = s.delete_provider_connections(t, "github", 5);
    assert_eq!(may_be_gone(got.unwrap_err()), [""; 0]);
    (how.work)();
    let again = s.delete_provider_connections(t, "github", 5).unwrap();
    assert_eq!(ids(&again.deleted), left(&one.id));
    let one = put("one");
    failing("DELETE");
    let named = may_be_gone(s.delete_user_connections(t, &who).unwrap_err());
    assert_eq!(named, [""; 0]);
    (how.work)();
    let again = s.delete_user_connections(t, &who).unwrap();
    assert_eq!(ids(&again), left(&one.id));
    // One that finds nothing deleted nothing, whatever became of its commit.
    failing("DELETE");
    if let Err(e) = s.delete_connection(t, &one.id) {
        as_it_is(e);
    }
    failing("DELETE");
    if let Err(e) = s.delete_provider_connections(t, "github", 5) {
        as_it_is(e);
    }
    (how.work)();
}

/// The error of a sign-in that was taken back: its connection is not there, and will not come.
fn taken_back(e: PutError) -> AuditError {
    assert!(e.is_not_stored(), "{e:?}");
    e.into()
}

/// The error of a sign-in that could not be taken back.
fn may_be_there(e: PutError) -> AuditError {
    assert!(!e.is_not_stored(), "{e:?}");
    e.into()
}

/// `e` is the error of a call that deleted nothing.
fn as_it_is(e: AuditError) {
    let in_part = matches!(e, AuditError::ConnectionsDeletedInPart { .. });
    assert!(!in_part, "nothing was deleted: {e:?}");
}

/// The connections that `e` names, which says that some are gone or may be.
fn may_be_gone(e: AuditError) -> Vec<String> {
    match e {
        AuditError::ConnectionsDeletedInPart {
            deleted,
            left: None,
            error,
        } => {
            as_it_is(*error);
            ids(&deleted)
        }
        other => panic!("it does not say that some may be gone: {other:?}"),
    }
}

/// A sign-in that fails after its connection was stored, and then cannot take it back either: the
/// error is that of what failed first and names what the sign-in had replaced, and the connection
/// may stay. So it is when the deletion of an older connection under another index key fails: the
/// error says that one may be gone. `other` is a second handle, as another process has.
pub fn failed_take_backs<S: UserConnectionsIn + 'static>(
    s: &S,
    other: Arc<S>,
    keys: &Arc<TestSealing>,
    t: &TenantId,
    how: &CommitFails,
) {
    let who = user("someone");
    let put = |text: &str| {
        s.put_user_connection(t, id(), "github", &who, &credential(text), super::t0())
            .map(|put| put.at)
    };
    let tokens = || {
        keys.no_hook();
        (how.work)();
        let got = s.user_connection(t, "github", &who).unwrap();
        got.map(|c| c.credential.unwrap().token().to_owned())
    };
    // The second look at the keys fails, and then the commit that takes the connection back.
    let second_look_fails = || {
        let (looks, fail) = (AtomicUsize::new(0), how.fail.clone());
        keys.on_call(move |_, call| {
            if !matches!(call, Call::Lookup { .. }) || looks.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(());
            }
            fail("DELETE");
            Err(unavailable("the key service went away"))
        });
    };
    let stays = |text: &str| (!how.stands).then(|| text.to_owned());
    second_look_fails();
    let e = may_be_there(put("one").unwrap_err());
    assert!(matches!(e, AuditError::Sealing { .. }), "{e:?}");
    assert_eq!(tokens(), stays("one"));
    let two = put("two").unwrap();
    second_look_fails();
    assert_eq!(
        may_be_gone(may_be_there(put("three").unwrap_err())),
        [two.id]
    );
    assert_eq!(tokens(), stays("three"));

    s.delete_user_connections(t, &who).unwrap();
    let (keys_of, fail) = (keys.clone(), how.fail.clone());
    let (tenant, of) = (t.clone(), who.clone());
    keys.after_next_lookup(move || {
        keys_of.sealer(tenant.as_str()).rotate_index();
        other
            .put_user_connection(
                &tenant,
                id(),
                "github",
                &of,
                &credential("other"),
                super::t0(),
            )
            .unwrap();
        keys_of.on_call(move |_, call| {
            if matches!(call, Call::Lookup { .. }) {
                fail("DELETE");
            }
            Ok(())
        });
    });
    let e = put("mine").unwrap_err();
    // The deletion of the older one fails. Whether the one that takes the new one back fails too
    // depends on the store of the test.
    let not_stored = e.is_not_stored();
    assert_eq!(may_be_gone(e.into()), [""; 0]);
    let now = tokens();
    assert!(!not_stored || now.as_deref() != Some("mine"), "{now:?}");
    s.delete_user_connections(t, &who).unwrap();
}
