//! The connections of users at tools (`UserConnectionsIn`, the table `user_connections`,
//! ADR-0046 section 8): a sign-in is kept and read back whole, it is one per tenant, provider and
//! user, a change takes the version that was read, and every method keeps to the tenant it names.
//! The store has keys here, but for the first case. What a store does when its rows or its keys
//! are changed behind it is in `sealing/connections.rs`. The tokens are made at run time.

use std::sync::{Arc, Barrier};

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    AuditError, ConnectionChange, ConnectionOfUser, ConnectionRef, ConnectionState, ConnectionUser,
    CredentialKind, DeletedConnection, ListedUser, NewConnectionId, PutConnection, PutError,
    SealingFault, TenantScoped, UserConnection,
};
use attenuo_core::TenantId;
use serde_json::{json, Map};
use time::macros::datetime;
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::common::connections::{
    all, credential, credential_of, delete_provider, id, ids, nested, user, ISSUER,
};
use crate::common::t0;
use crate::factory::{Db, Factory, Options, RawLeases};

const DEEPEST: usize = attenuo_audit::MAX_CONNECTION_DATA_DEPTH;

/// A database whose tenants have keys.
fn keyed(f: &dyn Factory) -> Db {
    f.open_with(Options {
        sealing: Some(Arc::new(TestSealing::default())),
        ..Options::default()
    })
}

/// A tenant other than `mine`.
fn other(mine: &TenantId) -> TenantId {
    if mine.is_default() {
        TenantId::parse("tenant-x").unwrap()
    } else {
        TenantId::default_tenant()
    }
}

/// The token of the user's connection at `provider`, or `None` when there is no connection.
fn token(s: &Arc<dyn RawLeases>, t: &TenantId, provider: &str, of: &str) -> Option<String> {
    let found = s.user_connection(t, provider, &user(of)).unwrap();
    found.map(|c| c.credential.expect("a credential").token().to_owned())
}

/// The connection as it is after a change that was made.
fn done(got: Result<ConnectionChange, AuditError>) -> ConnectionRef {
    match got {
        Ok(ConnectionChange::Done(at)) => at,
        other => panic!("not changed: {other:?}"),
    }
}

/// The connection `id` at `provider` as a deletion names it.
fn gone(id: &str, provider: &str, state: ConnectionState) -> DeletedConnection {
    DeletedConnection {
        id: id.to_owned(),
        provider: provider.to_owned(),
        state,
    }
}

fn not_configured<T, E>(got: Result<T, E>, name: &str)
where
    T: std::fmt::Debug,
    E: Into<AuditError>,
{
    let Err(e) = got.map_err(Into::into) else {
        panic!("{name}: there are no keys");
    };
    assert!(
        matches!(
            e,
            AuditError::Sealing {
                kind: SealingFault::NotConfigured,
                ..
            }
        ),
        "{name}: {e:?}"
    );
    let text = e.to_string();
    assert!(text.contains("[encryption]"), "{name}: {text}");
    assert!(
        !text.contains("someone") && !text.contains("a-token"),
        "{text}"
    );
}

/// A store whose tenant has no keys keeps no connection, and never a clear one: what would write,
/// find or open a sealed value fails and says what is missing, and the rest finds nothing.
pub fn a_store_without_keys_keeps_none(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let (s, t) = (&db.raw, &db.tenant);
    let (who, cred) = (user("someone"), credential("a-token"));
    let put = s.put_user_connection(t, id(), "github", &who, &cred, t0());
    assert!(matches!(put, Err(PutError::NotStored(_))), "{name}");
    not_configured(put, name);
    not_configured(s.ready_to_store_connection(t), name);
    not_configured(s.user_connection(t, "github", &who), name);
    not_configured(s.connection_by_id(t, &"0".repeat(32)), name);
    not_configured(s.connections_of_user(t, &who), name);
    not_configured(s.delete_user_connections(t, &who), name);
    let of = ConnectionRef {
        id: "0".repeat(32),
        version: 1,
    };
    not_configured(
        s.replace_connection_credential(t, "github", &of, &cred, t0()),
        name,
    );
    assert_eq!(
        s.mark_connection_sign_in_needed(t, &of, t0()).unwrap(),
        ConnectionChange::Gone,
        "{name}"
    );
    assert_eq!(s.delete_connection(t, &of.id).unwrap(), None, "{name}");
    assert!(delete_provider(&**s, t, "github").is_empty(), "{name}");
    let page = s.list_connections(t, None, 10).unwrap();
    assert!(page.connections.is_empty() && page.next.is_none(), "{name}");
}

/// What a sign-in gave is read back as it was, by its user and by its id: the provider, the user,
/// the kind, the token, the data and the time as the same instant. A new sign-in of the user there
/// takes the place of the first as a whole, with an id of its own, and says so. The first can no
/// longer be changed. That a connection could be stored writes none.
pub fn a_sign_in_is_kept_and_read_back(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = user("someone");
    s.ready_to_store_connection(t).unwrap();
    assert!(all(&**s, t).is_empty(), "{name}");
    assert!(s.user_connection(t, "github", &who).unwrap().is_none());
    let first = credential("first");
    // A time in another offset, with a part of a second.
    let at = datetime!(2026-12-01 12:00:05.25 +02:00);
    let new = id();
    let named = new.as_str().to_owned();
    let PutConnection { at: one, replaced } = s
        .put_user_connection(t, new, "github", &who, &first, at)
        .unwrap();
    assert_eq!(replaced, [], "{name}");
    assert_eq!(one.id, named, "{name}: the id is the caller's");
    // An id that is there already is refused, for the same user and for another, and the row that
    // has it stays as it was.
    for of in [&who, &user("another")] {
        let again = NewConnectionId::for_tests(&named);
        let got = s.put_user_connection(t, again, "gitlab", of, &first, at);
        assert!(
            matches!(got, Err(PutError::NotStored(_))),
            "{name}: {got:?}"
        );
        assert!(s.user_connection(t, "gitlab", of).unwrap().is_none());
        assert_eq!(all(&**s, t).len(), 1, "{name}");
    }
    assert_eq!((one.id.len(), one.version), (32, 1), "{name}");
    let by_id = |id: &str| s.connection_by_id(t, id).unwrap();
    let found: [Option<UserConnection>; 2] = [
        s.user_connection(t, "github", &who).unwrap(),
        by_id(&one.id),
    ];
    for got in found {
        let got = got.expect("a connection");
        assert_eq!(got.at, one, "{name}");
        assert_eq!((got.provider.as_str(), &got.user), ("github", &who));
        assert_eq!((got.created_at, got.updated_at), (at, at), "{name}");
        assert_eq!(got.created_at.offset(), UtcOffset::UTC, "{name}");
        let kept = got.credential.expect("a credential");
        assert_eq!(kept.kind(), CredentialKind::RefreshToken);
        assert_eq!((kept.token(), kept.data()), (first.token(), first.data()));
    }

    let second = credential_of(CredentialKind::AccessToken, "second", Map::new());
    let PutConnection { at: two, replaced } = s
        .put_user_connection(t, id(), "github", &who, &second, t0())
        .unwrap();
    let first_one = gone(&one.id, "github", ConnectionState::Connected);
    assert_eq!(replaced, [first_one], "{name}");
    assert!(by_id(&one.id).is_none(), "{name}");
    assert_eq!(two.version, 1, "{name}");
    assert_ne!(two.id, one.id, "{name}");
    let got = s.user_connection(t, "github", &who).unwrap().unwrap();
    assert_eq!((&got.at, got.created_at), (&two, t0()), "{name}");
    let kept = got.credential.expect("a credential");
    assert_eq!(kept.kind(), CredentialKind::AccessToken);
    assert_eq!(kept.token(), "second");
    assert!(kept.data().is_empty());
    assert_eq!(all(&**s, t).len(), 1, "{name}: the first is gone");
    // The first is another connection, also at the version that both have.
    let late = s.replace_connection_credential(t, "github", &one, &first, t0());
    assert_eq!(late.unwrap(), ConnectionChange::Gone, "{name}");
    let late = s.mark_connection_sign_in_needed(t, &one, t0());
    assert_eq!(late.unwrap(), ConnectionChange::Gone, "{name}");
    assert_eq!(s.delete_connection(t, &one.id).unwrap(), None, "{name}");
    assert_eq!(token(s, t, "github", "someone").as_deref(), Some("second"));
}

/// The largest token, data and user that the types take are stored, though sealing makes each
/// longer, also when every character of them is escaped in JSON.
pub fn the_widest_values_are_kept(f: &dyn Factory) {
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = ConnectionUser::new("\"".repeat(2048), "\"".repeat(255)).unwrap();
    let text = "\"\\".repeat(attenuo_audit::MAX_CONNECTION_TOKEN / 2);
    let room = attenuo_audit::MAX_CONNECTION_DATA - r#"{"d":""}"#.len();
    let data = Map::from_iter([("d".to_owned(), json!("x".repeat(room)))]);
    let widest = credential_of(CredentialKind::RefreshToken, &text, data);
    let provider = "p".repeat(64);
    s.put_user_connection(t, id(), &provider, &who, &widest, t0())
        .unwrap();
    let got = s.user_connection(t, &provider, &who).unwrap().unwrap();
    let of = s.replace_connection_credential(t, &provider, &got.at, &widest, t0());
    done(of);
    let got = s.user_connection(t, &provider, &who).unwrap().unwrap();
    let kept = got.credential.unwrap();
    assert!(kept.token() == text && kept.data() == widest.data());
    let listed = all(&**s, t);
    assert!(listed[0].user == ListedUser::Known(who), "{}", f.name());
    // The deepest data too, of objects and of lists.
    for inner in [json!({}), json!([])] {
        let deepest = Map::from_iter([("d".to_owned(), nested(DEEPEST - 1, &inner))]);
        let deepest = credential_of(CredentialKind::RefreshToken, "a-token", deepest);
        let who = user("someone");
        s.put_user_connection(t, id(), "github", &who, &deepest, t0())
            .unwrap();
        let got = s.user_connection(t, "github", &who).unwrap().unwrap();
        assert_eq!(got.credential.unwrap().data(), deepest.data());
    }
}

/// A credential is replaced only in the version that was read: the version goes up, the id, the
/// user and the time of the sign-in stay. With an older version nothing is written, and a
/// connection that is not there is told from one that changed.
pub fn a_change_takes_the_version(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = user("someone");
    let one = s
        .put_user_connection(t, id(), "github", &who, &credential("one"), t0())
        .unwrap()
        .at;
    let later = t0() + Duration::minutes(5);
    let two = done(s.replace_connection_credential(t, "github", &one, &credential("two"), later));
    assert_eq!((&two.id, two.version), (&one.id, 2), "{name}");
    let got = s.user_connection(t, "github", &who).unwrap().unwrap();
    assert_eq!(got.at, two, "{name}");
    assert_eq!((got.created_at, got.updated_at), (t0(), later), "{name}");
    assert_eq!(got.credential.unwrap().token(), "two", "{name}");

    let with = |id: &str, version| ConnectionRef {
        id: id.to_owned(),
        version,
    };
    for version in [0, 1, 3, u64::MAX] {
        let of = with(&one.id, version);
        let got = s.replace_connection_credential(t, "github", &of, &credential("late"), later);
        assert_eq!(got.unwrap(), ConnectionChange::Changed, "{name}: {version}");
        let got = s.mark_connection_sign_in_needed(t, &of, later);
        assert_eq!(got.unwrap(), ConnectionChange::Changed, "{name}: {version}");
    }
    // The provider is sealed with the credential, so it has to be the row's.
    let got = s.replace_connection_credential(t, "gitlab", &two, &credential("late"), later);
    assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}");
    assert_eq!(token(s, t, "github", "someone").as_deref(), Some("two"));
    // The same token once more is a change like any other. Whoever read the version before it is
    // told so, and finds the token it had.
    let three = done(s.replace_connection_credential(t, "github", &two, &credential("two"), later));
    assert_eq!((&three.id, three.version), (&one.id, 3), "{name}");
    let got = s.replace_connection_credential(t, "github", &two, &credential("late"), later);
    assert_eq!(got.unwrap(), ConnectionChange::Changed, "{name}");
    let got = s.connection_by_id(t, &one.id).unwrap().unwrap();
    assert_eq!(got.at, three, "{name}");
    assert_eq!(got.credential.unwrap().token(), "two", "{name}");
    let two = three;
    for id in ["", "github", &one.id.to_uppercase(), &"0".repeat(32)] {
        let of = with(id, 3);
        let got = s.replace_connection_credential(t, "github", &of, &credential("late"), later);
        assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}: {id}");
        let got = s.mark_connection_sign_in_needed(t, &of, later);
        assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}: {id}");
        assert!(s.connection_by_id(t, id).unwrap().is_none(), "{name}: {id}");
        assert_eq!(s.delete_connection(t, id).unwrap(), None, "{name}: {id}");
    }
    let ended = gone(&one.id, "github", ConnectionState::Connected);
    assert_eq!(s.delete_connection(t, &two.id).unwrap(), Some(ended));
    assert_eq!(s.delete_connection(t, &two.id).unwrap(), None, "{name}");
    let got = s.replace_connection_credential(t, "github", &two, &credential("late"), later);
    assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}");
    assert_eq!(token(s, t, "github", "someone"), None, "{name}");
}

/// The mark drops the credential and is read as such. The connection then takes no credential,
/// whatever the version, until the user signs in again, which makes another one.
pub fn nothing_is_changed_once_a_sign_in_is_needed(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = user("someone");
    let one = s
        .put_user_connection(t, id(), "github", &who, &credential("one"), t0())
        .unwrap()
        .at;
    let later = t0() + Duration::minutes(5);
    let marked = done(s.mark_connection_sign_in_needed(t, &one, later));
    assert_eq!((&marked.id, marked.version), (&one.id, 2), "{name}");
    let got = s.user_connection(t, "github", &who).unwrap().unwrap();
    assert!(got.credential.is_none(), "{name}");
    assert_eq!((&got.at, got.updated_at), (&marked, later), "{name}");
    let got = s.connection_by_id(t, &one.id).unwrap().unwrap();
    assert!(got.credential.is_none() && got.at == marked, "{name}");
    assert_eq!(all(&**s, t)[0].state, ConnectionState::SignInNeeded);
    let own = s.connections_of_user(t, &who).unwrap();
    assert_eq!(
        (
            &own[0].at,
            own[0].state,
            own[0].created_at,
            own[0].updated_at
        ),
        (&marked, ConnectionState::SignInNeeded, t0(), later),
        "{name}"
    );
    for of in [&one, &marked] {
        let got = s.replace_connection_credential(t, "github", of, &credential("late"), later);
        assert_eq!(got.unwrap(), ConnectionChange::Changed, "{name}");
        let got = s.mark_connection_sign_in_needed(t, of, later);
        assert_eq!(got.unwrap(), ConnectionChange::Changed, "{name}");
    }
    let new = s
        .put_user_connection(t, id(), "github", &who, &credential("new"), later)
        .unwrap();
    let ended = gone(&one.id, "github", ConnectionState::SignInNeeded);
    assert_eq!(new.replaced, [ended], "{name}");
    assert_ne!(new.at.id, one.id, "{name}");
    assert_eq!(token(s, t, "github", "someone").as_deref(), Some("new"));
    let listed = all(&**s, t);
    assert_eq!(
        (listed.len(), listed[0].state),
        (1, ConnectionState::Connected)
    );
}

/// Two tenants with the same users and providers never see each other's connections, by any
/// method. In one tenant, a user key is another user's at another issuer, and a user has one
/// connection per provider.
pub fn each_tenant_provider_and_user_is_its_own(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, mine) = (&db.raw, &db.tenant);
    let theirs = other(mine);
    let elsewhere = ConnectionUser::new("https://other.example", "someone").unwrap();
    // The same characters, parted in another place.
    let shifted = ConnectionUser::new(format!("{ISSUER}some"), "one").unwrap();
    let put = |t: &TenantId, provider: &str, who: &ConnectionUser, text: &str| {
        s.put_user_connection(t, id(), provider, who, &credential(text), t0())
            .unwrap()
            .at
    };
    let read = |t: &TenantId, provider: &str, who: &ConnectionUser| {
        let found = s.user_connection(t, provider, who).unwrap();
        found.map(|c| c.credential.unwrap().token().to_owned())
    };
    let someone = user("someone");
    let own = put(mine, "github", &someone, "mine");
    put(mine, "github", &elsewhere, "mine-elsewhere");
    let gitlab = put(mine, "gitlab", &someone, "mine-gitlab");
    let foreign = put(&theirs, "github", &someone, "theirs");
    assert_eq!(read(mine, "github", &shifted), None, "{name}");
    assert_eq!(read(&theirs, "gitlab", &someone), None, "{name}");
    let kept = || {
        [
            read(mine, "github", &someone),
            read(mine, "github", &elsewhere),
            read(mine, "gitlab", &someone),
            read(&theirs, "github", &someone),
        ]
        .map(Option::unwrap_or_default)
    };
    let all_four = ["mine", "mine-elsewhere", "mine-gitlab", "theirs"];
    assert_eq!(kept(), all_four, "{name}");

    // By the id and version of the other tenant's connection.
    let late = credential("late");
    let got = s.replace_connection_credential(mine, "github", &foreign, &late, t0());
    assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}");
    let got = s.mark_connection_sign_in_needed(mine, &foreign, t0());
    assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}");
    for (t, id) in [(mine, &foreign.id), (&theirs, &own.id)] {
        assert!(s.connection_by_id(t, id).unwrap().is_none(), "{name}");
        assert_eq!(s.delete_connection(t, id).unwrap(), None, "{name}");
    }
    assert_eq!(kept(), all_four, "{name}");
    let of = |t: &TenantId, who: &ConnectionUser| {
        let own = s.connections_of_user(t, who).unwrap();
        let own = own.into_iter().map(|c| (c.at.id, c.provider));
        own.collect::<Vec<_>>()
    };
    let at = |of: &ConnectionRef, provider: &str| (of.id.clone(), provider.to_owned());
    let own_two = [at(&own, "github"), at(&gitlab, "gitlab")];
    assert_eq!(of(mine, &someone), own_two, "{name}");
    assert_eq!(of(&theirs, &someone), [at(&foreign, "github")], "{name}");
    assert_eq!(of(mine, &shifted), [], "{name}");
    assert_eq!(of(&theirs, &elsewhere), [], "{name}");
    let listed = |t: &TenantId| -> Vec<String> { all(&**s, t).into_iter().map(|c| c.id).collect() };
    assert_eq!(listed(&theirs), [foreign.id.as_str()], "{name}");
    assert_eq!(listed(mine).len(), 3, "{name}");
    assert!(!listed(mine).contains(&foreign.id), "{name}");
    // A list goes on after an id of the tenant's own rows only by its order.
    let after = s.list_connections(mine, Some(&foreign.id), 10).unwrap();
    assert!(after.connections.iter().all(|c| c.id != foreign.id));

    assert_eq!(delete_provider(&**s, mine, "github").len(), 2, "{name}");
    assert_eq!(kept(), ["", "", "mine-gitlab", "theirs"], "{name}");
    let ended = s.delete_user_connections(mine, &someone).unwrap();
    assert_eq!(ids(&ended), [gitlab.id], "{name}");
    assert_eq!(kept(), ["", "", "", "theirs"], "{name}");
    assert!(delete_provider(&**s, mine, "github").is_empty(), "{name}");
}

/// All connections of a user end at once, at every provider and in every state, each is named with
/// its state, and no other user's end.
pub fn a_users_connections_are_deleted_at_every_provider(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let mut leavers = Vec::new();
    for provider in ["github", "gitlab", "slack"] {
        for who in ["stays", "leaver"] {
            let put = s.put_user_connection(t, id(), provider, &user(who), &credential(who), t0());
            let at = put.unwrap().at;
            if who == "leaver" {
                leavers.push(at);
            }
        }
    }
    done(s.mark_connection_sign_in_needed(t, &leavers[2], t0()));
    let mut ended = s.delete_user_connections(t, &user("leaver")).unwrap();
    ended.sort_by(|a, b| a.provider.cmp(&b.provider));
    let want = [
        gone(&leavers[0].id, "github", ConnectionState::Connected),
        gone(&leavers[1].id, "gitlab", ConnectionState::Connected),
        gone(&leavers[2].id, "slack", ConnectionState::SignInNeeded),
    ];
    assert_eq!(ended, want, "{name}");
    let again = s.delete_user_connections(t, &user("leaver")).unwrap();
    assert_eq!(again, [], "{name}");
    let left = all(&**s, t);
    assert_eq!(left.len(), 3, "{name}");
    assert!(left
        .iter()
        .all(|c| c.user == ListedUser::Known(user("stays"))));
    let ended = s.delete_user_connections(t, &user("stays")).unwrap();
    assert_eq!(ended.len(), 3, "{name}");
    assert!(all(&**s, t).is_empty(), "{name}");
}

/// The connections at a provider end step by step. Each step takes no more than it was asked for,
/// names what went, and says whether there may be more. Those at another provider stay.
pub fn a_providers_connections_are_deleted_in_steps(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let put = |provider: &str, n: usize| {
        let who = user(&format!("user-{n}"));
        s.put_user_connection(t, id(), provider, &who, &credential("one"), t0())
            .unwrap()
            .at
    };
    let mut want: Vec<DeletedConnection> = Vec::new();
    for n in 0..5 {
        let at = put("github", n);
        let state = if n == 1 {
            done(s.mark_connection_sign_in_needed(t, &at, t0()));
            ConnectionState::SignInNeeded
        } else {
            ConnectionState::Connected
        };
        want.push(gone(&at.id, "github", state));
        put("gitlab", n);
    }
    want.sort_by(|a, b| a.id.cmp(&b.id));
    let mut went: Vec<DeletedConnection> = Vec::new();
    // No limit is not an empty step. The two that are left before the third are as many as it may
    // take, so it cannot know that they were the last.
    for (limit, takes, more) in [(0, 1, true), (2, 2, true), (2, 2, true), (2, 0, false)] {
        let step = s.delete_provider_connections(t, "github", limit).unwrap();
        assert_eq!((step.deleted.len(), step.more), (takes, more), "{name}");
        went.extend(step.deleted);
        assert_eq!(all(&**s, t).len(), 10 - went.len(), "{name}");
    }
    went.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(went, want, "{name}");
    let step = |limit: usize| {
        let step = s.delete_provider_connections(t, "github", limit).unwrap();
        (step.deleted, step.more)
    };
    put("github", 7);
    let (one, more) = step(usize::MAX);
    assert_eq!((one.len(), more), (1, false), "{name}");
    assert_eq!(delete_provider(&**s, t, "gitlab").len(), 5, "{name}");
    assert!(all(&**s, t).is_empty(), "{name}");
}

/// The list of one user's own connections has each provider once, by name, with the version a
/// change takes, the times and its place in the order of the sign-ins, and nothing of a credential.
/// A sign-in through the handle of the tenant is one like any other.
pub fn a_users_own_list_has_each_provider_once(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = user("someone");
    assert_eq!(s.connections_of_user(t, &who).unwrap(), [], "{name}");
    let later = t0() + Duration::minutes(5);
    let put = |provider: &str, who: &ConnectionUser, at| {
        let put = s.put_user_connection(t, id(), provider, who, &credential("a-token"), at);
        put.unwrap().at
    };
    let slack = put("slack", &who, t0());
    put("github", &who, t0());
    put("gitlab", &user("another"), t0());
    let github = put("github", &who, later);
    let slack =
        done(s.replace_connection_credential(t, "slack", &slack, &credential("b-token"), later));
    let handle = TenantScoped::new(t.clone(), s.clone());
    let wiki = handle.put_user_connection(id(), "wiki", &who, &credential("c-token"), later);
    let wiki = wiki.unwrap().at;
    let listed = s.connections_of_user(t, &who).unwrap();
    // `slack` came first and `wiki` last. A change is no new sign-in.
    let position = |n: usize| listed[n].position;
    assert!(
        position(1) < position(0) && position(0) < position(2),
        "{name}"
    );
    let own = |n, at: &ConnectionRef, provider: &str, created_at| ConnectionOfUser {
        at: at.clone(),
        provider: provider.to_owned(),
        state: ConnectionState::Connected,
        position: position(n),
        created_at,
        updated_at: later,
    };
    let want = [
        own(0, &github, "github", later),
        own(1, &slack, "slack", t0()),
        own(2, &wiki, "wiki", later),
    ];
    assert_eq!(listed, want, "{name}");
    assert_eq!(handle.connections_of_user(&who).unwrap(), want, "{name}");
    let all = handle.all_connections_of_user(&who).unwrap();
    assert_eq!(all, want, "{name}: one at each provider");
    let text = format!("{listed:?}");
    assert!(!text.contains("token") && !text.contains("someone"));
}

/// A list gives every connection of the tenant once, in the order of the ids, a page at a time,
/// with who it is and when, and nothing of its credential.
pub fn a_list_goes_page_by_page(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let mut want: Vec<(String, String, OffsetDateTime)> = (0..5)
        .map(|n| {
            let (who, at) = (format!("user-{n}"), t0() + Duration::minutes(n));
            let cred = credential(&format!("a-token-{n}"));
            let put = s.put_user_connection(t, id(), "github", &user(&who), &cred, at);
            (put.unwrap().at.id, who, at)
        })
        .collect();
    want.sort();
    for limit in [1, 2, 4, 5, 6] {
        let (mut got, mut after, mut pages) = (Vec::new(), None, 0);
        loop {
            let page = s.list_connections(t, after.as_deref(), limit).unwrap();
            let text = format!("{page:?}");
            assert!(
                !text.contains("a-token") && !text.contains("user-"),
                "{text}"
            );
            assert!(page.connections.len() <= limit, "{name}");
            for c in page.connections {
                assert_eq!(
                    (c.provider.as_str(), c.state),
                    ("github", ConnectionState::Connected)
                );
                assert_eq!(c.created_at, c.updated_at);
                let ListedUser::Known(who) = c.user else {
                    panic!("{name}: {:?}", c.user)
                };
                assert_eq!(who.issuer(), ISSUER);
                got.push((c.id, who.key().to_owned(), c.created_at));
            }
            pages += 1;
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(got, want, "{name}: {limit}");
        assert_eq!(pages, 5usize.div_ceil(limit), "{name}: {limit}");
    }
    // No limit is not an empty page, and a huge one is not refused.
    assert_eq!(s.list_connections(t, None, 0).unwrap().connections.len(), 1);
    let whole = s.list_connections(t, None, usize::MAX).unwrap();
    assert_eq!((whole.connections.len(), whole.next), (5, None), "{name}");
}

/// The platform has no users of tools, and a provider is named as a configured one is: every
/// method refuses anything else and writes nothing. The error repeats nothing it was given.
pub fn the_platform_and_unknown_forms_are_refused(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let (who, cred) = (user("someone"), credential("a-token"));
    let at = ConnectionRef {
        id: "0".repeat(32),
        version: 1,
    };
    let refused = |what: &str, e: Option<AuditError>| {
        let e = e.unwrap_or_else(|| panic!("{name}: {what} is taken"));
        assert!(matches!(e, AuditError::Storage(_)), "{name}: {what}: {e:?}");
        let text = format!("{e} {e:?}");
        for given in ["someone", "a-token", "not a name"] {
            assert!(!text.contains(given), "{name}: {what}: {text}");
        }
    };
    let p = TenantId::platform();
    let p = &p;
    refused(
        "put",
        s.put_user_connection(p, id(), "github", &who, &cred, t0())
            .err()
            .map(AuditError::from),
    );
    refused("ready", s.ready_to_store_connection(p).err());
    refused("read", s.user_connection(p, "github", &who).err());
    refused("read by id", s.connection_by_id(p, &at.id).err());
    refused("list a user's", s.connections_of_user(p, &who).err());
    refused("list all", s.all_connections_of_user(p, &who).err());
    refused(
        "replace",
        s.replace_connection_credential(p, "github", &at, &cred, t0())
            .err(),
    );
    refused("mark", s.mark_connection_sign_in_needed(p, &at, t0()).err());
    refused("delete", s.delete_connection(p, &at.id).err());
    refused("delete a user's", s.delete_user_connections(p, &who).err());
    refused(
        "delete a provider's",
        s.delete_provider_connections(p, "github", 1).err(),
    );
    refused("list", s.list_connections(p, None, 10).err());
    for provider in ["", "not a name", "a/b", "g\u{f6}", &"x".repeat(65)] {
        refused(
            provider,
            s.put_user_connection(t, id(), provider, &who, &cred, t0())
                .err()
                .map(AuditError::from),
        );
        refused(provider, s.user_connection(t, provider, &who).err());
        refused(
            provider,
            s.replace_connection_credential(t, provider, &at, &cred, t0())
                .err(),
        );
        refused(
            provider,
            s.delete_provider_connections(t, provider, 1).err(),
        );
    }
    refused(
        "a list after no id",
        s.list_connections(t, Some("not a name"), 10).err(),
    );
    // What is no id is the id of no connection, whatever the database makes of such a text.
    for id in ["not a name", "\0", &"0".repeat(33)] {
        assert!(s.connection_by_id(t, id).unwrap().is_none(), "{name}");
        assert_eq!(s.delete_connection(t, id).unwrap(), None, "{name}");
        let of = ConnectionRef {
            id: id.into(),
            version: 1,
        };
        for got in [
            s.replace_connection_credential(t, "github", &of, &cred, t0()),
            s.mark_connection_sign_in_needed(t, &of, t0()),
        ] {
            assert_eq!(got.unwrap(), ConnectionChange::Gone, "{name}");
        }
    }
    // A time that no text of the table can hold.
    let far = time::PrimitiveDateTime::MIN.assume_utc();
    let e = s
        .put_user_connection(t, id(), "github", &who, &cred, far)
        .err()
        .map(AuditError::from);
    let text = e.as_ref().map(ToString::to_string).unwrap_or_default();
    assert!(text.contains("user connection") && text.contains("time"));
    refused("a time", e);
    assert!(all(&**s, t).is_empty(), "{name}");
}

/// A second handle on the database, as another process has, sees each write at once.
pub fn a_second_handle_sees_them(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let second = f.open_second(&db);
    let (a, b, t) = (&db.raw, &second.raw, &db.tenant);
    let put = |s: &Arc<dyn RawLeases>, text: &str| {
        s.put_user_connection(t, id(), "github", &user("someone"), &credential(text), t0())
            .unwrap()
            .at
    };
    let one = put(a, "one");
    assert_eq!(token(b, t, "github", "someone").as_deref(), Some("one"));
    let two = done(b.replace_connection_credential(t, "github", &one, &credential("two"), t0()));
    assert_eq!(token(a, t, "github", "someone").as_deref(), Some("two"));
    let late = a.replace_connection_credential(t, "github", &one, &credential("late"), t0());
    assert_eq!(late.unwrap(), ConnectionChange::Changed, "{name}");
    done(a.mark_connection_sign_in_needed(t, &two, t0()));
    let got = b.user_connection(t, "github", &user("someone")).unwrap();
    assert!(got.unwrap().credential.is_none(), "{name}");
    let three = put(b, "three");
    assert_eq!(token(a, t, "github", "someone").as_deref(), Some("three"));
    let own = a.connections_of_user(t, &user("someone")).unwrap();
    assert_eq!((own.len(), &own[0].at), (1, &three), "{name}");
    let ended = a.delete_user_connections(t, &user("someone")).unwrap();
    assert_eq!(ids(&ended), [three.id], "{name}");
    assert_eq!(token(b, t, "github", "someone"), None, "{name}");
}

/// Two more handles on `db`, as two other processes have.
fn two_handles(f: &dyn Factory, db: &Db) -> [Db; 2] {
    [f.open_second(db), f.open_second(db)]
}

/// Run `a` and `b` at the same time, each on a handle of its own.
fn at_once<A: Send, B: Send>(
    [one, two]: &[Db; 2],
    a: impl FnOnce(&Db) -> A + Send,
    b: impl FnOnce(&Db) -> B + Send,
) -> (A, B) {
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let start = &start;
        let a = scope.spawn(move || {
            start.wait();
            a(one)
        });
        let b = scope.spawn(move || {
            start.wait();
            b(two)
        });
        (a.join().unwrap(), b.join().unwrap())
    })
}

/// Two processes that refreshed the token of one connection at the same time: one replaces the
/// credential, and the other one is told that it changed.
pub fn of_two_changes_of_one_version_one_is_made(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let mut at = s
        .put_user_connection(
            t,
            id(),
            "github",
            &user("someone"),
            &credential("start"),
            t0(),
        )
        .unwrap()
        .at;
    let handles = two_handles(f, &db);
    for round in 0..8 {
        let of = &at;
        let replace = |text: String| {
            move |db: &Db| {
                db.raw
                    .replace_connection_credential(
                        &db.tenant,
                        "github",
                        of,
                        &credential(&text),
                        t0(),
                    )
                    .unwrap()
            }
        };
        let names = [format!("a-{round}"), format!("b-{round}")];
        let (a, b) = at_once(
            &handles,
            replace(names[0].clone()),
            replace(names[1].clone()),
        );
        let (won, now) = match (a, b) {
            (ConnectionChange::Done(now), ConnectionChange::Changed) => (0, now),
            (ConnectionChange::Changed, ConnectionChange::Done(now)) => (1, now),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!((&now.id, now.version), (&at.id, at.version + 1), "{name}");
        assert_eq!(token(s, t, "github", "someone").as_ref(), Some(&names[won]));
        at = now;
    }
}

/// Two sign-ins of one user at the same time leave one connection, whole: that of one of them.
/// What each says it replaced is, together, every connection that went, and each of them once.
pub fn two_sign_ins_at_the_same_time_leave_one(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let handles = two_handles(f, &db);
    let mut before: Vec<String> = Vec::new();
    for round in 0..8 {
        let put = |text: &'static str| {
            move |db: &Db| {
                db.raw
                    .put_user_connection(
                        &db.tenant,
                        id(),
                        "github",
                        &user("someone"),
                        &credential(text),
                        t0(),
                    )
                    .unwrap()
            }
        };
        let (a, b) = at_once(&handles, put("a"), put("b"));
        let replaced = [a.replaced, b.replaced].concat();
        let (a, b) = (a.at, b.at);
        let left = all(&**s, t);
        assert_eq!(left.len(), 1, "{name}: {round}");
        let got = s.user_connection(t, "github", &user("someone")).unwrap();
        let got = got.expect("a connection");
        let of = if got.at == a { "a" } else { "b" };
        assert!(got.at == a || got.at == b, "{name}: {round}");
        assert_eq!(got.credential.unwrap().token(), of, "{name}: {round}");
        let loser = if got.at == a { b } else { a };
        before.push(loser.id);
        before.sort();
        assert_eq!(ids(&replaced), before, "{name}: {round}");
        before = vec![got.at.id];
    }
}

/// A sign-in beside the deletion of the user's connections is there whole or not at all, and the
/// deletion that follows takes it. The connections from before are gone.
pub fn a_deletion_beside_sign_ins_leaves_a_whole_one_or_none(f: &dyn Factory) {
    let name = f.name();
    let db = keyed(f);
    let (s, t) = (&db.raw, &db.tenant);
    let who = || user("someone");
    let handles = two_handles(f, &db);
    for round in 0..8 {
        for provider in ["gitlab", "slack"] {
            s.put_user_connection(t, id(), provider, &who(), &credential("old"), t0())
                .unwrap();
        }
        let (put, deleted) = at_once(
            &handles,
            |db| {
                db.raw
                    .put_user_connection(
                        &db.tenant,
                        id(),
                        "github",
                        &who(),
                        &credential("new"),
                        t0(),
                    )
                    .unwrap()
                    .at
            },
            |db| db.raw.delete_user_connections(&db.tenant, &who()).unwrap(),
        );
        let left = all(&**s, t);
        assert_eq!(left.len() + deleted.len(), 3, "{name}: {round}");
        assert!(left.iter().all(|c| c.id == put.id), "{name}: {round}");
        assert!(deleted.iter().all(|c| left.iter().all(|l| l.id != c.id)));
        let got = s.user_connection(t, "github", &who()).unwrap();
        assert_eq!(got.map(|c| c.at), left.first().map(|_| put), "{name}");
        let ended = s.delete_user_connections(t, &who()).unwrap();
        assert_eq!(ended.len(), left.len(), "{name}: {round}");
    }
}
