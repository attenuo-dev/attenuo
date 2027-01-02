//! The connections of users (`UserConnectionsIn`), whose rows are sealed or not there at all: a
//! value opens in its own cell only, nothing of a user or a token is anywhere in clear, and what
//! a store does while an index key is made beside it, when a key cannot be used and when none
//! can. What the methods do otherwise is in `cases/user_connections.rs`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use attenuo_audit::value_seal::testing::{unavailable, Call};
use attenuo_audit::value_seal::{SealedColumn, SEALED_COLUMNS};
use attenuo_audit::{
    AuditError, ConnectionChange, ConnectionOfUser, ConnectionRef, ConnectionState, ConnectionUser,
    DeletedConnection, ListedUser, PutConnection, PutError, SealingFault, UserConnection,
    MAX_CONNECTIONS_DELETED, MAX_CONNECTIONS_LISTED,
};
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::TenantId;

use super::{elsewhere, is_refused, is_unavailable, Bed, Mark};
use crate::common::connections::{all, credential, delete_provider, id, ids as ids_of};
use crate::common::t0;
use crate::factory::{Db, Factory, Options, OTHER_TENANT};
use crate::logs::logged;

const A: Mark = Mark("a");
const B: Mark = Mark("b");
const HUB: &str = "github";
const LAB: &str = "gitlab";

impl Mark {
    fn user(self) -> ConnectionUser {
        ConnectionUser::new(self.of("issuer"), self.of("user")).unwrap()
    }

    /// The mark's user signs in at `provider` with the token `token`.
    fn connect(self, db: &Db, provider: &str, token: &str) -> Result<ConnectionRef, AuditError> {
        self.put(db, provider, token).map(|put| put.at)
    }

    /// [`connect`](Self::connect), with what it replaced.
    fn put(self, db: &Db, provider: &str, token: &str) -> Result<PutConnection, AuditError> {
        let credential = credential(&self.of(token));
        let (s, t) = (&db.raw, &db.tenant);
        let put = s.put_user_connection(t, id(), provider, &self.user(), &credential, t0());
        // No commit fails here, so each sign-in that fails is known not to be there.
        put.map_err(|e| match e {
            PutError::NotStored(e) => e,
            PutError::NotKnown(e) => panic!("not taken back: {e:?}"),
        })
    }

    /// The mark's own connections, as the user's page would list them.
    fn own(self, db: &Db) -> Result<Vec<ConnectionOfUser>, AuditError> {
        db.raw.connections_of_user(&db.tenant, &self.user())
    }

    /// The providers of [`own`](Self::own).
    fn providers(self, db: &Db) -> Vec<String> {
        let own = self.own(db).unwrap();
        own.into_iter().map(|c| c.provider).collect()
    }

    /// The token of the mark's connection at `provider`, without the mark.
    fn token(self, db: &Db, provider: &str) -> Result<Option<String>, AuditError> {
        let got = db.raw.user_connection(&db.tenant, provider, &self.user())?;
        Ok(got.map(|c| {
            let token = c.credential.expect("a credential").token().to_owned();
            token
                .strip_prefix(&self.of(""))
                .expect("its own")
                .to_owned()
        }))
    }

    fn disconnect(self, db: &Db) -> Result<Vec<DeletedConnection>, AuditError> {
        db.raw.delete_user_connections(&db.tenant, &self.user())
    }

    fn refresh(
        self,
        db: &Db,
        of: &ConnectionRef,
        token: &str,
    ) -> Result<ConnectionRef, AuditError> {
        let credential = credential(&self.of(token));
        let got = db
            .raw
            .replace_connection_credential(&db.tenant, HUB, of, &credential, t0())?;
        match got {
            ConnectionChange::Done(at) => Ok(at),
            other => panic!("not replaced: {other:?}"),
        }
    }
}

/// The columns of the table that hold sealed values.
fn columns() -> Vec<SealedColumn> {
    let ours: Vec<SealedColumn> = SEALED_COLUMNS
        .into_iter()
        .filter(SealedColumn::never_clear)
        .collect();
    assert_eq!(ours.len(), 3);
    ours
}

/// The stored text of `column` in the connection `id`.
fn cell(bed: &Bed<'_>, id: &str, column: &str) -> String {
    bed.text(&format!(
        "SELECT {column} FROM user_connections WHERE id = '{id}'"
    ))
}

fn set(bed: &Bed<'_>, id: &str, column: &str, text: &str) {
    bed.f.exec_past_the_guards(
        &bed.db,
        &format!("UPDATE user_connections SET {column} = '{text}' WHERE id = '{id}'"),
    );
    assert_eq!(cell(bed, id, column), text);
}

fn by_id(bed: &Bed<'_>, id: &str) -> Result<Option<UserConnection>, AuditError> {
    bed.db.raw.connection_by_id(&bed.db.tenant, id)
}

/// The ids of the default tenant's connections.
fn ids(bed: &Bed<'_>) -> Vec<String> {
    let listed = all(&*bed.db.raw, &bed.db.tenant);
    listed.into_iter().map(|c| c.id).collect()
}

/// Make a new index key of the default tenant.
fn rotate(bed: &Bed<'_>) {
    bed.keys.sealer(DEFAULT_TENANT).rotate_index();
}

/// Run `f` on a second handle of the store when the `n`th fresh lookup of this process begins,
/// counted from 1. Lookups that `f` makes are not counted.
fn at_lookup(bed: &Bed<'_>, n: usize, f: impl Fn(&Db) + Send + Sync + 'static) {
    let (other, f) = (Arc::new(bed.f.open_second(&bed.db)), Arc::new(f));
    let (seen, inside) = (AtomicUsize::new(0), AtomicBool::new(false));
    bed.keys.on_call(move |_, call| {
        if !matches!(call, Call::Lookup { fresh: true }) || inside.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if seen.fetch_add(1, Ordering::SeqCst) + 1 == n {
            let (other, f) = (other.clone(), f.clone());
            elsewhere(move || {
                f(&other);
                Ok(())
            })
            .expect("the other process");
        }
        inside.store(false, Ordering::SeqCst);
        Ok(())
    });
}

fn fails(kind: SealingFault) -> AuditError {
    AuditError::Sealing {
        kind,
        detail: "the test says so".into(),
    }
}

/// Every call that needs a key fails from now on.
fn go_down(bed: &Bed<'_>) {
    bed.keys.on_call(|_, _| Err(unavailable("no answer")));
}

/// The ids of what a call on a user's connections had deleted when it failed, how many stay that
/// may be the user's, and why it failed.
fn deleted_in_part<T: std::fmt::Debug>(
    got: Result<T, AuditError>,
) -> (Vec<String>, Option<usize>, Result<(), AuditError>) {
    match got {
        Err(AuditError::ConnectionsDeletedInPart {
            deleted,
            left,
            error,
        }) => (ids_of(&deleted), left, Err(*error)),
        other => panic!("not deleted in part: {other:?}"),
    }
}

/// The names the marks give their content.
fn says_nothing(text: &str) {
    assert!(!text.contains("MARK-"), "{text}");
}

on_both!(
    a_value_opens_in_its_own_cell_only,
    a_clear_value_is_never_read,
    a_row_with_another_users_tag_is_refused,
    one_user_key_at_two_issuers_is_two_users,
    a_row_of_one_provider_is_none_of_another,
    a_tag_in_another_tenants_row_reaches_no_other_tenant,
    an_older_value_of_the_same_connection_opens,
    nothing_is_stored_or_said_in_clear,
    a_store_with_no_keys_reads_none_and_can_delete,
    a_list_opens_no_credential,
    a_list_does_not_name_the_column_of_the_credential,
    a_page_and_a_step_have_a_most,
    only_the_sealing_keys_are_got_ready_for_a_store_to_come,
    a_list_shows_a_connection_whose_user_does_not_open,
    a_user_is_found_under_every_index_key,
    a_sign_in_under_a_new_key_during_another_leaves_the_later_one,
    a_sign_in_under_a_new_key_after_another_leaves_the_later_one,
    a_read_does_not_miss_a_sign_in_under_a_new_key,
    a_read_of_two_rows_takes_the_later_one,
    a_sign_in_under_a_new_key_during_the_deletion_is_deleted,
    index_keys_that_keep_changing_are_an_error,
    a_sign_in_that_cannot_look_again_is_taken_back,
    one_index_key_that_cannot_be_used_fails_a_sign_in_and_a_read,
    one_index_key_that_cannot_be_used_does_not_stop_the_deletion,
    a_users_connections_are_looked_for_page_by_page,
    connections_that_do_not_open_stay_and_are_counted,
    a_deletion_that_cannot_look_again_is_no_success,
    with_no_key_service_nothing_is_written,
    a_dropped_key_is_got_ready_again_once,
    no_lock_is_held_while_a_key_is_used,
);

/// Each column is sealed. The value of another row, of another tenant, of another column of the
/// row and of another table does not open in its place, nor does one that was changed: the read
/// is refused, and names no content.
fn a_value_opens_in_its_own_cell_only(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let b = B.connect(&bed.db, LAB, "token").unwrap();
    let theirs = A
        .connect(&bed.db.in_tenant(OTHER_TENANT), HUB, "token")
        .unwrap();
    // A user's lease and its limits hold a tag and values of other tables.
    A.issue(&bed.db);
    bed.db
        .leases
        .record_hop_limits(&A.root(), &A.hop_limits())
        .unwrap();
    let elsewhere = |column: &str| match column {
        "user_tag" => bed.text("SELECT max(subject) FROM lease_subjects"),
        _ => bed.text("SELECT limits FROM hop_limits"),
    };
    for c in columns() {
        let own = cell(&bed, &a.id, c.column);
        says_nothing(&own);
        let mut moved = vec![
            ("another row", cell(&bed, &b.id, c.column)),
            ("another tenant", cell(&bed, &theirs.id, c.column)),
            ("another table", elsewhere(c.column)),
        ];
        match c.column {
            "user_info" => moved.push(("another column", cell(&bed, &a.id, "credential"))),
            "credential" => moved.push(("another column", cell(&bed, &a.id, "user_info"))),
            _ => {}
        }
        if c.column != "user_tag" {
            // The last letter or digit but two is inside the ciphertext.
            let at = own.rfind(|ch: char| ch.is_ascii_alphanumeric()).unwrap() - 2;
            let mut changed = own.clone();
            changed.replace_range(at..=at, if &own[at..=at] == "A" { "B" } else { "A" });
            moved.push(("a change", changed));
        }
        for (from, text) in moved {
            assert!(!text.is_empty() && text != own, "{c} from {from}");
            set(&bed, &a.id, c.column, &text);
            let got = A.token(&bed.db, HUB);
            let (own_list, one) = (A.own(&bed.db), by_id(&bed, &a.id));
            if c.column == "user_tag" {
                // The user is looked for by the tag, so the row is not found. That it is not
                // given to the user of the other tag is another test. By its id it is found, and
                // says whose it is, which is sealed in it.
                assert!(matches!(got, Ok(None)), "{c} from {from}: {got:?}");
                assert_eq!(own_list.unwrap(), [], "{c} from {from}");
                assert!(matches!(one, Ok(Some(c)) if c.user == A.user()));
            } else {
                assert!(is_refused(&got), "{c} from {from}: {got:?}");
                assert!(is_refused(&one), "{c} from {from}: {one:?}");
                // The user's own list opens the user and no credential.
                let refused = c.column == "user_info";
                assert_eq!(is_refused(&own_list), refused, "{c} from {from}");
                assert_eq!(own_list.is_ok(), !refused, "{c} from {from}");
                says_nothing(&format!("{got:?} {one:?} {own_list:?}"));
            }
            set(&bed, &a.id, c.column, &own);
        }
        assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("token"));
    }
}

/// A clear value is refused also while the clear values of the tenant's other tables are read:
/// there was never one here. The table refuses to hold it, so this is a row changed past its
/// checks as well as its guards.
fn a_clear_value_is_never_read(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let no_checks = |sql: &str| {
        let off = if f.name() == "sqlite" {
            format!("PRAGMA ignore_check_constraints = ON; {sql}; PRAGMA ignore_check_constraints = OFF")
        } else {
            format!(
                "ALTER TABLE user_connections DROP CONSTRAINT IF EXISTS \
                 user_connections_credential_check; ALTER TABLE user_connections \
                 DROP CONSTRAINT IF EXISTS user_connections_user_info_check; {sql}"
            )
        };
        bed.f.exec_past_the_guards(&bed.db, &off);
    };
    let clear = [
        (
            "credential",
            r#"{"data":{},"kind":"refresh_token","provider":"github","token":"x"}"#.to_owned(),
        ),
        (
            "user_info",
            format!(
                r#"{{"issuer":"{}","ix":"ix-1","provider":"github","user_key":"{}"}}"#,
                A.of("issuer"),
                A.of("user")
            ),
        ),
    ];
    for (column, text) in clear {
        let own = cell(&bed, &a.id, column);
        no_checks(&format!(
            "UPDATE user_connections SET {column} = '{text}' WHERE id = '{}'",
            a.id
        ));
        assert_eq!(cell(&bed, &a.id, column), text);
        let got = A.token(&bed.db, HUB);
        assert!(is_refused(&got), "{column}: {got:?}");
        assert!(is_refused(&by_id(&bed, &a.id)), "{column}");
        assert_eq!(is_refused(&A.own(&bed.db)), column == "user_info");
        says_nothing(&format!("{got:?}"));
        set(&bed, &a.id, column, &own);
        assert!(A.token(&bed.db, HUB).unwrap().is_some());
    }
}

/// Whoever writes the table can put a user's tag on another user's row. The row is then found for
/// that user and refused, since the user in it is another one: a credential is never given to
/// another user.
fn a_row_with_another_users_tag_is_refused(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let b = B.connect(&bed.db, LAB, "token").unwrap();
    set(&bed, &a.id, "user_tag", &cell(&bed, &b.id, "user_tag"));
    let got = B.token(&bed.db, HUB);
    assert!(is_refused(&got), "{got:?}");
    says_nothing(&format!("{got:?}"));
    // Nor is it in that user's own list, which fails and does not leave it out. By its id the
    // row is that of the user in it.
    let got = B.own(&bed.db);
    assert!(is_refused(&got), "{got:?}");
    says_nothing(&format!("{got:?}"));
    assert_eq!(by_id(&bed, &a.id).unwrap().unwrap().user, A.user());
    // The same user key at another issuer is another user too.
    let twin = ConnectionUser::new(B.of("issuer"), A.of("user")).unwrap();
    let ready = attenuo_audit::value_seal::TenantSealer::lookup_tags(
        &bed.keys.sealer(DEFAULT_TENANT),
        attenuo_audit::seal::TagField::User,
        &serde_json::json!([twin.issuer(), twin.key()]).to_string(),
        true,
    );
    set(&bed, &a.id, "user_tag", &ready.unwrap()[0]);
    let got = bed.db.raw.user_connection(&bed.db.tenant, HUB, &twin);
    assert!(is_refused(&got), "{got:?}");
    let got = bed.db.raw.connections_of_user(&bed.db.tenant, &twin);
    assert!(is_refused(&got), "{got:?}");
    says_nothing(&format!("{got:?}"));
}

/// A user is the key and the issuer that gave it. Two issuers can give the same key, to two
/// people: each reads, lists and deletes the connections of their own, also when an index key is
/// out and the deletion goes by the user that is sealed in each row.
fn one_user_key_at_two_issuers_is_two_users(f: &dyn Factory) {
    for fault in [None, Some(SealingFault::Withdrawn)] {
        let bed = Bed::new(f);
        let (s, t) = (&bed.db.raw, &bed.db.tenant);
        let users = [A, B].map(|m| ConnectionUser::new(m.of("issuer"), "one-key").unwrap());
        let [mine, theirs] = &users;
        assert!(mine.key() == theirs.key() && mine != theirs);
        for (who, token) in users.iter().zip(["mine", "theirs"]) {
            for provider in [HUB, LAB] {
                let put = s.put_user_connection(t, id(), provider, who, &credential(token), t0());
                assert_eq!(put.unwrap().replaced, []);
            }
        }
        let token = |who: &ConnectionUser| {
            let got = s.user_connection(t, HUB, who).unwrap()?;
            assert_eq!(got.user, *who);
            Some(got.credential.unwrap().token().to_owned())
        };
        let own = |who: &ConnectionUser| {
            let own = s.connections_of_user(t, who).unwrap();
            own.into_iter().map(|c| c.at.id).collect::<Vec<_>>()
        };
        assert_eq!(token(mine).as_deref(), Some("mine"));
        assert_eq!(token(theirs).as_deref(), Some("theirs"));
        let (my_own, their_own) = (own(mine), own(theirs));
        assert_eq!((my_own.len(), their_own.len()), (2, 2));
        assert!(my_own.iter().all(|id| !their_own.contains(id)));

        rotate(&bed);
        let sealer = bed.keys.sealer(DEFAULT_TENANT);
        sealer.break_index("ix-1", fault);
        let mut gone = ids_of(&s.delete_user_connections(t, mine).unwrap());
        gone.sort();
        let mut want = my_own;
        want.sort();
        assert_eq!(gone, want, "{fault:?}");
        sealer.break_index("ix-1", None);
        assert_eq!(token(mine), None);
        assert_eq!(token(theirs).as_deref(), Some("theirs"));
        assert_eq!(own(theirs), their_own);
    }
}

/// The name of the provider is sealed in both values of a row. A row whose clear column names
/// another provider is refused for that one, by its id and in the user's own list, and the list
/// shows it as one that nobody can use. So is a row that was deleted and stored again under the
/// other name, which no guard of the table stops. It takes no new credential of its own provider.
fn a_row_of_one_provider_is_none_of_another(f: &dyn Factory) {
    let bed = Bed::new(f);
    let (s, t) = (&bed.db.raw, &bed.db.tenant);
    let changed = |id: &str| {
        let sql = format!("UPDATE user_connections SET provider = '{LAB}' WHERE id = '{id}'");
        f.exec_past_the_guards(&bed.db, &sql);
    };
    let stored_again = |id: &str| {
        let of = |column| cell(&bed, id, column);
        let row = format!(
            "'{id}', '{LAB}', '{}', '{}', '{}'",
            of("user_tag"),
            of("user_info"),
            of("credential")
        );
        f.exec(
            &bed.db,
            &format!(
                "DELETE FROM user_connections WHERE id = '{id}'; \
                 INSERT INTO user_connections (id, provider, user_tag, user_info, credential, \
                 tenant, state, version, created_at, updated_at) VALUES ({row}, \
                 '{DEFAULT_TENANT}', 'connected', 1, '2026-12-10T00:00:00Z', \
                 '2026-12-10T00:00:00Z')"
            ),
        );
    };
    for to_the_other in [&changed as &dyn Fn(&str), &stored_again] {
        let at = A.connect(&bed.db, HUB, "token").unwrap();
        to_the_other(&at.id);
        assert_eq!(cell(&bed, &at.id, "provider"), LAB);
        assert_eq!(A.token(&bed.db, HUB).unwrap(), None);
        for text in [
            format!("{:?}", A.token(&bed.db, LAB).unwrap_err()),
            format!("{:?}", by_id(&bed, &at.id).unwrap_err()),
            format!("{:?}", A.own(&bed.db).unwrap_err()),
        ] {
            assert!(text.contains("Refused"), "{text}");
            assert!(text.contains("another provider"), "{text}");
            says_nothing(&text);
        }
        let listed = all(&**s, t);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].user, ListedUser::Refused);
        let got = s.replace_connection_credential(t, HUB, &at, &credential("late"), t0());
        assert_eq!(got.unwrap(), ConnectionChange::Gone);
        assert_eq!(ids_of(&A.disconnect(&bed.db).unwrap()), [at.id]);
    }
    // A name is compared as it is written: one in capitals is another provider.
    let at = A.connect(&bed.db, HUB, "token").unwrap();
    let capitals = HUB.to_uppercase();
    f.exec_past_the_guards(
        &bed.db,
        &format!(
            "UPDATE user_connections SET provider = '{capitals}' WHERE id = '{}'",
            at.id
        ),
    );
    assert_eq!(A.token(&bed.db, HUB).unwrap(), None);
    for got in [
        A.token(&bed.db, &capitals).map(drop),
        by_id(&bed, &at.id).map(drop),
    ] {
        assert!(is_refused(&got), "{got:?}");
    }
    assert!(s.delete_connection(t, &at.id).unwrap().is_some());
    // An index key that is out does not make it one that the deletion takes for another user's:
    // it stays and is counted, and goes by its id.
    let at = A.connect(&bed.db, HUB, "token").unwrap();
    changed(&at.id);
    rotate(&bed);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    sealer.break_index("ix-1", Some(SealingFault::Unavailable));
    let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
    assert_eq!((deleted, left), (vec![], Some(1)));
    assert!(is_refused(&why), "{why:?}");
    assert!(s.delete_connection(t, &at.id).unwrap().is_some());
}

/// The same tag in a row of another tenant, which no store writes since each tenant has index keys
/// of its own, still finds nothing across the two: each statement names the tenant, and not the
/// tag alone. A sign-in, a read and a deletion in one tenant leave the other's row.
fn a_tag_in_another_tenants_row_reaches_no_other_tenant(f: &dyn Factory) {
    let bed = Bed::new(f);
    let mine = A.connect(&bed.db, HUB, "mine").unwrap();
    let theirs = A
        .connect(&bed.db.in_tenant(OTHER_TENANT), HUB, "theirs")
        .unwrap();
    set(
        &bed,
        &theirs.id,
        "user_tag",
        &cell(&bed, &mine.id, "user_tag"),
    );
    let gone = bed
        .db
        .raw
        .delete_connection(&bed.db.tenant, &mine.id)
        .unwrap();
    assert_eq!(gone.unwrap().id, mine.id);
    assert_eq!(A.token(&bed.db, HUB).unwrap(), None);
    assert_eq!(A.own(&bed.db).unwrap(), []);
    assert_eq!(A.disconnect(&bed.db).unwrap(), []);
    // Under a new key too, whose second look deletes older rows.
    A.connect(&bed.db, HUB, "again").unwrap();
    rotate(&bed);
    let last = A.connect(&bed.db, HUB, "again").unwrap();
    assert_eq!(ids_of(&A.disconnect(&bed.db).unwrap()), [last.id]);
    assert_eq!(cell(&bed, &theirs.id, "state"), "connected");
}

/// The limit of sealing (ADR-0040 section 1, "Rollback of a sealed cell"), for a credential:
/// whoever writes the database can put an older one of the same connection back, and it opens. A
/// refresh token the provider replaces at each use is then one it refuses, and one it does not
/// replace is as good as the newest. The older user of a row is the same user.
fn an_older_value_of_the_same_connection_opens(f: &dyn Factory) {
    let bed = Bed::new(f);
    let one = A.connect(&bed.db, HUB, "old").unwrap();
    let old = cell(&bed, &one.id, "credential");
    let two = A.refresh(&bed.db, &one, "new").unwrap();
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("new"));
    set(&bed, &one.id, "credential", &old);
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("old"));
    let got = bed.db.raw.user_connection(&bed.db.tenant, HUB, &A.user());
    assert_eq!(
        got.unwrap().unwrap().at,
        two,
        "nothing says that it is older"
    );
    // A connection made anew is another row, which no value of this one opens in.
    let new = A.connect(&bed.db, HUB, "again").unwrap();
    set(&bed, &new.id, "credential", &old);
    assert!(is_refused(&A.token(&bed.db, HUB)));
}

/// Nothing of a user or a token is anywhere in the database, in SQLite's file, its log and its
/// journal or in any row on Postgres: not after a sign-in, a change of the credential, a second
/// sign-in, a mark and a deletion. No log line, no error and no `Debug` form holds any either.
fn nothing_is_stored_or_said_in_clear(f: &dyn Factory) {
    let bed = Bed::new(f);
    let clean = |when: &str| {
        let dump = f.dump(&bed.db);
        for what in ["MARK-", "scope-of", "refresh_token"] {
            assert!(!dump.contains(what), "{when}: {what} is stored in clear");
        }
    };
    let ((), log) = logged(|| {
        let one = A.connect(&bed.db, HUB, "one").unwrap();
        B.connect(&bed.db, HUB, "one").unwrap();
        // What the search finds: the provider and the id are clear.
        let dump = f.dump(&bed.db);
        assert!(dump.contains(&one.id) && dump.contains(HUB));
        let sealed = cell(&bed, &one.id, "credential");
        let ciphertext = sealed.split('"').nth(3).unwrap();
        assert!(ciphertext.len() > 100 && dump.contains(ciphertext));
        clean("a sign-in");
        let two = A.refresh(&bed.db, &one, "two").unwrap();
        clean("a replacement");
        let read = bed.db.raw.user_connection(&bed.db.tenant, HUB, &A.user());
        assert!(read.is_ok());
        let listed = all(&*bed.db.raw, &bed.db.tenant);
        assert_eq!(listed.len(), 2);
        says_nothing(&format!("{read:?} {listed:?} {two:?}"));
        let (one, own) = (by_id(&bed, &one.id).unwrap(), A.own(&bed.db).unwrap());
        assert!(one.is_some() && own.len() == 1);
        says_nothing(&format!("{one:?} {own:?}"));
        says_nothing(&format!("{:?} {:?}", A.user(), credential(&A.of("x"))));
        A.connect(&bed.db, HUB, "three").unwrap();
        clean("a second sign-in");
        let at = B.connect(&bed.db, HUB, "two").unwrap();
        let marked = bed
            .db
            .raw
            .mark_connection_sign_in_needed(&bed.db.tenant, &at, t0());
        assert!(matches!(marked, Ok(ConnectionChange::Done(_))));
        clean("a mark");
        let gone = A.disconnect(&bed.db).unwrap();
        assert_eq!(gone.len(), 1);
        says_nothing(&format!("{gone:?}"));
        clean("a deletion");
        // The errors, of a key that cannot be had and of one that is damaged.
        let four = A.connect(&bed.db, HUB, "four").unwrap();
        go_down(&bed);
        for e in [
            by_id(&bed, &four.id).unwrap_err(),
            A.own(&bed.db).unwrap_err(),
            A.connect(&bed.db, HUB, "five").unwrap_err(),
            A.token(&bed.db, HUB).unwrap_err(),
            A.disconnect(&bed.db).unwrap_err(),
        ] {
            says_nothing(&format!("{e} {e:?}"));
        }
        bed.keys.no_hook();
        bed.keys
            .sealer(DEFAULT_TENANT)
            .break_index("ix-1", Some(SealingFault::Refused));
        A.connect(&bed.db, HUB, "six").unwrap_err();
        bed.keys.on_call(|_, call| match call {
            Call::Open(..) => Err(unavailable("no answer")),
            _ => Ok(()),
        });
        let e = A.disconnect(&bed.db).unwrap_err();
        says_nothing(&format!("{e} {e:?}"));
        clean("errors");
    });
    says_nothing(&log);
    assert!(!log.contains("scope-of"), "{log}");
}

/// A process that was given no keys for the tenant opens nothing and writes nothing sealed or
/// clear. It lists the connections without their users, and an operator can delete them there.
fn a_store_with_no_keys_reads_none_and_can_delete(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let b = B.connect(&bed.db, HUB, "token").unwrap();
    A.connect(&bed.db, LAB, "token").unwrap();
    let without = f.open_unsealed(&bed.db);
    let before = f.value(&bed.db, "SELECT max(credential) FROM user_connections");
    let not_configured = |e: AuditError| {
        assert!(
            matches!(
                e,
                AuditError::Sealing {
                    kind: SealingFault::NotConfigured,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.to_string().contains("[encryption]"), "{e}");
        says_nothing(&format!("{e} {e:?}"));
    };
    not_configured(A.connect(&without, HUB, "other").unwrap_err());
    not_configured(A.token(&without, HUB).unwrap_err());
    not_configured(A.disconnect(&without).unwrap_err());
    not_configured(A.own(&without).unwrap_err());
    let (s, t) = (&without.raw, &without.tenant);
    not_configured(s.connection_by_id(t, &a.id).unwrap_err());
    not_configured(s.ready_to_store_connection(t).unwrap_err());
    let other = credential("other");
    let got = s.replace_connection_credential(t, HUB, &a, &other, t0());
    not_configured(got.unwrap_err());
    let after = f.value(&bed.db, "SELECT max(credential) FROM user_connections");
    assert_eq!(before, after);
    let listed = all(&**s, t);
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|c| c.user == ListedUser::KeyUnusable));
    let marked = s.mark_connection_sign_in_needed(t, &a, t0());
    assert!(matches!(marked, Ok(ConnectionChange::Done(_))));
    assert!(s.delete_connection(t, &b.id).unwrap().is_some());
    assert_eq!(delete_provider(&**s, t, HUB), [a.id]);
    assert_eq!(A.token(&bed.db, LAB).unwrap().as_deref(), Some("token"));
}

/// A list says who has a connection and whether it works, and never touches a credential: no key
/// is asked for one, one that is damaged is listed as any other, and the answer is the same
/// whatever the credential. So does the list of a user's own.
fn a_list_opens_no_credential(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let seen: Arc<Mutex<Vec<Call>>> = Arc::default();
    let calls = seen.clone();
    bed.keys.on_call(move |_, call| {
        calls.lock().unwrap().push(call.clone());
        Ok(())
    });
    let list = || {
        bed.db
            .raw
            .list_connections(&bed.db.tenant, None, 10)
            .unwrap()
    };
    let before = list();
    let opened = Call::Open("user_connections".into(), "user_info".into());
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&opened));
    seen.lock().unwrap().clear();
    let own = A.own(&bed.db).unwrap();
    let look = Call::Lookup { fresh: true };
    assert_eq!(*seen.lock().unwrap(), [look.clone(), look, opened]);
    assert_eq!((&own[0].at, own[0].provider.as_str()), (&a, HUB));
    assert_eq!(before.connections[0].user, ListedUser::Known(A.user()));
    assert_eq!(before.connections[0].state, ConnectionState::Connected);
    set(&bed, &a.id, "credential", r#"{"ct":"AA"}"#);
    assert_eq!(list(), before);
    assert_eq!(A.own(&bed.db).unwrap(), own);
    says_nothing(&format!("{before:?}"));
}

/// The statements of both lists do not name the column of the credential: they work where it has
/// another name, and a read of the connection does not.
fn a_list_does_not_name_the_column_of_the_credential(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.connect(&bed.db, HUB, "token").unwrap();
    let list = || all(&*bed.db.raw, &bed.db.tenant);
    let before = (list(), A.own(&bed.db).unwrap());
    assert_eq!((before.0.len(), before.1.len()), (1, 1));
    let rename = |from: &str, to: &str| {
        f.exec(
            &bed.db,
            &format!("ALTER TABLE user_connections RENAME COLUMN {from} TO {to}"),
        );
    };
    rename("credential", "hidden");
    assert_eq!((list(), A.own(&bed.db).unwrap()), before);
    assert!(A.token(&bed.db, HUB).is_err(), "nothing was renamed");
    rename("hidden", "credential");
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("token"));
}

/// No page and no step has more than the most there is, whatever was asked for.
fn a_page_and_a_step_have_a_most(f: &dyn Factory) {
    let bed = Bed::new(f);
    let (s, t) = (&bed.db.raw, &bed.db.tenant);
    A.connect(&bed.db, HUB, "token").unwrap();
    // As many rows as it takes, made of the one.
    let hex = match f.name() {
        "postgres" => "lpad(to_hex(n), 32, '0')",
        _ => "printf('%032x', n)",
    };
    f.exec(
        &bed.db,
        &format!(
            "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n <= {max}) \
             INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
             credential, state, version, created_at, updated_at) \
             SELECT tenant, {hex}, provider, 't1:' || {hex}, user_info, credential, state, \
             version, created_at, updated_at FROM c CROSS JOIN user_connections",
            max = MAX_CONNECTIONS_DELETED.max(MAX_CONNECTIONS_LISTED)
        ),
    );
    let most = MAX_CONNECTIONS_LISTED;
    let page = s.list_connections(t, None, usize::MAX).unwrap();
    assert_eq!(page.connections.len(), most, "{}", f.name());
    let rest = s.list_connections(t, page.next.as_deref(), most + 1);
    let rest = rest.unwrap();
    assert_eq!((rest.connections.len(), rest.next), (2, None));
    let step = |limit| {
        let step = s.delete_provider_connections(t, HUB, limit).unwrap();
        (step.deleted.len(), step.more)
    };
    let most = MAX_CONNECTIONS_DELETED;
    assert_eq!(step(usize::MAX), (most, true), "{}", f.name());
    assert_eq!(step(most + 1), (2, false), "{}", f.name());
}

/// Whether a connection could be stored takes the keys to seal with, for the tenant that is asked
/// about, and looks nobody up: an index key that is out of use does not matter. It writes no
/// connection, and it is no promise: a key that goes out right after it fails the write.
fn only_the_sealing_keys_are_got_ready_for_a_store_to_come(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let rows = "SELECT string_agg(id || version || credential, ' ' ORDER BY id) \
                FROM user_connections";
    let before = bed.text(rows);
    rotate(&bed);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    sealer.break_index("ix-1", Some(SealingFault::Withdrawn));
    let theirs = TenantId::parse(OTHER_TENANT).unwrap();
    let seen: Arc<Mutex<Vec<(String, Call)>>> = Arc::default();
    let calls = seen.clone();
    bed.keys.on_call(move |tenant, call| {
        calls
            .lock()
            .unwrap()
            .push((tenant.to_owned(), call.clone()));
        if tenant == OTHER_TENANT {
            return Err(unavailable("no answer"));
        }
        Ok(())
    });
    let ready = |t: &TenantId| bed.db.raw.ready_to_store_connection(t);
    ready(&bed.db.tenant).unwrap();
    let asked = [(DEFAULT_TENANT.to_owned(), Call::Prepare)];
    assert_eq!(*seen.lock().unwrap(), asked);
    assert!(is_unavailable(&ready(&theirs)));
    assert_eq!(bed.text(rows), before);
    go_down(&bed);
    let got = bed.db.raw.replace_connection_credential(
        &bed.db.tenant,
        HUB,
        &a,
        &credential("late"),
        t0(),
    );
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(bed.text(rows), before);
}

/// A connection whose user cannot be opened is listed with why: its key cannot be had, or what
/// is stored is not a value of the row. The others are listed as ever, the log names no user,
/// and a key that cannot be had is asked for once, not for each row.
fn a_list_shows_a_connection_whose_user_does_not_open(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let b = B.connect(&bed.db, HUB, "token").unwrap();
    B.connect(&bed.db, LAB, "token").unwrap();
    let users = || {
        let listed = all(&*bed.db.raw, &bed.db.tenant);
        let find = |id: &str| listed.iter().find(|c| c.id == id).unwrap().user.clone();
        (listed.len(), find(&a.id), find(&b.id))
    };
    let known = |m: Mark| ListedUser::Known(m.user());
    let own = cell(&bed, &a.id, "user_info");
    set(&bed, &a.id, "user_info", &cell(&bed, &b.id, "user_info"));
    let (got, log) = logged(users);
    assert_eq!(got, (3, ListedUser::Refused, known(B)));
    assert!(log.contains("are refused") && log.contains(&a.id), "{log}");
    says_nothing(&log);
    set(&bed, &a.id, "user_info", &own);
    // A data key that the key service refuses is as good as damaged: it does not come back.
    for (fault, want) in [
        (SealingFault::KeyRefused, ListedUser::Refused),
        (SealingFault::Refused, ListedUser::Refused),
        (SealingFault::Withdrawn, ListedUser::KeyUnusable),
    ] {
        bed.keys.on_call(move |_, _| Err(fails(fault)));
        assert_eq!(users(), (3, want.clone(), want), "{fault:?}");
    }
    go_down(&bed);
    let calls = bed.keys.calls();
    let (page, log) = logged(|| bed.db.raw.list_connections(&bed.db.tenant, None, 10));
    let page = page.unwrap();
    let line = log.lines().find(|l| l.contains("without their users"));
    let line = line.unwrap_or_else(|| panic!("nothing is logged: {log}"));
    assert!(
        line.contains("WARN") && line.contains("no answer"),
        "{line}"
    );
    says_nothing(&log);
    assert_eq!(page.connections.len(), 3);
    assert!(page
        .connections
        .iter()
        .all(|c| c.user == ListedUser::KeyUnusable));
    assert_eq!(
        bed.keys.calls(),
        calls + 1,
        "the one data key is asked for once"
    );
    bed.keys.no_hook();
    assert_eq!(users(), (3, known(A), known(B)));
}

/// A user whose connections were stored under three index keys has all of them found: each is
/// read, a new sign-in takes the place of one under any of them, and the deletion takes all, with
/// nobody else's.
fn a_user_is_found_under_every_index_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let providers = ["one", "two", "three"];
    for (i, provider) in providers.iter().enumerate() {
        if i > 0 {
            rotate(&bed);
        }
        A.connect(&bed.db, provider, provider).unwrap();
        B.connect(&bed.db, provider, "theirs").unwrap();
    }
    let tags = "SELECT CAST(count(DISTINCT user_tag) AS TEXT) FROM user_connections";
    assert_eq!(bed.text(tags), "6");
    // Also by a process that knows only the oldest key until it looks again.
    let second = f.open_second(&bed.db);
    bed.keys.remember(1);
    assert_eq!(A.providers(&second), ["one", "three", "two"], "by name");
    for provider in providers {
        assert_eq!(
            A.token(&second, provider).unwrap().as_deref(),
            Some(provider)
        );
    }
    A.connect(&second, "one", "again").unwrap();
    assert_eq!(bed.count("user_connections"), "6", "it replaced the first");
    assert_eq!(A.token(&bed.db, "one").unwrap().as_deref(), Some("again"));
    let old = "SELECT CAST(count(DISTINCT user_tag) AS TEXT) FROM user_connections";
    assert_eq!(bed.text(old), "5", "under the newest key");
    // Under all three again, with the sign-in of a user that stays.
    A.connect(&bed.db, "four", "four").unwrap();
    assert_eq!(A.disconnect(&second).unwrap().len(), 4);
    assert_eq!(bed.count("user_connections"), "3");
    for provider in providers {
        assert_eq!(A.token(&bed.db, provider).unwrap(), None);
        assert_eq!(
            B.token(&bed.db, provider).unwrap().as_deref(),
            Some("theirs")
        );
    }
}

/// Another process stores a connection of the user under an index key it made after this one
/// read the keys, and before this one's transaction. Neither transaction sees the other's row.
/// This one is the later: it finds the other's when it looks again, deletes it, and says that it
/// replaced it.
fn a_sign_in_under_a_new_key_during_another_leaves_the_later_one(f: &dyn Factory) {
    let bed = Bed::new(f);
    let other = f.open_second(&bed.db);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    B.connect(&bed.db, HUB, "theirs").unwrap();
    A.connect(&bed.db, LAB, "elsewhere").unwrap();
    let first: Arc<Mutex<Option<ConnectionRef>>> = Arc::default();
    let told = first.clone();
    bed.keys.after_next_lookup(move || {
        elsewhere(move || {
            sealer.rotate_index();
            *told.lock().unwrap() = Some(A.connect(&other, HUB, "first")?);
            Ok(())
        })
        .expect("the other process");
    });
    let PutConnection { at, replaced } = A.put(&bed.db, HUB, "second").unwrap();
    let first = first.lock().unwrap().take().unwrap();
    assert_eq!(ids_of(&replaced), [first.id]);
    assert_eq!(bed.keys.sealer(DEFAULT_TENANT).index_id(), "ix-2");
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("second"));
    assert_eq!(ids(&bed).len(), 3, "one of the user there");
    assert!(ids(&bed).contains(&at.id));
    assert_eq!(A.token(&bed.db, LAB).unwrap().as_deref(), Some("elsewhere"));
    assert_eq!(B.token(&bed.db, HUB).unwrap().as_deref(), Some("theirs"));
}

/// The other process signs the user in after this one's transaction, before it looks again: the
/// later row is under a key this one learns of only then, and it is left. This one's row was
/// deleted by the other's, so its answer names a connection that is gone.
fn a_sign_in_under_a_new_key_after_another_leaves_the_later_one(f: &dyn Factory) {
    let bed = Bed::new(f);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    at_lookup(&bed, 2, move |other| {
        sealer.rotate_index();
        A.connect(other, HUB, "second").unwrap();
    });
    let first = A.connect(&bed.db, HUB, "first").unwrap();
    bed.keys.no_hook();
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("second"));
    let left = ids(&bed);
    assert_eq!(left.len(), 1);
    assert!(!left.contains(&first.id));
}

/// The user signs in anew under a new key while a read looks: the row the read could find is
/// gone, and the new one is under a key it did not know. It looks again and answers the new one,
/// never that the user has none.
fn a_read_does_not_miss_a_sign_in_under_a_new_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let old = A.connect(&bed.db, HUB, "old").unwrap();
    let new_one = |token: &'static str| {
        let other = f.open_second(&bed.db);
        let sealer = bed.keys.sealer(DEFAULT_TENANT);
        bed.keys.after_next_lookup(move || {
            elsewhere(move || {
                sealer.rotate_index();
                A.connect(&other, HUB, token).map(drop)
            })
            .expect("the other process");
        });
    };
    new_one("new");
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("new"));
    // So does the list of the user's own.
    let new = ids(&bed);
    new_one("newer");
    let own = A.own(&bed.db).unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(ids(&bed), [own[0].at.id.as_str()]);
    assert!(own[0].at.id != old.id && !new.contains(&own[0].at.id));
}

/// Two connections of `A` at [`HUB`] beside each other, `earlier` and then `later`: what a
/// process leaves that stops after its transaction and before it looks at the keys again, while
/// another one signed the user in under a new key. The clock of the later one was behind.
fn two_rows(bed: &Bed<'_>) {
    let (other, stopping) = (bed.f.open_second(&bed.db), bed.f.open_second(&bed.db));
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    let stop = Arc::new(AtomicBool::new(false));
    let told = stop.clone();
    bed.keys.after_next_lookup(move || {
        elsewhere(move || {
            sealer.rotate_index();
            A.connect(&other, HUB, "earlier").map(drop)
        })
        .expect("the other process");
        told.store(true, Ordering::SeqCst);
    });
    bed.keys.on_call(move |_, _| {
        assert!(!stop.swap(false, Ordering::SeqCst), "the process stops");
        Ok(())
    });
    let stopped = std::thread::spawn(move || A.connect(&stopping, HUB, "later").map(drop));
    assert!(stopped.join().is_err());
    bed.keys.no_hook();
    assert_eq!(bed.count("user_connections"), "2");
    bed.f.exec_past_the_guards(
        &bed.db,
        "UPDATE user_connections SET created_at = '2020-01-01T00:00:00Z', \
         updated_at = '2020-01-01T00:00:00Z' \
         WHERE position = (SELECT max(position) FROM user_connections)",
    );
    let order = |by: &str| {
        bed.text(&format!(
            "SELECT id FROM user_connections ORDER BY {by} DESC LIMIT 1"
        ))
    };
    assert_ne!(order("position"), order("created_at"));
}

/// Two rows of a user, which only a process that stopped can leave, do not confuse: a read
/// answers the later sign-in, though its key is the older one, and so does the list of the user's
/// own. The next sign-in replaces both and says so, and the deletion takes both.
fn a_read_of_two_rows_takes_the_later_one(f: &dyn Factory) {
    let bed = Bed::new(f);
    two_rows(&bed);
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("later"));
    let got = bed.db.raw.user_connection(&bed.db.tenant, HUB, &A.user());
    let later = got.unwrap().unwrap().at;
    let own = A.own(&bed.db).unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].at, later);
    let last = bed.text("SELECT CAST(max(position) AS TEXT) FROM user_connections");
    assert_eq!(own[0].position.to_string(), last);
    let both = ids(&bed);
    // The list of all has the older one too, after it.
    let store = &bed.db.raw;
    let all = store.all_connections_of_user(&bed.db.tenant, &A.user());
    let all = all.unwrap();
    assert_eq!(all[0], own[0]);
    assert!(all.len() == 2 && all[1].position < all[0].position);
    assert!(all.iter().all(|c| both.contains(&c.at.id)));
    let put = A.put(&bed.db, HUB, "again").unwrap();
    assert_eq!(ids_of(&put.replaced), both);
    assert_eq!(bed.count("user_connections"), "1");
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("again"));

    let bed = Bed::new(f);
    two_rows(&bed);
    let both = ids(&bed);
    assert_eq!(ids_of(&A.disconnect(&bed.db).unwrap()), both);
    assert_eq!(bed.count("user_connections"), "0");
}

/// Another process signs the user in at a second provider, under a key made after the deletion
/// read the keys. The deletion looks again and takes it. A sign-in after its last look stays:
/// the caller has to end those first.
fn a_sign_in_under_a_new_key_during_the_deletion_is_deleted(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.connect(&bed.db, HUB, "token").unwrap();
    B.connect(&bed.db, HUB, "theirs").unwrap();
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    // Before the second read of the keys, so after the first pass over the rows.
    at_lookup(&bed, 2, move |other| {
        sealer.rotate_index();
        A.connect(other, LAB, "late").unwrap();
    });
    let gone = A.disconnect(&bed.db).unwrap();
    let providers: Vec<&str> = gone.iter().map(|c| c.provider.as_str()).collect();
    assert_eq!(providers, [HUB, LAB]);
    bed.keys.no_hook();
    assert_eq!(bed.count("user_connections"), "1");
    assert_eq!(B.token(&bed.db, HUB).unwrap().as_deref(), Some("theirs"));
}

/// With a new index key at every read of the keys, no method can know that it saw every row, and
/// each gives up with an error. The sign-in takes its row back.
fn index_keys_that_keep_changing_are_an_error(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, LAB, "token").unwrap();
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    bed.keys.on_call(move |_, call| {
        if matches!(call, Call::Lookup { .. }) {
            sealer.rotate_index();
        }
        Ok(())
    });
    let got = A.connect(&bed.db, HUB, "token");
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(bed.count("user_connections"), "1");
    let got = A.token(&bed.db, LAB);
    assert!(is_unavailable(&got), "{got:?}");
    let got = A.own(&bed.db);
    assert!(is_unavailable(&got), "{got:?}");
    let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
    assert_eq!((deleted, left), (vec![a.id], None));
    assert!(is_unavailable(&why), "{why:?}");
}

/// A sign-in whose second look at the keys fails cannot know that an older connection of the user
/// is not beside the new one. It takes the new one back and fails. What it replaced stays gone,
/// and the error names it. A deletion of the new one by its id could otherwise bring the older one
/// back.
fn a_sign_in_that_cannot_look_again_is_taken_back(f: &dyn Factory) {
    let bed = Bed::new(f);
    let old = A.connect(&bed.db, HUB, "old").unwrap();
    B.connect(&bed.db, HUB, "theirs").unwrap();
    let second_look_fails = || {
        let lookups = AtomicUsize::new(0);
        bed.keys.on_call(move |_, call| match call {
            Call::Lookup { .. } if lookups.fetch_add(1, Ordering::SeqCst) > 0 => {
                Err(unavailable("the key service went away"))
            }
            _ => Ok(()),
        });
    };
    second_look_fails();
    let (deleted, left, why) = deleted_in_part(A.connect(&bed.db, HUB, "new"));
    assert_eq!((deleted, left), (vec![old.id], None));
    assert!(is_unavailable(&why), "{why:?}");
    // One that replaced nothing has nothing to name.
    second_look_fails();
    let got = A.connect(&bed.db, HUB, "new");
    assert!(is_unavailable(&got), "{got:?}");
    bed.keys.no_hook();
    assert_eq!(A.token(&bed.db, HUB).unwrap(), None);
    assert_eq!(bed.count("user_connections"), "1");
}

/// An index key that cannot be used may have a row of the user under it, which nobody would
/// find: a sign-in, a read and the list of the user's own fail, and say of what kind, and write
/// nothing. By its id a connection is read all the same, since no index key is needed for it.
fn one_index_key_that_cannot_be_used_fails_a_sign_in_and_a_read(f: &dyn Factory) {
    for fault in [
        SealingFault::Unavailable,
        SealingFault::Withdrawn,
        SealingFault::KeyRefused,
        SealingFault::Refused,
    ] {
        let bed = Bed::new(f);
        let a = A.connect(&bed.db, HUB, "token").unwrap();
        rotate(&bed);
        let sealer = bed.keys.sealer(DEFAULT_TENANT);
        sealer.break_index("ix-1", Some(fault));
        let kind = |got: Result<(), AuditError>| match got {
            Err(AuditError::Sealing { kind, .. }) => kind,
            other => panic!("{fault:?}: {other:?}"),
        };
        assert_eq!(kind(A.connect(&bed.db, HUB, "new").map(drop)), fault);
        assert_eq!(kind(A.token(&bed.db, HUB).map(drop)), fault);
        assert_eq!(kind(A.own(&bed.db).map(drop)), fault);
        assert!(by_id(&bed, &a.id).unwrap().unwrap().credential.is_some());
        assert_eq!(bed.count("user_connections"), "1");
        sealer.break_index("ix-1", None);
        assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("token"));
    }
}

/// With one of three index keys out of use, for now or for good, the deletion still takes every
/// connection of the user, those under that key too, and no other user's. The log says that it
/// looked through all of them, and names nobody.
fn one_index_key_that_cannot_be_used_does_not_stop_the_deletion(f: &dyn Factory) {
    for fault in [
        SealingFault::Unavailable,
        SealingFault::Withdrawn,
        SealingFault::KeyRefused,
        SealingFault::Refused,
    ] {
        let bed = Bed::new(f);
        for (i, provider) in ["one", "two", "three"].iter().enumerate() {
            if i > 0 {
                rotate(&bed);
            }
            A.connect(&bed.db, provider, "token").unwrap();
            B.connect(&bed.db, provider, "token").unwrap();
        }
        let theirs = bed.db.in_tenant(OTHER_TENANT);
        A.connect(&theirs, "one", "token").unwrap();
        let sealer = bed.keys.sealer(DEFAULT_TENANT);
        sealer.break_index("ix-2", Some(fault));
        let (deleted, log) = logged(|| A.disconnect(&bed.db).unwrap());
        let mut providers: Vec<&str> = deleted.iter().map(|c| c.provider.as_str()).collect();
        providers.sort_unstable();
        assert_eq!(providers, ["one", "three", "two"], "{fault:?}");
        assert!(log.contains("cannot be used"), "{log}");
        says_nothing(&log);
        sealer.break_index("ix-2", None);
        assert_eq!(ids(&bed).len(), 3, "{fault:?}");
        for provider in ["one", "two", "three"] {
            assert!(B.token(&bed.db, provider).unwrap().is_some(), "{provider}");
        }
        assert!(A.token(&theirs, "one").unwrap().is_some());
    }
}

/// With an index key out of use, the connections that have to be opened are read in pages. Those
/// of the user on every page go, those of others stay, and the ones that do not open are counted
/// over all pages. The error told is that of one that may open later, before one that never will,
/// whichever comes first.
fn a_users_connections_are_looked_for_page_by_page(f: &dyn Factory) {
    let bed = Bed::with(
        f,
        Options {
            connection_page: Some(2),
            ..Options::default()
        },
    );
    let mut at = Vec::new();
    for (who, provider) in [(A, "one"), (B, "one"), (B, "two"), (A, "two"), (B, "three")] {
        at.push(who.connect(&bed.db, provider, "token").unwrap().id);
    }
    at.push(A.connect(&bed.db, "three", "token").unwrap().id);
    rotate(&bed);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    sealer.break_index("ix-1", Some(SealingFault::Withdrawn));
    // Of the first and of the last of them, one never opens and the others may later.
    for damaged in [&at[0], &at[5]] {
        let own = cell(&bed, damaged, "user_info");
        set(&bed, damaged, "user_info", r#"{"ct":"AA"}"#);
        bed.keys.on_call(|_, call| match call {
            Call::Open(..) => Err(unavailable("no answer")),
            _ => Ok(()),
        });
        let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
        assert_eq!((deleted, left), (vec![], Some(6)));
        assert!(is_unavailable(&why), "{why:?}");
        bed.keys.no_hook();
        set(&bed, damaged, "user_info", &own);
    }
    let opens = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| {
        if matches!(call, Call::Open(..)) {
            let n = opens.fetch_add(1, Ordering::SeqCst);
            assert!(n < at.len(), "it reads a connection again");
        }
        Ok(())
    });
    let deleted = A.disconnect(&bed.db).unwrap();
    let providers: Vec<&str> = deleted.iter().map(|c| c.provider.as_str()).collect();
    assert_eq!(providers, ["one", "two", "three"]);
    bed.keys.no_hook();
    sealer.break_index("ix-1", None);
    assert_eq!(bed.count("user_connections"), "3");
    assert_eq!(B.providers(&bed.db), ["one", "three", "two"]);
}

/// While an index key cannot be used, a connection whose user does not open may be one of the
/// user's. It stays, every other one of theirs is deleted, and the answer is an error that says
/// how many stay, never a success. The one that does not open can be deleted by its id.
fn connections_that_do_not_open_stay_and_are_counted(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, "one", "token").unwrap();
    let two = A.connect(&bed.db, "two", "token").unwrap();
    let b = B.connect(&bed.db, "one", "token").unwrap();
    rotate(&bed);
    let three = A.connect(&bed.db, "three", "token").unwrap();
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    sealer.break_index("ix-1", Some(SealingFault::Withdrawn));
    // The value of another user's row: refused, whoever's it is.
    let own = cell(&bed, &a.id, "user_info");
    set(&bed, &a.id, "user_info", &cell(&bed, &b.id, "user_info"));
    let (got, log) = logged(|| A.disconnect(&bed.db));
    let text = got.as_ref().unwrap_err().to_string();
    assert!(
        text.contains("2 deleted") && text.contains("1 of the tenant"),
        "{text}"
    );
    let (deleted, left, why) = deleted_in_part(got);
    let mut went = vec![two.id, three.id];
    went.sort();
    assert_eq!((deleted, left), (went, Some(1)));
    assert!(is_refused(&why), "{why:?}");
    let line = log.lines().find(|l| l.contains("did not finish"));
    let line = line.unwrap_or_else(|| panic!("nothing is logged: {log}"));
    assert!(
        line.contains("ERROR") && line.contains("deleted=2"),
        "{line}"
    );
    says_nothing(&log);
    let mut want = [a.id.clone(), b.id.clone()];
    want.sort();
    assert_eq!(ids(&bed), want);
    // With no data key both stay, and the key is asked for once. One that the key service refuses
    // is no other: the rows may be another user's.
    set(&bed, &a.id, "user_info", &own);
    bed.keys.on_call(|_, call| match call {
        Call::Open(..) => Err(fails(SealingFault::KeyRefused)),
        _ => Ok(()),
    });
    let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
    assert_eq!((deleted, left), (vec![], Some(2)));
    assert!(why.is_err_and(|e| e.is_key_unusable()));
    bed.keys.on_call(|_, call| match call {
        Call::Open(..) => Err(unavailable("no answer")),
        _ => Ok(()),
    });
    let calls = bed.keys.calls();
    let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
    assert_eq!((deleted, left), (vec![], Some(2)));
    assert!(is_unavailable(&why), "{why:?}");
    assert_eq!(
        bed.keys.calls(),
        calls + 3,
        "two reads of the keys and one open"
    );
    bed.keys.no_hook();
    assert_eq!(ids_of(&A.disconnect(&bed.db).unwrap()), [a.id]);
    assert_eq!(ids(&bed), [b.id]);
}

/// A deletion that cannot read which index keys there are changes nothing. When only its second
/// look fails, what it deleted stays deleted, and the answer is an error that names it.
fn a_deletion_that_cannot_look_again_is_no_success(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.connect(&bed.db, HUB, "token").unwrap();
    A.connect(&bed.db, LAB, "token").unwrap();
    let both = ids(&bed);
    go_down(&bed);
    let got = A.disconnect(&bed.db);
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(bed.count("user_connections"), "2");
    let lookups = AtomicUsize::new(0);
    bed.keys
        .on_call(move |_, _| match lookups.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(()),
            _ => Err(unavailable("the key service went away")),
        });
    let (deleted, left, why) = deleted_in_part(A.disconnect(&bed.db));
    assert_eq!((deleted, left), (both, None));
    assert!(is_unavailable(&why), "{why:?}");
    bed.keys.no_hook();
    assert_eq!(A.disconnect(&bed.db).unwrap(), []);
}

/// With no key to be had, everything that needs one fails and changes nothing, and what needs
/// none works and asks for none: a mark, a deletion by id and one by provider.
fn with_no_key_service_nothing_is_written(f: &dyn Factory) {
    let bed = Bed::new(f);
    let a = A.connect(&bed.db, HUB, "token").unwrap();
    let b = B.connect(&bed.db, HUB, "token").unwrap();
    let c = B.connect(&bed.db, LAB, "token").unwrap();
    let rows = "SELECT string_agg(id || version || credential, ' ' ORDER BY id) \
                FROM user_connections";
    let before = bed.text(rows);
    let (s, t) = (&bed.db.raw, &bed.db.tenant);
    go_down(&bed);
    assert!(is_unavailable(&A.connect(&bed.db, HUB, "new")));
    assert!(is_unavailable(&A.connect(&bed.db, LAB, "new")));
    assert!(is_unavailable(&A.token(&bed.db, HUB)));
    assert!(is_unavailable(&A.disconnect(&bed.db)));
    assert!(is_unavailable(&A.own(&bed.db)));
    assert!(is_unavailable(&by_id(&bed, &a.id)));
    assert!(is_unavailable(&s.ready_to_store_connection(t)));
    let new = credential("new");
    let got = s.replace_connection_credential(t, HUB, &a, &new, t0());
    assert!(is_unavailable(&got));
    // The keys to look up with are there, and none to seal with.
    bed.keys.on_call(|_, call| match call {
        Call::Prepare => Err(unavailable("no answer")),
        _ => Ok(()),
    });
    assert!(is_unavailable(&A.connect(&bed.db, HUB, "new")));
    assert!(is_unavailable(&s.ready_to_store_connection(t)));
    assert_eq!(bed.text(rows), before);

    go_down(&bed);
    let calls = bed.keys.calls();
    let marked = s.mark_connection_sign_in_needed(t, &a, t0());
    assert!(matches!(marked, Ok(ConnectionChange::Done(_))));
    assert!(s.delete_connection(t, &b.id).unwrap().is_some());
    assert_eq!(delete_provider(&**s, t, LAB), [c.id]);
    assert_eq!(bed.keys.calls(), calls, "a key was used");
    assert_eq!(ids(&bed), [a.id]);
}

/// A sign-in and a replacement whose key was dropped after it was got ready run again with keys
/// got ready again, once. When that one is dropped too they fail, and nothing is written: the
/// connection from before is as it was.
fn a_dropped_key_is_got_ready_again_once(f: &dyn Factory) {
    let bed = Bed::new(f);
    bed.keys.drop_ready(1);
    let one = A.connect(&bed.db, HUB, "one").unwrap();
    bed.keys.drop_ready(1);
    let two = A.refresh(&bed.db, &one, "two").unwrap();
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("two"));

    bed.keys.drop_ready(2);
    assert!(is_unavailable(&A.connect(&bed.db, HUB, "three")));
    bed.keys.drop_ready(2);
    assert!(is_unavailable(&A.refresh(&bed.db, &two, "three")));
    bed.keys.drop_ready(0);
    let got = bed.db.raw.user_connection(&bed.db.tenant, HUB, &A.user());
    assert_eq!(got.unwrap().unwrap().at, two);
    assert_eq!(A.token(&bed.db, HUB).unwrap().as_deref(), Some("two"));
}

/// The key service may take its time: while a method asks it, the store does other work, reads and
/// writes. A lock held then would stop the server.
fn no_lock_is_held_while_a_key_is_used(f: &dyn Factory) {
    let bed = Bed::new(f);
    let seen: Arc<Mutex<Vec<Call>>> = Arc::default();
    let (same, calls) = (Arc::new(bed.db.same()), seen.clone());
    let inside = Arc::new(AtomicBool::new(false));
    bed.keys.on_call(move |_, call| {
        if inside.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        calls.lock().unwrap().push(call.clone());
        let same = same.clone();
        elsewhere(move || {
            let (s, t) = (&same.raw, &same.tenant);
            let _ = s.delete_provider_connections(t, "unused", 1)?;
            s.list_connections(&TenantId::parse(OTHER_TENANT).unwrap(), None, 1)
                .map(drop)
        })
        .expect("the store works meanwhile");
        inside.store(false, Ordering::SeqCst);
        Ok(())
    });
    let one = A.connect(&bed.db, HUB, "one").unwrap();
    A.refresh(&bed.db, &one, "two").unwrap();
    assert!(A.token(&bed.db, HUB).unwrap().is_some());
    assert_eq!(ids(&bed).len(), 1);
    assert_eq!(A.own(&bed.db).unwrap().len(), 1);
    assert!(by_id(&bed, &one.id).unwrap().is_some());
    let ready = bed.db.raw.ready_to_store_connection(&bed.db.tenant);
    ready.unwrap();
    rotate(&bed);
    bed.keys
        .sealer(DEFAULT_TENANT)
        .break_index("ix-1", Some(SealingFault::Unavailable));
    assert_eq!(ids_of(&A.disconnect(&bed.db).unwrap()), [one.id]);
    bed.keys.no_hook();
    let seen = seen.lock().unwrap();
    let open = |column: &str| Call::Open("user_connections".into(), column.into());
    for call in [
        Call::Prepare,
        Call::Tag,
        Call::Lookup { fresh: true },
        open("user_info"),
        open("credential"),
    ] {
        assert!(seen.contains(&call), "{call:?}");
    }
}
