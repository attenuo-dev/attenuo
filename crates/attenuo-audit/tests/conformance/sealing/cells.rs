//! Every sealed column as it is stored: read back, moved, changed, in clear, and with no keys.

use attenuo_audit::seal::{Cell, KeyPart, SEALED_VALUE_V1, TAG_PREFIX};
use attenuo_audit::value_seal::{Holds, SealedColumn, TenantSealer, SEALED_COLUMNS};
use attenuo_audit::{AuditError, LeaseSelector};

use super::{is_refused, sessions, Bed, Mark, LIMITS, NOW};
use crate::common::t0;
use crate::factory::{Db, Factory, OTHER_TENANT};

const A: Mark = Mark("a");
const B: Mark = Mark("b");
/// The mark of the other tenant's rows.
const C: Mark = Mark("c");

/// The column that names a row of `table`, and the row a mark's values are in.
fn row_of(table: &str, m: Mark) -> (&'static str, String) {
    match table {
        "approvals" => ("id", m.approval().id),
        "notice_outbox" => ("event_id", m.event()),
        "lease_subjects" | "leases" => ("id", m.root().0),
        "hop_limits" => ("lease", m.root().0),
        "console_sessions" => ("issuer", m.session().issuer),
        other => panic!("no row of {other} is written here"),
    }
}

/// Every sealed column of the tables that a clear value can be in too. A table with no row or no
/// read here fails its test ([`row_of`], [`read`]). The columns that are never clear are in
/// `connections.rs`.
fn columns() -> Vec<SealedColumn> {
    SEALED_COLUMNS
        .into_iter()
        .filter(|c| !c.never_clear())
        .collect()
}

fn cell(bed: &Bed<'_>, c: &SealedColumn, m: Mark) -> Option<String> {
    let (key, row) = row_of(c.table, m);
    let column = if c.column == "body" {
        bed.f.bytes_sql(c.column, "").0
    } else {
        c.column.to_owned()
    };
    bed.f.value(
        &bed.db,
        &format!("SELECT {column} FROM {} WHERE {key} = '{row}'", c.table),
    )
}

fn set(bed: &Bed<'_>, c: &SealedColumn, m: Mark, text: &str) {
    let (key, row) = row_of(c.table, m);
    let text = if c.column == "body" {
        bed.f.bytes_sql(c.column, text).1
    } else {
        format!("'{}'", text.replace('\'', "''"))
    };
    bed.f.exec(
        &bed.db,
        &format!(
            "UPDATE {} SET {} = {text} WHERE {key} = '{row}'",
            c.table, c.column
        ),
    );
}

/// The content of `c` in the mark's row, as the store answers it.
fn read(db: &Db, c: &SealedColumn, m: Mark) -> Result<String, AuditError> {
    Ok(match c.table {
        "approvals" => {
            let a = db.leases.approval(&m.approval().id)?.expect("the approval");
            match c.column {
                "arguments" => a.arguments.to_string(),
                "call_hash" => a.call_hash,
                "untrusted_args" => a.untrusted_args[0].arg.clone(),
                "chain" => a.chain.originating_user.subject.clone(),
                "labels" => a.labels[0].source.clone(),
                "server" => a.server,
                "tool" => a.tool,
                "approver_subject" => a.approver.expect("an approver").subject,
                other => panic!("no read of approvals.{other}"),
            }
        }
        "notice_outbox" => {
            let open = db
                .outbox()
                .outbox_open_between_of("approval.", 0, i64::MAX, 10)?;
            let n = open.into_iter().find(|n| n.event_id == m.event());
            String::from_utf8(n.expect("the notice").body).unwrap()
        }
        "lease_subjects" => {
            let (issuer, subject) = db.leases.originating_user(&m.root())?.expect("the user");
            if c.column == "issuer" {
                issuer
            } else {
                subject
            }
        }
        "hop_limits" => db.leases.hop_limits(&m.root())?.expect("limits")[0]
            .server
            .clone(),
        "leases" => {
            let row = db.tree().get(&m.root())?.expect("the lease");
            row.revoke_reason.expect("a reason")
        }
        "console_sessions" => {
            let id = m.session().id_sha256;
            let s = sessions(db).console_peek_session(&id, &LIMITS, NOW)?;
            let touched = sessions(db).console_touch_session(&id, &LIMITS, NOW)?;
            assert_eq!(s, touched);
            let s = s.expect("the session");
            match c.column {
                "display" => s.display,
                "claims" => s.claims["groups"][0].as_str().unwrap().to_owned(),
                "subject" => s.subject,
                other => panic!("no read of console_sessions.{other}"),
            }
        }
        other => panic!("no read of {other}"),
    })
}

/// What `c` holds for a mark ([`Mark::of`]).
fn what(c: &SealedColumn) -> &'static str {
    match (c.table, c.column) {
        ("approvals", "call_hash") => "call-hash",
        ("approvals", "untrusted_args") => "untrusted-args",
        ("approvals", "approver_subject") => "approver",
        ("hop_limits", _) => "limits",
        ("leases", _) => "reason",
        ("console_sessions", "subject") => "console-subject",
        (_, column) => column,
    }
}

/// Two marks' rows in the default tenant and one's in the other, in every sealed column.
fn written<'a>(f: &'a dyn Factory) -> Bed<'a> {
    let bed = Bed::new(f);
    A.write_all(&bed.db);
    B.write_all(&bed.db);
    C.write_all(&bed.db.in_tenant(OTHER_TENANT));
    bed
}

/// What `c` holds in a row of another tenant. The platform's tables have no such row: there it
/// is the value of the mark's own cell sealed for the default tenant, with its keys.
fn of_another_tenant(bed: &Bed<'_>, c: &SealedColumn, m: Mark) -> String {
    if c.table != "console_sessions" {
        return cell(bed, c, C).expect("a value");
    }
    let keys = bed.keys.sealer("default");
    let ready = keys.prepare().unwrap();
    let id: String = m
        .session()
        .id_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (field, subject) = (attenuo_audit::seal::TagField::Subject, m.session().subject);
    let tag = ready.tag(field, &subject).unwrap();
    let content = match c.column {
        "subject" => return tag.tag,
        "claims" => serde_json::to_string(&m.claims()).unwrap(),
        "display" => serde_json::json!({
            "display": m.session().display, "ix": tag.ix, "subject": subject,
        })
        .to_string(),
        other => panic!("no value of console_sessions.{other}"),
    };
    let cell = Cell {
        tenant: keys.tenant(),
        table: c.table,
        column: c.column,
        row_key: &[KeyPart::Text(&id)],
    };
    ready.seal(&cell, content.as_bytes()).unwrap()
}

on_both!(
    a_value_opens_in_its_own_cell_only,
    a_changed_value_or_tag_is_refused,
    a_clear_value_is_read_until_every_value_is_sealed,
    a_sealed_value_is_refused_without_the_keys,
    an_older_value_of_the_same_cell_opens,
    no_content_is_stored_in_clear,
    a_sealed_looking_text_is_stored_nowhere_without_keys,
    arguments_of_the_form_of_a_sealed_value_are_read_without_keys,
    a_clear_approval_is_told_by_its_call_hash_once_there_are_keys,
);

/// Each column is sealed, answers its content, and refuses the value of another row, of
/// another column and of another tenant.
fn a_value_opens_in_its_own_cell_only(f: &dyn Factory) {
    let bed = written(f);
    let columns = columns();
    for (i, c) in columns.iter().enumerate() {
        let own = cell(&bed, c, A).unwrap_or_else(|| panic!("{c} is empty"));
        let sealed = match c.holds {
            Holds::Tag => own.starts_with(TAG_PREFIX),
            _ => own.contains(SEALED_VALUE_V1),
        };
        assert!(sealed, "{c} is stored in clear: {own}");
        assert!(read(&bed.db, c, A).unwrap().contains(&A.of(what(c))), "{c}");
        // The next column that holds a value of its own kind, of the same row's mark.
        let other = columns
            .iter()
            .cycle()
            .skip(i + 1)
            .find(|o| (o.holds == Holds::Tag) == (c.holds == Holds::Tag))
            .unwrap();
        for (from, moved) in [
            ("another row", cell(&bed, c, B).expect("a value")),
            ("another column", cell(&bed, other, A).expect("a value")),
            ("another tenant", of_another_tenant(&bed, c, A)),
        ] {
            set(&bed, c, A, &moved);
            let got = read(&bed.db, c, A);
            assert!(is_refused(&got), "{c} from {from}: {got:?}");
        }
        set(&bed, c, A, &own);
        assert!(read(&bed.db, c, A).is_ok(), "{c} put back");
    }
}

/// A value or a tag with one character changed, and a value with its start cut off, are errors:
/// neither is read as clear text, also while clear values are still read. In that time a call
/// hash that no longer has the form of a tag says that the arguments beside it are clear.
fn a_changed_value_or_tag_is_refused(f: &dyn Factory) {
    let bed = written(f);
    for c in columns() {
        let own = cell(&bed, &c, A).unwrap();
        // The last letter or digit is inside the ciphertext, or the tag.
        let at = own.rfind(|ch: char| ch.is_ascii_alphanumeric()).unwrap() - 2;
        let flip = match (c.holds, &own[at..=at]) {
            // Still of the form of a tag.
            (Holds::Tag, "0") => "1",
            (Holds::Tag, _) => "0",
            (_, "A") => "B",
            _ => "A",
        };
        let mut changed = own.clone();
        changed.replace_range(at..=at, flip);
        let mut broken = vec![changed];
        if c.holds != Holds::Tag {
            broken.push(own[1..].to_owned());
        }
        for text in broken {
            set(&bed, &c, A, &text);
            let got = read(&bed.db, &c, A);
            assert!(is_refused(&got), "{c} as {text}: {got:?}");
        }
        if c.column == "call_hash" {
            let sealed = cell(&bed, &columns()[0], A).unwrap();
            set(&bed, &c, A, "not-a-tag");
            let a = bed.db.leases.approval(&A.approval().id).unwrap().unwrap();
            let text: serde_json::Value = serde_json::from_str(&sealed).unwrap();
            assert_eq!((a.call_hash.as_str(), a.arguments), ("not-a-tag", text));
        }
        set(&bed, &c, A, &own);
    }
}

/// Rows written before the tenant was encrypted are read, and looked up, until every value is
/// sealed. From then on a clear value is refused, in every column.
fn a_clear_value_is_read_until_every_value_is_sealed(f: &dyn Factory) {
    let bed = Bed::new(f);
    let clear = f.open_unsealed(&bed.db);
    A.write_all(&clear);
    B.issue(&clear);
    B.write_approval_granted(&clear);
    for c in columns() {
        let own = cell(&bed, &c, A).unwrap();
        assert!(own.contains(&A.of(what(&c))), "{c} is not clear: {own}");
        assert!(read(&bed.db, &c, A).unwrap().contains(&A.of(what(&c))));
    }
    assert!(matches!(
        B.take(&bed.db),
        Ok(attenuo_audit::ApprovalTake::Consumed(_))
    ));
    let user = LeaseSelector::Subject(B.of("subject"));
    let found = bed.db.leases.preview_selected(&user).unwrap();
    assert_eq!(found.matched.len(), 2, "{found:?}");

    bed.all_sealed();
    let sealed = f.open_second(&bed.db);
    for c in columns() {
        let got = read(&sealed, &c, A);
        assert!(is_refused(&got), "{c}: {got:?}");
    }
}

/// A process that was given no keys refuses each sealed value, and reads the rest.
fn a_sealed_value_is_refused_without_the_keys(f: &dyn Factory) {
    let bed = written(f);
    let without = f.open_unsealed(&bed.db);
    for c in columns() {
        let got = read(&without, &c, A);
        assert!(is_refused(&got), "{c}: {got:?}");
    }
    assert!(!without.leases.is_active(&A.root(), t0()).unwrap());
    let lists = without.leases.approvals(None, None, None, 10);
    assert!(is_refused(&lists), "{lists:?}");
}

/// The limit of sealing (ADR-0040 section 1, "Rollback of a sealed cell"): whoever writes the
/// table can put an older value of the same cell back, and it opens.
fn an_older_value_of_the_same_cell_opens(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let limits = columns()
        .into_iter()
        .find(|c| c.table == "hop_limits")
        .unwrap();
    bed.db
        .leases
        .record_hop_limits(&A.root(), &A.hop_limits())
        .unwrap();
    let old = cell(&bed, &limits, A).unwrap();
    bed.f.exec(&bed.db, "DELETE FROM hop_limits");
    bed.db
        .leases
        .record_hop_limits(&A.root(), &B.hop_limits())
        .unwrap();
    assert_eq!(read(&bed.db, &limits, A).unwrap(), B.of("limits"));
    set(&bed, &limits, A, &old);
    assert_eq!(read(&bed.db, &limits, A).unwrap(), A.of("limits"));
}

/// Nothing any write path was given is anywhere in the database: SQLite's file, its log and
/// its shared memory file, or every row of the store on Postgres.
fn no_content_is_stored_in_clear(f: &dyn Factory) {
    let columns = columns();
    // What the search finds when nothing is sealed.
    let clear = f.open();
    A.write_all(&clear);
    let dump = f.dump(&clear);
    for c in &columns {
        assert!(dump.contains(&A.of(what(c))), "{c} is not looked for");
    }

    let bed = Bed::new(f);
    A.write_all(&bed.db);
    super::outage::write_all_recorded(&bed.db, B);
    C.write_all(&bed.db.in_tenant(OTHER_TENANT));
    // The answers hold the content, so it was written.
    for m in [A, B] {
        for c in &columns {
            assert!(read(&bed.db, c, m).unwrap().contains(&m.of(what(c))), "{c}");
        }
    }
    let dump = f.dump(&bed.db);
    assert!(dump.contains(SEALED_VALUE_V1));
    for m in [A, B, C] {
        for c in &columns {
            assert!(!dump.contains(&m.of(what(c))), "{c} is stored in clear");
        }
    }
}

/// The arguments of a call are the caller's own text, so a store with no keys can hold ones of
/// the form of a sealed value, also from a release that knew no such form. They are content:
/// the approval is listed with the others, decided and used. A pending twin of it is found.
fn arguments_of_the_form_of_a_sealed_value_are_read_without_keys(f: &dyn Factory) {
    for like in [
        r#"{"sealed":"attenuo-sealed-x"}"#.to_owned(),
        format!(r#"{{"ct":"A","sealed":"{SEALED_VALUE_V1}"}}"#),
    ] {
        let db = f.open();
        let store = &db.leases;
        A.issue(&db);
        B.issue(&db);
        let (a, b) = (A.approval(), B.approval());
        assert!(store.create_approval(&a).unwrap().1);
        assert!(store.create_approval(&b).unwrap().1);
        // As the older release stored it.
        f.exec(
            &db,
            &format!(
                "UPDATE approvals SET arguments = '{like}' WHERE id = '{}'",
                a.id
            ),
        );
        let mut want = a.clone();
        want.arguments = serde_json::from_str(&like).unwrap();
        let check = |list: Result<Vec<attenuo_audit::Approval>, AuditError>, n: usize| {
            let list = list.unwrap();
            assert_eq!(list.len(), n);
            let got = list.iter().find(|x| x.id == want.id).expect("it is listed");
            assert_eq!(got.arguments, want.arguments);
        };
        let pending = attenuo_audit::ApprovalState::Pending;
        check(store.pending_approvals(10), 2);
        let page = store.approvals(None, None, None, 10);
        check(page.map(|p| p.into_iter().map(|(_, a)| a).collect()), 2);
        check(
            store.approvals_for_call(&A.root(), &a.call_hash, pending),
            1,
        );
        assert_eq!(store.approval(&a.id).unwrap().as_ref(), Some(&want));
        // This release stores such arguments too, and joins a pending approval of them.
        let mut again = want.clone();
        again.id = "00000000-0000-4000-8000-000000000009".into();
        assert_eq!(
            store.create_approval(&again).unwrap(),
            (want.clone(), false)
        );
        again.call_hash = A.of("another-call");
        assert_eq!(
            store.create_approval(&again).unwrap(),
            (again.clone(), true)
        );
        let decided = store.decide_approval(&a.id, true, &A.approver(), t0());
        assert_eq!(decided.unwrap().arguments, want.arguments);
        let taken = A.take(&db).unwrap();
        assert!(
            matches!(&taken, attenuo_audit::ApprovalTake::Consumed(t) if t.arguments == want.arguments),
            "{taken:?}"
        );
    }
}

/// An approval stored before its tenant had keys is clear whatever its arguments look like, also
/// a whole envelope of the tenant's own: its call hash says so. It is listed with the others,
/// joined, decided and used after the tenant has keys, until every value is sealed.
fn a_clear_approval_is_told_by_its_call_hash_once_there_are_keys(f: &dyn Factory) {
    for own_envelope in [false, true] {
        let bed = Bed::new(f);
        A.issue(&bed.db);
        B.issue(&bed.db);
        let store = &bed.db.leases;
        assert!(store.create_approval(&B.approval()).unwrap().1);
        let like = if own_envelope {
            cell(&bed, &columns()[0], B).unwrap()
        } else {
            r#"{"sealed":"attenuo-sealed-x"}"#.to_owned()
        };
        let mut a = A.approval();
        a.arguments = serde_json::from_str(&like).unwrap();
        let before = f.open_unsealed(&bed.db);
        assert!(before.leases.create_approval(&a).unwrap().1);
        assert_eq!(cell(&bed, &columns()[0], A).as_deref(), Some(&*like));

        let listed = |list: Vec<attenuo_audit::Approval>| {
            assert_eq!(list.len(), 2);
            let got = list.iter().find(|x| x.id == a.id).expect("it is listed");
            assert_eq!(got.arguments, a.arguments);
        };
        listed(store.pending_approvals(10).unwrap());
        let page = store.approvals(None, None, None, 10).unwrap();
        listed(page.into_iter().map(|(_, a)| a).collect());
        assert_eq!(store.approval(&a.id).unwrap().as_ref(), Some(&a));
        let mut again = a.clone();
        again.id = "00000000-0000-4000-8000-000000000009".into();
        assert_eq!(store.create_approval(&again).unwrap(), (a.clone(), false));
        let decided = store.decide_approval(&a.id, true, &A.approver(), t0());
        assert_eq!(decided.unwrap().arguments, a.arguments);
        let granted = attenuo_audit::ApprovalState::Granted;
        let found = store.approvals_for_call(&A.root(), &a.call_hash, granted);
        assert_eq!(found.unwrap()[0].arguments, a.arguments);
        let taken = A.take(&bed.db).unwrap();
        assert!(
            matches!(&taken, attenuo_audit::ApprovalTake::Consumed(t) if t.arguments == a.arguments),
            "{taken:?}"
        );

        bed.all_sealed();
        let sealed = f.open_second(&bed.db);
        assert!(is_refused(&sealed.leases.approval(&a.id)));
        assert!(sealed.leases.approval(&B.approval().id).unwrap().is_some());
    }
}

/// With no keys, a text of the form of a sealed value is not stored: the write fails, or, for
/// the reason of a revocation, the reason is left out and the revocation stands. The arguments
/// of an approval are the exception (the test above).
fn a_sealed_looking_text_is_stored_nowhere_without_keys(f: &dyn Factory) {
    let db = f.open();
    let looks = serde_json::json!({ "sealed": SEALED_VALUE_V1, "x": 1 }).to_string();
    A.issue(&db);
    let mut a = A.approval();
    a.server.clone_from(&looks);
    let got = db.leases.create_approval(&a);
    assert!(is_refused(&got), "{got:?}");
    let notice = Mark::notice("e-1", looks.as_bytes());
    assert!(is_refused(&db.outbox().outbox_insert(notice, t0())));
    let count = |table: &str| f.value(&db, &format!("SELECT CAST(count(*) AS TEXT) FROM {table}"));
    let mut session = A.session();
    session.display.clone_from(&looks);
    let got = sessions(&db).console_create_session(&session, &LIMITS, NOW);
    assert!(is_refused(&got), "{got:?}");
    assert_eq!(count("approvals").as_deref(), Some("0"));
    assert_eq!(count("notice_outbox").as_deref(), Some("0"));
    assert_eq!(count("console_sessions").as_deref(), Some("0"));
    assert_eq!(db.leases.revoke(&A.root(), &looks, t0()).unwrap(), 2);
    let row = db.tree().get(&A.root()).unwrap().unwrap();
    assert!(row.revoked_at.is_some());
    assert_eq!(row.revoke_reason, None);
}
