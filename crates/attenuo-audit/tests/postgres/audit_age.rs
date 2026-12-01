//! The age of the rows a prune deletes (ADR-0037's update of PR 6): the runtime role appends
//! rows that link and hash right, so their times are whatever their records say, and need not
//! grow with their seqs. The chain trigger ties a row's `at` to its record's, and the plan and
//! the prune's guard look at the newest time among all the rows a prune deletes, not at the
//! boundary's.

use attenuo_audit::{
    AuditError, AuditLog, AuditRetention, AuditSink, PlanBound, PostgresAudit, PruneGuard,
    PruneLimits,
};
use attenuo_core::DecisionRecord;
use time::{Duration, OffsetDateTime};

use crate::audit::{
    as_role, copy_row, forged_row, head_to, issuer, limits, log, now, prune_record, refused_with,
    roles_ready, signed, sql,
};
use crate::common::record;
use crate::{base, Schema};

fn with_roles(test: &str) -> Option<Schema> {
    let config = base(test)?;
    roles_ready(test, &config).then(|| Schema::new(config))
}

/// A record written an hour before the tests' `now`: far younger than `min_age`.
fn recent(i: usize) -> DecisionRecord {
    let mut r = record(i);
    r.at = now() - Duration::hours(1);
    r
}

/// The row a runtime role appends at `seq`: a copy of row 1 whose record, and so its `at`, is
/// dated 2000. It links and hashes right, and decodes.
fn back_dated(seq: u64) -> String {
    const OLD: &str = "2000-01-01T00:00:00Z";
    let json = format!("replace(a.record_json, '\"at\":\"' || a.at || '\"', '\"at\":\"{OLD}\"')");
    let row = copy_row(1, seq)
        .replace("a.record_id, a.at,", &format!("a.record_id, '{OLD}',"))
        .replace(
            "p.entry_hash, a.record_json)",
            &format!("p.entry_hash, {json})"),
        )
        .replace("a.record_json, a.kind", &format!("{json}, a.kind"));
    assert_eq!(row.matches(OLD).count(), 3, "{row}");
    row
}

fn too_recent(err: &AuditError, seq: u64) -> bool {
    matches!(
        err,
        AuditError::PruneRefused { guard: PruneGuard::TooRecent, detail }
            if detail.contains(&format!("the entry at seq {seq} was written at"))
    )
}

fn prune(a: &PostgresAudit, through: u64) -> Result<(), AuditError> {
    a.prune_through_expecting(through, None, &Default::default(), &limits(), &prune_record)
        .map(|_| ())
}

/// A row's `at` is its record's, RFC 3339 text of a time that exists: the runtime role cannot
/// give a row another time than the record it hashes.
#[test]
fn a_row_carries_its_records_time() {
    let Some(schema) = with_roles("a_row_carries_its_records_time") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    for i in 0..2 {
        a.append(recent(i)).unwrap();
    }
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    // A copy of row 1 with the column dated 2000, the record left as it is.
    let copy = copy_row(1, 3).replace("a.record_id, a.at,", "a.record_id, '2000-01-01T00:00:00Z',");
    assert!(copy.contains("'2000-01-01T00:00:00Z'"));
    refused_with(
        runtime(&format!("{copy}; {}", head_to(3))),
        "P0001",
        "names another time than its record",
    );
    // Records whose time is not RFC 3339, or is a day that does not exist.
    let epoch = "(SELECT epoch FROM audit_head WHERE id = 1)";
    let prev = "SELECT entry_hash FROM audit WHERE seq = 2";
    for at in [
        "yesterday",
        "2000-01-01T24:00:00Z",
        "2000-01-01T12:30:60Z",
        "2000-01-01T12:60:00Z",
        "2000-01-01 00:00:00Z",
        "2000-01-01T00:00:00",
        "2000-01-01T00:00:00Z ",
        "",
    ] {
        let json = format!(r#"{{"at":"{at}","id":"x"}}"#);
        refused_with(
            runtime(&format!(
                "{}; {}",
                forged_row(3, prev, "x", &json, epoch),
                head_to(3)
            )),
            "P0001",
            "names another time than its record",
        );
    }
    let json = r#"{"at":"2000-02-30T00:00:00Z","id":"x"}"#;
    let err = runtime(&format!(
        "{}; {}",
        forged_row(3, prev, "x", json, epoch),
        head_to(3)
    ))
    .unwrap_err();
    assert_eq!(crate::sqlstate(&err).as_deref(), Some("22008"), "{err}");
    // A record with no time at all.
    let json = r#"{"id":"x"}"#.replace('{', r#"{"at":null,"#);
    refused_with(
        runtime(&format!(
            "{}; {}",
            forged_row(3, prev, "x", &json, epoch),
            head_to(3)
        )),
        "P0001",
        "names another time than its record",
    );
    // An offset and nanoseconds are RFC 3339 too: taken.
    let json = r#"{"at":"2000-01-01T02:00:00.123456789+02:00","id":"x"}"#;
    runtime(&format!(
        "{}; {}",
        forged_row(3, prev, "x", json, epoch),
        head_to(3)
    ))
    .unwrap();
}

/// The reviewer's case: 8 real rows an hour old, then 16 rows of records dated 2000 that the
/// runtime role appends, then a real row; the signer signs a boundary in the planted rows. A
/// plan through the head, or before a time four months back, prunes nothing, and a prune
/// through that boundary is refused at the first real row: every row it would delete counts,
/// not the boundary only.
#[test]
fn back_dated_rows_do_not_make_young_rows_old() {
    let Some(schema) = with_roles("back_dated_rows_do_not_make_young_rows_old") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 4);
    // Settled at each boundary: a signer that first looks later signs only the head then.
    for i in 0..8 {
        a.append(recent(i)).unwrap();
        if i % 4 == 3 {
            a.settle_checkpoints().unwrap();
        }
    }
    let plan = a.prune_plan(PlanBound::Through(8), &limits()).unwrap();
    assert_eq!(plan.through, None);
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    let stmts: Vec<String> = (9..=24).map(back_dated).chain([head_to(24)]).collect();
    as_role(&schema, "attenuo_runtime", &stmts.join("; ")).unwrap();
    a.append(recent(30)).unwrap();
    a.settle_checkpoints().unwrap();
    let signed_at: Vec<u64> = a
        .checkpoints_between(1, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert!(signed_at.contains(&24), "{signed_at:?}");
    let plan = a.prune_plan(PlanBound::Through(25), &limits()).unwrap();
    assert_eq!(plan.through, None, "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    let plan = a
        .prune_plan(PlanBound::Before(now() - Duration::days(120)), &limits())
        .unwrap();
    assert_eq!(plan.through, None, "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    for through in [4, 24] {
        let err = prune(&a, through).unwrap_err();
        assert!(too_recent(&err, 1), "{err:?}");
    }
    assert_eq!(a.len().unwrap(), 25);
    assert!(a.newest_anchor().unwrap().is_none());
}

/// One row dated 2000 as the head, with a checkpoint over it: the boundary is old, the rows
/// below it are not.
#[test]
fn one_back_dated_head_row_does_not_make_young_rows_old() {
    let Some(schema) = with_roles("one_back_dated_head_row_does_not_make_young_rows_old") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    for i in 0..8 {
        a.append(recent(i)).unwrap();
    }
    as_role(
        &schema,
        "attenuo_runtime",
        &format!("{}; {}", back_dated(9), head_to(9)),
    )
    .unwrap();
    assert_eq!(a.checkpoint_if_new(now()).unwrap().map(|c| c.seq), Some(9));
    let plan = a.prune_plan(PlanBound::Through(9), &limits()).unwrap();
    assert_eq!(plan.through, None, "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    let err = prune(&a, 9).unwrap_err();
    assert!(too_recent(&err, 1), "{err:?}");
    assert_eq!(a.len().unwrap(), 9);
}

/// Two old rows, a young one, a row dated 2000 that the runtime role appends, then young rows,
/// checkpointed every two. The planted row sits where a search over the boundaries' times
/// would look first; the plan still stops below the young row, at 2, and a prune through the
/// planted row's checkpoint is refused at the young row.
#[test]
fn a_back_dated_row_inside_the_range_does_not_move_the_plan() {
    let Some(schema) = with_roles("a_back_dated_row_inside_the_range_does_not_move_the_plan")
    else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    a.append(record(0)).unwrap();
    a.append(record(1)).unwrap();
    // Settled at the boundary: a signer that first looks at 3 signs 3, not 2.
    a.settle_checkpoints().unwrap();
    a.append(recent(2)).unwrap();
    a.settle_checkpoints().unwrap();
    as_role(
        &schema,
        "attenuo_runtime",
        &format!("{}; {}", back_dated(4), head_to(4)),
    )
    .unwrap();
    for i in 5..=8 {
        a.append(recent(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let signed_at: Vec<u64> = a
        .checkpoints_between(1, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert_eq!(signed_at, [2, 4, 6, 8]);
    let plan = a.prune_plan(PlanBound::Through(8), &limits()).unwrap();
    assert_eq!(plan.through, Some(2), "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    let plan = a
        .prune_plan(PlanBound::Before(now() - Duration::days(120)), &limits())
        .unwrap();
    assert_eq!(plan.through, Some(2), "{plan:?}");
    let err = prune(&a, 4).unwrap_err();
    assert!(too_recent(&err, 3), "{err:?}");
    // The old prefix still prunes.
    prune(&a, 2).unwrap();
    while !a.prune_step(100).unwrap().done {}
    assert_eq!(a.first_retained_seq().unwrap(), 3);
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// A row dated more than a day ahead of the clock is refused for the runtime role: every row
/// a prune deletes must be old enough, so one such row would stop the prunes for good. A day
/// ahead is taken, and the schema's owner (an import) is not held to it.
#[test]
fn a_row_is_dated_at_most_a_day_ahead() {
    let Some(schema) = with_roles("a_row_is_dated_at_most_a_day_ahead") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let clock = OffsetDateTime::now_utc();
    let epoch = "(SELECT epoch FROM audit_head WHERE id = 1)";
    let row = |seq: u64, at: OffsetDateTime| {
        let json = format!(r#"{{"at":"{}","id":"f{seq}"}}"#, rfc3339(at));
        let prev = format!("SELECT entry_hash FROM audit WHERE seq = {}", seq - 1);
        format!(
            "{}; {}",
            forged_row(seq, &prev, &format!("f{seq}"), &json, epoch),
            head_to(seq)
        )
    };
    let runtime = |stmt: &str| as_role(&schema, "attenuo_runtime", stmt);
    for ahead in [Duration::days(2), Duration::days(365 * 7000)] {
        refused_with(
            runtime(&row(2, clock + ahead)),
            "P0001",
            "more than a day ahead of the clock",
        );
    }
    runtime(&row(2, clock + Duration::hours(23))).unwrap();
    // The owner (the superuser here) imports a row dated ahead.
    sql(&schema, &row(3, clock + Duration::days(30))).unwrap();
}

/// A `min_age` so large that the cutoff is before the year 1: refused as too recent, as on
/// SQLite, not a format error.
#[test]
fn a_cutoff_before_the_year_one_is_too_recent() {
    let Some(schema) = with_roles("a_cutoff_before_the_year_one_is_too_recent") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..4 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let l = PruneLimits {
        min_age: Duration::MAX,
        sink: None,
        now: now(),
    };
    let plan = a.prune_plan(PlanBound::Through(4), &l).unwrap();
    assert_eq!(plan.through, None);
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooRecent.code()));
    let err = a
        .prune_through_expecting(4, None, &Default::default(), &l, &prune_record)
        .unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::PruneRefused {
                guard: PruneGuard::TooRecent,
                ..
            }
        ),
        "{err:?}"
    );
}

/// One prune deletes at most its cap (set to 4 here): the plan names the largest boundary
/// within it (`prune_too_large`), a prune past it is refused, and prunes in turn get through
/// the backlog.
#[test]
fn a_backlog_is_pruned_a_cap_at_a_time() {
    let Some(schema) = with_roles("a_backlog_is_pruned_a_cap_at_a_time") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2).with_prune_walk(3, 4);
    for i in 0..12 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let plan = a.prune_plan(PlanBound::Through(12), &limits()).unwrap();
    assert_eq!(plan.through, Some(4), "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some(PruneGuard::TooLarge.code()));
    let err = prune(&a, 6).unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::PruneRefused {
                guard: PruneGuard::TooLarge,
                ..
            }
        ),
        "{err:?}"
    );
    let mut floors = Vec::new();
    for _ in 0..3 {
        let plan = a
            .prune_plan(PlanBound::Through(u64::MAX), &limits())
            .unwrap();
        let through = plan.through.expect("a boundary within the cap");
        assert!(plan.entries <= 4, "{plan:?}");
        prune(&a, through).unwrap();
        while !a.prune_step(100).unwrap().done {}
        floors.push(a.first_retained_seq().unwrap() - 1);
    }
    assert_eq!(floors, [4, 8, 12]);
}

/// The age check reads its rows a window of seqs at a time (3 here): a young row in a later
/// window still stops the plan and the prune.
#[test]
fn the_age_check_reads_every_window() {
    let Some(schema) = with_roles("the_age_check_reads_every_window") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2).with_prune_walk(3, 1000);
    for i in 0..10 {
        let r = if i == 6 { recent(i) } else { record(i) };
        a.append(r).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let plan = a.prune_plan(PlanBound::Through(10), &limits()).unwrap();
    assert_eq!(plan.through, Some(6), "{plan:?}");
    let err = prune(&a, 8).unwrap_err();
    assert!(too_recent(&err, 7), "{err:?}");
}

/// More rows than one page of the age check (256) close to the bound, then a row at the
/// bound: the plan before the bound ends below that row; a bound at the rows' own time takes
/// none of them (a row at the bound is not before it).
#[test]
fn the_age_check_reads_every_page_near_the_bound() {
    let Some(schema) = with_roles("the_age_check_reads_every_page_near_the_bound") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    let b = now() - Duration::days(150);
    let near = b - Duration::microseconds(500);
    let at = |i: usize, t: OffsetDateTime| {
        let mut r = record(i);
        r.at = t;
        r
    };
    for i in 0..300 {
        a.append(at(i, near)).unwrap();
        if i % 50 == 49 {
            a.settle_checkpoints().unwrap();
        }
    }
    a.append(at(300, b + Duration::hours(1))).unwrap();
    for i in 301..304 {
        a.append(at(i, b - Duration::days(10))).unwrap();
    }
    a.settle_checkpoints().unwrap();
    let plan = a.prune_plan(PlanBound::Before(b), &limits()).unwrap();
    assert_eq!(plan.through, Some(300), "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some("before"));
    let plan = a.prune_plan(PlanBound::Before(near), &limits()).unwrap();
    assert_eq!(plan.through, None, "{plan:?}");
}

/// `Before(b)` keeps a row dated exactly `b`: the plan ends before it, though a later
/// checkpoint is dated before `b`.
#[test]
fn a_row_dated_at_the_bound_is_not_before_it() {
    let Some(schema) = with_roles("a_row_dated_at_the_bound_is_not_before_it") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 1);
    let b = (now() - Duration::days(150)).replace_nanosecond(0).unwrap();
    for (i, t) in [b - Duration::days(10), b, b - Duration::days(10)]
        .into_iter()
        .enumerate()
    {
        let mut r = record(i);
        r.at = t;
        a.append(r).unwrap();
    }
    a.settle_checkpoints().unwrap();
    let plan = a.prune_plan(PlanBound::Before(b), &limits()).unwrap();
    assert_eq!(plan.through, Some(1), "{plan:?}");
    assert_eq!(plan.guards.limited_by, Some("before"));
    let plan = a
        .prune_plan(PlanBound::Before(b + Duration::seconds(1)), &limits())
        .unwrap();
    assert_eq!(plan.through, Some(3), "{plan:?}");
}
