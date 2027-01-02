//! The place the connections of users (`user_connections`) were written in, and what the next
//! leader does when it runs in another one.
//!
//! A database that is restored from a dump, copied, or recovered to a point in time holds the
//! sign-ins of that day: one that a user disconnected since is there again, with the login it
//! had. So the store keeps, beside the sign-ins, a [`Place`]: the cluster's system identifier,
//! the database's oid, the oid of the table and the timeline. A node that takes the lead calls
//! [`PostgresLeaseStore::end_restored_sign_ins`] before it serves. It compares the place on
//! record with the one it runs in, and when they differ, or there are sign-ins and no place on
//! record, it deletes the sign-ins of every tenant and writes the new place, in one transaction.
//!
//! **The mark.** One `audit_meta` row, key [`SIGN_INS_PLACE_KEY`], whose value is the JSON of a
//! [`Mark`]. The runtime role may insert and change it, and a build that does not know it ignores
//! it. A value that does not read is another place.
//!
//! **Why these four.** Every dump and restore makes the table again, so its oid changes, also in
//! the same database. A copy made with `CREATE DATABASE ... TEMPLATE` keeps that oid and has
//! another database oid. One dump restored into two new clusters can get the same two oids in
//! both, so the system identifier is compared too. A recovery to a point in time keeps all three
//! and begins a new timeline. `VACUUM FULL`, `CLUSTER`, `REINDEX` and a rewriting `ALTER TABLE`
//! change none of them.
//!
//! **A failover begins a new timeline too**, and loses nothing when the standby had every commit.
//! So on a later timeline alone the sign-ins stay, and the mark moves, when both of these hold:
//! the replication mode is not [`ReplicationMode::AsyncAccepted`], and this process has seen the
//! timeline of the mark itself and the lease's check passed on the new one
//! ([`Fence::timeline_seen`]). A restore is made with every node stopped, so no process remembers
//! the timeline from before it. In doubt the sign-ins end.
//!
//! **What it does not notice.** A snapshot of the volume, or a base backup that is started as it
//! is, differs in nothing that the database can say. `docs/guides/backup-restore.md` lists what
//! else is not noticed, and what to do then.
//!
//! **No key is needed.** The names of the tenants come from the table and no row is opened, so
//! the sign-ins of a tenant without keys, disabled or gone end like the others. No tool is asked
//! to end the login that a row held.

use std::time::Duration;

use attenuo_core::TenantId;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio_postgres::types::{FromSqlOwned, ToSql};

use super::{fmt_time, get, Fence, PostgresLeaseStore, ReplicationMode, Scope, ServerError, Tx};
use crate::error::AuditError;

/// The `audit_meta` key of the mark.
pub const SIGN_INS_PLACE_KEY: &str = "user_connections_place";

const SYSTEM_IDENTIFIER: &str =
    "SELECT system_identifier::text FROM pg_catalog.pg_control_system()";

/// The timeline of the WAL file written now, which moves at the promotion.
/// `pg_control_checkpoint()` is no second choice here: until the first checkpoint after a
/// promotion it names the timeline from before it.
const TIMELINE: &str = "SELECT ('x' || substr(pg_catalog.pg_walfile_name(\
     pg_catalog.pg_current_wal_lsn()), 1, 8))::bit(32)::bigint";

const OIDS: &str = "SELECT (SELECT oid::bigint FROM pg_catalog.pg_database \
     WHERE datname = pg_catalog.current_database()), to_regclass('user_connections')::oid::bigint";

const NEXT_TENANT: &str =
    "SELECT tenant FROM user_connections WHERE tenant > $1 ORDER BY tenant LIMIT 1";

const DELETE_OF_TENANT: &str = "DELETE FROM user_connections WHERE tenant = $1";

/// Where a database is, as far as it can say so itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The system identifier of the cluster.
    pub cluster: String,
    /// The oid of the database.
    pub database: i64,
    /// The oid of `user_connections`.
    pub table: i64,
    /// The timeline; absent where the login may not read it.
    pub timeline: Option<i64>,
}

/// Why the sign-ins of a database ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInsEndedFor {
    /// There are sign-ins and no mark, or a mark that does not read.
    NoMark,
    /// The cluster is another one.
    Cluster,
    /// The database is another one.
    Database,
    /// The table was made again.
    Table,
    /// The database is on another timeline, and nothing says that no commit was lost.
    Timeline,
    /// The login may not read the system identifier, so no mark can be compared.
    Unreadable,
}

impl SignInsEndedFor {
    /// The word of the log and of the mark.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoMark => "no_mark",
            Self::Cluster => "cluster",
            Self::Database => "database",
            Self::Table => "table",
            Self::Timeline => "timeline",
            Self::Unreadable => "unreadable",
        }
    }
}

/// The sign-ins that a node ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedSignIns {
    /// When (RFC 3339, UTC).
    pub at: String,
    /// How many, of every tenant, those that needed a new sign-in included.
    pub user_connections: u64,
    /// Why.
    pub why: SignInsEndedFor,
}

/// The value of the mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    #[serde(flatten)]
    place: Place,
    /// What a node ended when it wrote this place, until its record is in the audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<EndedSignIns>,
}

/// What [`PostgresLeaseStore::end_restored_sign_ins`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInsAtTakeover {
    /// What was ended and has no record in the audit log yet, by this call or an earlier one.
    pub ended: Option<EndedSignIns>,
    /// Whether this call ended them.
    pub ended_now: bool,
    /// Whether the login may read the timeline. Without it a recovery to a point in time is not
    /// noticed.
    pub timeline_known: bool,
    /// Whether the mark is kept: not where the system identifier cannot be read. What was ended
    /// then has its record from this call only.
    pub mark_kept: bool,
}

/// What the comparison of the mark with the place says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The same place.
    Same,
    /// The sign-ins were written somewhere else, or nobody knows where.
    End(SignInsEndedFor),
    /// Only the timeline is new, and no commit was lost on the way: the mark moves.
    Moved,
    /// Only the timeline is new, and the lease has not looked at it yet.
    NotCheckedYet,
}

/// What this process knows of the timelines ([`Fence`]).
#[derive(Debug, Clone, Copy)]
struct Timelines {
    /// The replication mode can lose commits at a failover, or is not known.
    lossy: bool,
    /// Whether this process saw the timeline of the mark.
    seen: bool,
    /// The newest timeline on which the lease's check passed.
    checked: Option<i64>,
}

fn judge(mark: Option<&Mark>, now: &Place, timelines: Timelines) -> Verdict {
    let Some(mark) = mark else {
        return Verdict::End(SignInsEndedFor::NoMark);
    };
    let was = &mark.place;
    if was.cluster != now.cluster {
        return Verdict::End(SignInsEndedFor::Cluster);
    }
    if was.database != now.database {
        return Verdict::End(SignInsEndedFor::Database);
    }
    if was.table != now.table {
        return Verdict::End(SignInsEndedFor::Table);
    }
    if was.timeline == now.timeline {
        return Verdict::Same;
    }
    // A failover only moves it up. `None` is below every number.
    let moved_up = was.timeline.is_some() && now.timeline > was.timeline;
    if timelines.lossy || !timelines.seen || !moved_up {
        return Verdict::End(SignInsEndedFor::Timeline);
    }
    match timelines.checked {
        Some(t) if Some(t) == now.timeline => Verdict::Moved,
        Some(_) => Verdict::NotCheckedYet,
        None => Verdict::End(SignInsEndedFor::Timeline),
    }
}

/// The one value of `sql`, or `None` where the server does not give it to this login: a managed
/// service can withhold a function or not have it. An error that says nothing of that (the
/// server stops, the statement ran out of time, a deadlock) is an error here too.
fn given<T: FromSqlOwned>(tx: &mut Tx<'_>, sql: &'static str) -> Result<Option<T>, AuditError> {
    tx.batch("SAVEPOINT place")?;
    let value = tx.query_one(sql, &[]).and_then(|r| get(&r, 0));
    match value {
        Ok(v) => {
            tx.batch("RELEASE SAVEPOINT place")?;
            Ok(v)
        }
        Err(e) if withheld(&e) => {
            tx.batch("ROLLBACK TO SAVEPOINT place; RELEASE SAVEPOINT place")?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Whether the server answered that it does not give what was asked for.
fn withheld(e: &AuditError) -> bool {
    let AuditError::Database(db) = e else {
        return false;
    };
    db.downcast_ref::<ServerError>().is_some_and(|s| {
        let class = s.code().get(..2).unwrap_or_default();
        s.severity() == "ERROR" && !["08", "40", "53", "57", "58"].contains(&class)
    })
}

/// The statements that ask for what a server can withhold.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ask {
    pub(super) cluster: &'static str,
    pub(super) timeline: &'static str,
}

pub(super) const ASK: Ask = Ask {
    cluster: SYSTEM_IDENTIFIER,
    timeline: TIMELINE,
};

#[cfg(any(test, feature = "testing"))]
impl Default for Ask {
    fn default() -> Self {
        ASK
    }
}

#[cfg(any(test, feature = "testing"))]
impl Ask {
    /// Tests: with a function that no server has in place of the one for the system identifier,
    /// for the timeline, or for both. A `REVOKE` would be for every test on the server.
    pub(super) fn withheld(cluster: bool, timeline: bool) -> Self {
        const NONE: &str = "SELECT pg_catalog.attenuo_not_here()";
        Self {
            cluster: if cluster { NONE } else { ASK.cluster },
            timeline: if timeline { NONE } else { ASK.timeline },
        }
    }
}

/// The place of the database behind `tx`; `None` when the system identifier cannot be read.
/// With it, whether the timeline can.
fn place(tx: &mut Tx<'_>, ask: Ask) -> Result<(Option<Place>, bool), AuditError> {
    let timeline: Option<i64> = given(tx, ask.timeline)?;
    let Some(cluster) = given::<String>(tx, ask.cluster)? else {
        return Ok((None, timeline.is_some()));
    };
    let row = tx.query_one(OIDS, &[])?;
    Ok((
        Some(Place {
            cluster,
            database: get(&row, 0)?,
            table: get(&row, 1)?,
            timeline,
        }),
        timeline.is_some(),
    ))
}

/// The mark, locked; `None` with none, or one that does not read.
fn read_mark(tx: &mut Tx<'_>) -> Result<Option<Mark>, AuditError> {
    let value: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = $1 FOR UPDATE",
            &[&SIGN_INS_PLACE_KEY],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    Ok(value.and_then(|v| serde_json::from_str(&v).ok()))
}

fn write_mark(tx: &mut Tx<'_>, mark: &Mark) -> Result<(), AuditError> {
    let value = serde_json::to_string(mark)?;
    let params: [&(dyn ToSql + Sync); 2] = [&SIGN_INS_PLACE_KEY, &value];
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES ($1, $2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        &params,
    )?;
    Ok(())
}

/// Whether the login of `tx` may read what the mark of an import needs.
pub(super) enum ImportPlace {
    /// All of it.
    Readable,
    /// Not the timeline: what the operator should know.
    NoTimeline(String),
    /// Not the system identifier: why the import is refused.
    Unreadable(String),
}

/// For `attenuo store import` of a source with sign-ins, before it writes anything: without a mark
/// the first leader would delete what was copied.
pub(super) fn import_place(tx: &mut Tx<'_>, ask: Ask) -> Result<ImportPlace, AuditError> {
    let (place, timeline_known) = place(tx, ask)?;
    if place.is_some() && timeline_known {
        return Ok(ImportPlace::Readable);
    }
    let login: String = tx
        .query_one("SELECT quote_ident(current_user)", &[])
        .and_then(|r| get(&r, 0))?;
    Ok(if place.is_none() {
        ImportPlace::Unreadable(format!(
            "the source holds users' sign-ins at tools, and the login {login} may not read the \
             system identifier of the Postgres cluster: the import could not note where it wrote \
             the sign-ins, and the first leader would delete them. Run `GRANT EXECUTE ON FUNCTION \
             pg_catalog.pg_control_system() TO {login}, attenuo_runtime` as a superuser, and \
             import again"
        ))
    } else {
        ImportPlace::NoTimeline(format!(
            "the login {login} may not read the timeline of the database, so the import cannot \
             note it. A server whose login may read it deletes the copied sign-ins of users at \
             tools when it first takes the lead, and the users sign in again. To keep them, stop \
             here, run `GRANT EXECUTE ON FUNCTION pg_catalog.pg_current_wal_lsn(), \
             pg_catalog.pg_walfile_name(pg_lsn) TO {login}, attenuo_runtime` as a superuser, and \
             import again into a new schema"
        ))
    })
}

/// For `attenuo store import`, in the transaction that copied sign-ins: they belong here, so the
/// first server on the schema keeps them. [`import_place`] said before that the place can be read.
pub(super) fn mark_imported(tx: &mut Tx<'_>, ask: Ask) -> Result<(), AuditError> {
    let (Some(place), _) = place(tx, ask)? else {
        return Err(AuditError::Storage(
            "the system identifier of the Postgres cluster can no longer be read".into(),
        ));
    };
    write_mark(tx, &Mark { place, ended: None })
}

/// Delete the sign-ins of every tenant, and say how many there were. The rows are found in the
/// platform scope, which reads those of every tenant and writes none, and deleted in the scope of
/// each tenant. The lock waits for a write of an earlier term that is still at its commit.
fn delete_all(tx: &mut Tx<'_>) -> Result<u64, AuditError> {
    tx.batch("LOCK TABLE user_connections IN SHARE ROW EXCLUSIVE MODE")?;
    let mut ended = 0;
    let mut after = String::new();
    loop {
        tx.batch(&Scope::Platform.settings_sql()?)?;
        let next: Option<String> = tx
            .query_opt(NEXT_TENANT, &[&after])?
            .map(|r| get(&r, 0))
            .transpose()?;
        let Some(name) = next else {
            return Ok(ended);
        };
        let default = TenantId::default_tenant();
        let tenant = if name == default.as_str() {
            default
        } else {
            TenantId::parse(&name).map_err(|_| {
                AuditError::Storage("user_connections: a row names no tenant that can be".into())
            })?
        };
        tx.batch(&Scope::Tenant(&tenant).settings_sql()?)?;
        let gone = tx.execute(DELETE_OF_TENANT, &[&name])?;
        // Under forced row-level security a delete in another scope takes 0 rows with no error.
        if gone == 0 {
            return Err(AuditError::Storage(
                "user_connections: the rows of a tenant could not be deleted".into(),
            ));
        }
        ended += gone;
        after = name;
    }
}

impl PostgresLeaseStore {
    fn ask(&self) -> Ask {
        #[cfg(any(test, feature = "testing"))]
        {
            *self
                .counters
                .place_asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        #[cfg(not(any(test, feature = "testing")))]
        ASK
    }

    /// End the sign-ins that were not written where this database is (see the module). For a node
    /// that takes the lead, before it serves. `needed` says that `[connect]` is on: a place that
    /// cannot be read is then an error, and without it the sign-ins end and no mark is kept.
    ///
    /// The transaction has `within` for all it does, in place of the store's own timeouts: a
    /// deletion of a million rows takes longer than these allow. When that is not enough, nothing
    /// was deleted.
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Storage`] when `needed` and the system identifier cannot be
    /// read, or when the database is on a timeline that the lease has not checked yet. Nothing was
    /// ended then.
    pub fn end_restored_sign_ins(
        &self,
        now: OffsetDateTime,
        needed: bool,
        within: Duration,
    ) -> Result<SignInsAtTakeover, AuditError> {
        let at = fmt_time(now)?;
        let lossy = matches!(
            self.pool.manager().config.replication,
            None | Some(ReplicationMode::AsyncAccepted)
        );
        self.platform_write_within(within, |tx| {
            let (here, timeline_known) = place(tx, self.ask())?;
            if here.is_none() && needed {
                return Err(AuditError::Storage(NO_RIGHT.into()));
            }
            let mark = read_mark(tx)?;
            let verdict = match &here {
                None => Verdict::End(SignInsEndedFor::Unreadable),
                Some(here) => judge(mark.as_ref(), here, timelines(&self.fence, lossy, &mark)),
            };
            let owed = mark.and_then(|m| m.ended);
            let why =
                match verdict {
                    Verdict::NotCheckedYet => return Err(AuditError::Storage(
                        "the database is on a new timeline that the leader lease has not checked \
                         yet"
                        .into(),
                    )),
                    Verdict::Same => {
                        return Ok(SignInsAtTakeover {
                            ended: owed,
                            ended_now: false,
                            timeline_known,
                            mark_kept: true,
                        })
                    }
                    Verdict::Moved => None,
                    Verdict::End(why) => Some(why),
                };
            let gone = if why.is_some() { delete_all(tx)? } else { 0 };
            let ended = match why.filter(|_| gone > 0) {
                // One record for both, when the one of an earlier call is still to be written.
                Some(why) => Some(EndedSignIns {
                    at: at.clone(),
                    user_connections: gone.saturating_add(
                        owed.as_ref().map_or(0, |earlier| earlier.user_connections),
                    ),
                    why,
                }),
                None => owed,
            };
            let mark_kept = here.is_some();
            if let Some(place) = here {
                write_mark(
                    tx,
                    &Mark {
                        place,
                        ended: ended.clone(),
                    },
                )?;
            }
            Ok(SignInsAtTakeover {
                ended,
                ended_now: gone > 0,
                timeline_known,
                mark_kept,
            })
        })
    }

    /// The record of what was ended is in the audit log: take it out of the mark.
    ///
    /// # Errors
    ///
    /// A store fault. The next takeover then writes one more record.
    pub fn forget_ended_sign_ins(&self) -> Result<(), AuditError> {
        self.write(|tx| {
            let Some(mark) = read_mark(tx)? else {
                return Ok(());
            };
            write_mark(
                tx,
                &Mark {
                    ended: None,
                    ..mark
                },
            )
        })
    }
}

/// The refusal where the system identifier cannot be read.
const NO_RIGHT: &str = "the database login may not read the system identifier of the Postgres \
     cluster, so nothing tells whether users' sign-ins were restored from a backup. Run `GRANT \
     EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO attenuo_runtime` as a superuser, or \
     turn `[connect]` off";

fn timelines(fence: &Fence, lossy: bool, mark: &Option<Mark>) -> Timelines {
    let was = mark.as_ref().and_then(|m| m.place.timeline);
    Timelines {
        lossy,
        seen: was.is_some_and(|t| fence.timeline_seen(t)),
        checked: fence.timeline_checked(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here() -> Place {
        Place {
            cluster: "7".into(),
            database: 1,
            table: 2,
            timeline: Some(3),
        }
    }

    const KEPT: Timelines = Timelines {
        lossy: false,
        seen: true,
        checked: Some(3),
    };

    fn judged(was: Place, timelines: Timelines) -> Verdict {
        let mark = Mark {
            place: was,
            ended: None,
        };
        judge(Some(&mark), &here(), timelines)
    }

    /// Each of the three names alone ends the sign-ins, whatever is known of the timelines, and
    /// the first that differs is the one named.
    #[test]
    fn each_part_of_the_place_is_compared() {
        use SignInsEndedFor::{Cluster, Database, NoMark, Table};
        assert_eq!(judge(None, &here(), KEPT), Verdict::End(NoMark));
        assert_eq!(judged(here(), KEPT), Verdict::Same);
        for (was, why) in [
            (
                Place {
                    cluster: "8".into(),
                    ..here()
                },
                Cluster,
            ),
            (
                Place {
                    database: 9,
                    ..here()
                },
                Database,
            ),
            (Place { table: 9, ..here() }, Table),
            (
                Place {
                    table: 9,
                    timeline: Some(2),
                    ..here()
                },
                Table,
            ),
        ] {
            assert_eq!(judged(was, KEPT), Verdict::End(why));
        }
    }

    /// On a new timeline the sign-ins stay only when nothing could be lost, this process saw the
    /// old one and the check passed on the new one.
    #[test]
    fn a_new_timeline_alone_keeps_the_sign_ins_under_both_conditions_only() {
        let was = |timeline| Place { timeline, ..here() };
        let ended = Verdict::End(SignInsEndedFor::Timeline);
        assert_eq!(judged(was(Some(2)), KEPT), Verdict::Moved);
        for (timelines, want) in [
            (
                Timelines {
                    lossy: true,
                    ..KEPT
                },
                ended,
            ),
            (
                Timelines {
                    seen: false,
                    ..KEPT
                },
                ended,
            ),
            (
                Timelines {
                    checked: None,
                    ..KEPT
                },
                ended,
            ),
            (
                Timelines {
                    checked: Some(2),
                    ..KEPT
                },
                Verdict::NotCheckedYet,
            ),
            (
                Timelines {
                    checked: Some(2),
                    seen: false,
                    ..KEPT
                },
                ended,
            ),
        ] {
            assert_eq!(judged(was(Some(2)), timelines), want, "{timelines:?}");
        }
        // No failover goes back to an earlier one.
        assert_eq!(judged(was(Some(4)), KEPT), ended);
        // A timeline that could not be read then, or cannot now, is not one that was seen.
        assert_eq!(judged(was(None), KEPT), ended);
        let mark = Mark {
            place: here(),
            ended: None,
        };
        assert_eq!(judge(Some(&mark), &was(None), KEPT), ended);
        let unread = Mark {
            place: was(None),
            ended: None,
        };
        assert_eq!(judge(Some(&unread), &was(None), KEPT), Verdict::Same);
    }

    /// The form that is stored.
    #[test]
    fn the_mark_reads_back() {
        let mut mark = Mark {
            place: here(),
            ended: None,
        };
        let plain = r#"{"cluster":"7","database":1,"table":2,"timeline":3}"#;
        assert_eq!(serde_json::to_string(&mark).unwrap(), plain);
        assert_eq!(serde_json::from_str::<Mark>(plain).unwrap(), mark);
        mark.ended = Some(EndedSignIns {
            at: "2027-01-02T00:00:00Z".into(),
            user_connections: 4,
            why: SignInsEndedFor::NoMark,
        });
        let text = serde_json::to_string(&mark).unwrap();
        assert!(text.contains(r#""why":"no_mark""#), "{text}");
        assert_eq!(serde_json::from_str::<Mark>(&text).unwrap(), mark);
    }
}
