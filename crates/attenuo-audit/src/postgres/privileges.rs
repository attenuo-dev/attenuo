//! The start-up privilege check of ADR-0037 section 8 (plan PR 11), and the pooler check by
//! backend id of section 9.
//!
//! The triggers and the role split hold only if the server's logins cannot step around them.
//! So the server refuses to start when its runtime login, or its prune login:
//!
//! - is a superuser, or has `BYPASSRLS`, `CREATEROLE` or `CREATEDB` (the attributes
//!   `roles.sql` refuses on its own roles);
//! - owns the schema, or a table, view, sequence or function in it, or is a member of a role
//!   that does (an owner can turn a trigger off);
//! - may `CREATE` in the schema or in `public`, or make temporary tables (`TEMP` on the
//!   database), which could shadow a table name;
//! - may `SET session_replication_role`, which turns ordinary triggers off, or has a role or
//!   database setting of it (every connection of the store also refuses a session whose
//!   `session_replication_role` is not `origin`).
//!
//! Both the session user (the login) and the current user are checked, and with them every
//! role either reaches through role memberships, at any depth and whatever the membership's
//! `INHERIT` option (a member may `SET ROLE` to it). A member of a managed service's
//! administrator role (`rds_superuser`, `cloudsqlsuperuser`, `azure_pg_admin`) is refused by
//! the role's name. The prune login must
//! also be a member of `attenuo_prune`, or every prune fails. A runtime login that is a member
//! of `attenuo_prune` is reported (the role split then protects nothing), not refused.
//!
//! The pooler check ([`check_backend_pid`]) asks one connection for its backend's process id
//! in several transactions: a pooler in transaction mode may answer from another backend.
//! It is a second net beside the marker check that every store runs at open.

use super::{get, Connector, Deadline, PostgresConfig};
use crate::error::AuditError;

/// Which of the server's logins is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    /// The runtime login (`[store] url`), a member of `attenuo_runtime`.
    Runtime,
    /// The prune login (`[store] prune_url`), a member of `attenuo_prune`.
    Prune,
}

impl Login {
    fn key(self) -> &'static str {
        match self {
            Self::Runtime => "url",
            Self::Prune => "prune_url",
        }
    }
}

/// What the check found about a login, beyond what it refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeReport {
    /// The login (`session_user`).
    pub login: String,
    /// Things worth a warning that do not stop the start.
    pub warnings: Vec<String>,
}

/// What the catalogue says about the login, for [`judge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `session_user` and `current_user` (one name when they are the same).
    pub names: Vec<String>,
    /// Superuser, of either.
    pub superuser: bool,
    /// `BYPASSRLS`, of either.
    pub bypass_rls: bool,
    /// `CREATEROLE`, of either.
    pub create_role: bool,
    /// `CREATEDB`, of either.
    pub create_db: bool,
    /// The schema exists.
    pub schema_exists: bool,
    /// The login is (a member of) the schema's owner.
    pub owns_schema: bool,
    /// The login is (a member of) the owner of a relation or a function in the schema.
    pub owns_objects: bool,
    /// `CREATE` on the schema.
    pub create_in_schema: bool,
    /// `CREATE` on `public`.
    pub create_in_public: bool,
    /// `TEMP` on the database.
    pub temp: bool,
    /// May `SET session_replication_role`.
    pub set_replication_role: bool,
    /// `pg_db_role_setting` sets `session_replication_role` for the login, the current user
    /// or every role, in any database (`ALTER ROLE ... SET`, `ALTER DATABASE ... SET`).
    pub replication_role_setting: bool,
    /// A member of `attenuo_prune`.
    pub prune_member: bool,
    /// The managed services' administrator roles ([`MANAGED_ADMIN_ROLES`]) the login reaches.
    pub managed_admin: Vec<String>,
    /// The roles the login reaches through memberships that hold something refused here.
    pub privileged_via: Vec<String>,
}

/// The verdict on `facts` for `login`: every refusal, joined, or the warnings.
///
/// # Errors
///
/// [`AuditError::Storage`] naming each privilege the login must not have.
pub fn judge(login: Login, schema: &str, facts: &Facts) -> Result<Vec<String>, AuditError> {
    let mut refused = Vec::new();
    let mut refuse = |yes: bool, what: &str| {
        if yes {
            refused.push(what.to_owned());
        }
    };
    refuse(facts.superuser, "is a superuser");
    refuse(facts.bypass_rls, "has BYPASSRLS");
    refuse(facts.create_role, "has CREATEROLE");
    refuse(facts.create_db, "has CREATEDB");
    refuse(!facts.schema_exists, &format!("finds no schema {schema}"));
    refuse(
        facts.owns_schema,
        &format!("owns the schema {schema} (or is a member of its owner)"),
    );
    refuse(
        facts.owns_objects,
        &format!("owns a table or function in {schema} (or is a member of its owner)"),
    );
    refuse(facts.create_in_schema, &format!("may CREATE in {schema}"));
    refuse(facts.create_in_public, "may CREATE in public");
    refuse(
        facts.temp,
        "may make temporary tables (TEMP on the database)",
    );
    refuse(
        facts.set_replication_role,
        "may SET session_replication_role",
    );
    refuse(
        facts.replication_role_setting,
        "has a role or database setting of session_replication_role (it turns the audit \
         triggers off; remove it with ALTER ROLE or ALTER DATABASE ... RESET)",
    );
    for role in &facts.managed_admin {
        refuse(true, &format!("is a member of the administrator role {role}"));
    }
    if login == Login::Prune {
        refuse(!facts.prune_member, "is not a member of attenuo_prune");
    }
    if !refused.is_empty() {
        let via = if facts.privileged_via.is_empty() {
            String::new()
        } else {
            format!(
                " (through its membership in {})",
                facts.privileged_via.join(", ")
            )
        };
        return Err(AuditError::Storage(format!(
            "Postgres: the login of [store] {} ({}) {}{via}: the server does not start with a \
             login that can step around the audit triggers or the role split (ADR-0037 section \
             8); use a login made by roles.sql",
            login.key(),
            facts.names.join(" as "),
            refused.join(", ")
        )));
    }
    let mut warnings = Vec::new();
    if login == Login::Runtime && facts.prune_member {
        warnings.push(format!(
            "the runtime login ({}) is a member of attenuo_prune: it can delete pruned audit \
             rows itself, so the role split protects nothing; use a separate prune login",
            facts.names.join(" as ")
        ));
    }
    Ok(warnings)
}

/// Read the [`Facts`] of the login of `config` on a connection of its own, and judge them.
///
/// # Errors
///
/// [`AuditError::Storage`] for a login [`judge`] refuses; the database cannot be reached.
pub fn check_login(config: &PostgresConfig, login: Login) -> Result<PrivilegeReport, AuditError> {
    let connector = Connector::new(config)?;
    let mut conn = connector.connect()?;
    let deadline = Deadline::after(config.io_timeout);
    let schema = config.schema.as_str();
    let rows = conn.query("SELECT session_user::text, current_user::text", &[], deadline)?;
    let row = rows
        .first()
        .ok_or_else(|| AuditError::Storage("Postgres: no role rows".into()))?;
    let session: String = get(row, 0)?;
    let current: String = get(row, 1)?;
    let mut facts = Facts {
        names: if session == current {
            vec![session.clone()]
        } else {
            vec![session.clone(), current.clone()]
        },
        ..Facts::default()
    };
    // Every role either user reaches through `pg_auth_members`, at any depth, whatever the
    // membership's INHERIT and SET options: a member may `SET ROLE` to it (or be granted
    // that later), and then has its attributes and privileges.
    let reached = conn.query(REACHED_ROLES, &[], deadline)?;
    if reached.is_empty() {
        return Err(AuditError::Storage("Postgres: no role rows".into()));
    }
    for (i, row) in reached.iter().enumerate() {
        let oid: u32 = get(row, 0)?;
        let name: String = get(row, 1)?;
        let attrs = [
            get::<bool>(row, 2)?,
            get::<bool>(row, 3)?,
            get::<bool>(row, 4)?,
            get::<bool>(row, 5)?,
        ];
        facts.superuser |= attrs[0];
        facts.bypass_rls |= attrs[1];
        facts.create_role |= attrs[2];
        facts.create_db |= attrs[3];
        if MANAGED_ADMIN_ROLES.contains(&name.as_str()) {
            facts.managed_admin.push(name.clone());
        }
        let rows = conn.query(ROLE_FACTS, &[&schema, &oid], deadline)?;
        let r = rows
            .first()
            .ok_or_else(|| AuditError::Storage("Postgres: no privilege row".into()))?;
        if i == 0 {
            facts.schema_exists = get(r, 0)?;
        }
        let found = [
            get::<bool>(r, 1)?,
            get::<bool>(r, 2)?,
            get::<bool>(r, 3)?,
            get::<bool>(r, 4)?,
            get::<bool>(r, 5)?,
        ];
        facts.owns_schema |= found[0];
        facts.owns_objects |= found[1];
        facts.create_in_schema |= found[2];
        facts.temp |= found[3];
        facts.create_in_public |= found[4];
        facts.prune_member |= get::<bool>(r, 6)?;
        // `has_parameter_privilege` exists from Postgres 15; before it, only a superuser may
        // set the parameter, which the attributes above already refuse.
        let mut set_role = false;
        if conn.server_version >= 150_000 {
            let rows = conn.query(ROLE_SET_REPLICATION_ROLE, &[&oid], deadline)?;
            if let Some(r) = rows.first() {
                set_role = get::<bool>(r, 0)?;
            }
        }
        facts.set_replication_role |= set_role;
        let login_itself = name == session || name == current;
        if !login_itself && (attrs.contains(&true) || found.contains(&true) || set_role) {
            facts.privileged_via.push(name);
        }
    }
    let rows = conn.query(REPLICATION_ROLE_SETTING, &[], deadline)?;
    if let Some(r) = rows.first() {
        facts.replication_role_setting = get::<bool>(r, 0)?;
    }
    let warnings = judge(login, schema, &facts)?;
    Ok(PrivilegeReport {
        login: session,
        warnings,
    })
}

/// The managed services' administrator roles, refused by name: their powers are not all in
/// the attributes the check reads.
pub const MANAGED_ADMIN_ROLES: &[&str] = &["rds_superuser", "cloudsqlsuperuser", "azure_pg_admin"];

/// The session user, the current user and every role either reaches through
/// `pg_auth_members`, at any depth, with their attributes.
const REACHED_ROLES: &str = "WITH RECURSIVE reach(oid) AS ( \
     SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname IN (session_user, current_user) \
     UNION SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN reach ON m.member = reach.oid) \
     SELECT r.oid, r.rolname::text, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb \
     FROM pg_catalog.pg_roles r JOIN reach ON reach.oid = r.oid ORDER BY r.rolname";

/// The privileges of one role (`$2`, its oid) in the schema `$1`: the schema exists, the role
/// is a member of the schema's owner, of the owner of a relation or function in it, may
/// `CREATE` in it, may make temporary tables, may `CREATE` in `public`, is a member of
/// `attenuo_prune`.
const ROLE_FACTS: &str = "SELECT \
     EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = $1), \
     COALESCE((SELECT pg_catalog.pg_has_role($2::oid, n.nspowner, 'MEMBER') \
     FROM pg_catalog.pg_namespace n WHERE n.nspname = $1), false), \
     EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n \
     ON n.oid = c.relnamespace WHERE n.nspname = $1 AND pg_catalog.pg_has_role($2::oid, c.relowner, \
     'MEMBER')) OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n \
     ON n.oid = p.pronamespace WHERE n.nspname = $1 AND pg_catalog.pg_has_role($2::oid, p.proowner, \
     'MEMBER')), \
     COALESCE((SELECT pg_catalog.has_schema_privilege($2::oid, n.oid, 'CREATE') \
     FROM pg_catalog.pg_namespace n WHERE n.nspname = $1), false), \
     pg_catalog.has_database_privilege($2::oid, pg_catalog.current_database(), 'TEMP'), \
     COALESCE((SELECT pg_catalog.has_schema_privilege($2::oid, n.oid, 'CREATE') \
     FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public'), false), \
     EXISTS (SELECT 1 FROM pg_catalog.pg_roles g WHERE g.rolname = 'attenuo_prune' \
     AND pg_catalog.pg_has_role($2::oid, g.oid, 'MEMBER'))";

const ROLE_SET_REPLICATION_ROLE: &str =
    "SELECT pg_catalog.has_parameter_privilege($1::oid, 'session_replication_role', 'SET')";

/// A `pg_db_role_setting` entry that sets `session_replication_role` for the session user,
/// the current user or every role, in any database. (The connection itself refuses one that is
/// in effect now; this also finds one for another database or the other user.)
const REPLICATION_ROLE_SETTING: &str = "SELECT EXISTS (SELECT 1 FROM \
     pg_catalog.pg_db_role_setting s, pg_catalog.unnest(s.setconfig) c \
     WHERE (s.setrole = 0 OR s.setrole IN (SELECT r.oid FROM pg_catalog.pg_roles r \
     WHERE r.rolname IN (session_user, current_user))) \
     AND pg_catalog.lower(c) LIKE 'session\\_replication\\_role=%')";

/// How many transactions [`check_backend_pid`] compares.
pub const PID_PROBES: usize = 4;

/// Refuse a connection whose transactions are answered by more than one backend: a pooler in
/// transaction mode (ADR-0037 section 9). One connection, [`PID_PROBES`] transactions, each
/// asking `pg_backend_pid()`; a second connection holds a transaction open meanwhile, so a
/// pooler with a free backend is pushed to hand out another one. A direct connection or a
/// session-mode pooler answers the same id every time.
///
/// # Errors
///
/// [`AuditError::Storage`] when two ids differ; the database cannot be reached.
pub fn check_backend_pid(config: &PostgresConfig) -> Result<(), AuditError> {
    match backend_pids(config) {
        // Any statement of the check, not only the probe: the connect's own statements and
        // the second connection's go through the pooler too.
        Err(e) if super::pooler_sign(&e) => pid_verdict(&[0, 1]),
        other => other,
    }
}

fn backend_pids(config: &PostgresConfig) -> Result<(), AuditError> {
    let connector = Connector::new(config)?;
    let mut first = connector.connect()?;
    let mut second = connector.connect()?;
    let deadline = Deadline::after(config.io_timeout);
    let mut seen = Vec::with_capacity(PID_PROBES);
    for i in 0..PID_PROBES {
        if i % 2 == 1 {
            second.batch("BEGIN; SELECT 1", deadline)?;
        }
        let pid = (|| {
            first.batch("BEGIN", deadline)?;
            let rows = first.query("SELECT pg_catalog.pg_backend_pid()", &[], deadline)?;
            first.batch("COMMIT", deadline)?;
            match rows.first() {
                Some(r) => get::<i32>(r, 0),
                None => Err(AuditError::Storage("Postgres: no backend pid".into())),
            }
        })();
        if i % 2 == 1 {
            let _ = second.batch("ROLLBACK", deadline);
        }
        match pid {
            Ok(pid) => seen.push(pid),
            // A statement prepared in one transaction and gone in the next, or another
            // client's of the same name already there: the transaction reached another
            // backend (a transaction-mode pooler without prepared statement support).
            Err(e) if super::pooler_sign(&e) => return pid_verdict(&[0, 1]),
            Err(e) => return Err(e),
        }
    }
    pid_verdict(&seen)
}

/// Whether every transaction reached the same backend.
///
/// # Errors
///
/// [`AuditError::Storage`] when two ids differ.
pub fn pid_verdict(seen: &[i32]) -> Result<(), AuditError> {
    if seen.windows(2).all(|w| w[0] == w[1]) {
        return Ok(());
    }
    Err(AuditError::Storage(
        "Postgres: transactions on one connection reached different backends (a pooler in \
         transaction mode); use direct connections or a pooler in session mode (ADR-0037 \
         section 9)"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> Facts {
        Facts {
            names: vec!["attenuo_runtime_a".into()],
            schema_exists: true,
            ..Facts::default()
        }
    }

    #[test]
    fn a_plain_runtime_login_passes() {
        assert_eq!(
            judge(Login::Runtime, "attenuo", &clean()).unwrap(),
            Vec::<String>::new()
        );
    }

    /// Every privilege of the list is refused on its own.
    #[test]
    fn each_privilege_is_refused_alone() {
        type Case = (fn(&mut Facts), &'static str);
        let cases: Vec<Case> = vec![
            (|f| f.superuser = true, "superuser"),
            (|f| f.bypass_rls = true, "BYPASSRLS"),
            (|f| f.create_role = true, "CREATEROLE"),
            (|f| f.create_db = true, "CREATEDB"),
            (|f| f.schema_exists = false, "finds no schema"),
            (|f| f.owns_schema = true, "owns the schema"),
            (|f| f.owns_objects = true, "owns a table"),
            (|f| f.create_in_schema = true, "may CREATE in attenuo"),
            (|f| f.create_in_public = true, "may CREATE in public"),
            (|f| f.temp = true, "TEMP"),
            (
                |f| f.set_replication_role = true,
                "session_replication_role",
            ),
            (
                |f| f.replication_role_setting = true,
                "setting of session_replication_role",
            ),
        ];
        for login in [Login::Runtime, Login::Prune] {
            for (change, needle) in &cases {
                let mut f = clean();
                f.prune_member = true;
                change(&mut f);
                let e = judge(login, "attenuo", &f).unwrap_err().to_string();
                assert!(e.contains(needle), "{login:?} {needle}: {e}");
            }
        }
    }

    #[test]
    fn the_prune_login_must_be_in_the_prune_role_and_the_runtime_login_is_warned() {
        let e = judge(Login::Prune, "attenuo", &clean())
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a member of attenuo_prune"), "{e}");
        let mut f = clean();
        f.prune_member = true;
        assert!(judge(Login::Prune, "attenuo", &f).unwrap().is_empty());
        let w = judge(Login::Runtime, "attenuo", &f).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("role split protects nothing"), "{}", w[0]);
    }

    #[test]
    fn a_managed_admin_role_and_the_role_reached_are_named() {
        let mut f = clean();
        f.managed_admin = vec!["cloudsqlsuperuser".into()];
        let e = judge(Login::Runtime, "attenuo", &f).unwrap_err().to_string();
        assert!(e.contains("administrator role cloudsqlsuperuser"), "{e}");
        let mut f = clean();
        f.create_role = true;
        f.privileged_via = vec!["admins".into()];
        let e = judge(Login::Runtime, "attenuo", &f).unwrap_err().to_string();
        assert!(e.contains("through its membership in admins"), "{e}");
    }

    #[test]
    fn the_pid_check_needs_one_backend() {
        pid_verdict(&[7, 7, 7, 7]).unwrap();
        pid_verdict(&[7]).unwrap();
        assert!(pid_verdict(&[7, 7, 8, 7]).is_err());
    }
}
