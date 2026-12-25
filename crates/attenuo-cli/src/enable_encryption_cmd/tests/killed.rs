//! The command as a process that is killed in the middle of a write, and the next run. The process
//! is this test binary again, with the command line in its environment: the shipped command has no
//! way to get to the step.

use std::process::{Child, Command as Process, Stdio};
use std::time::{Duration, Instant};

use super::*;

/// What the process does, as JSON: the store it reads as a build that knows sealed records, and
/// the arguments after `store enable-encryption`.
const ARGV: &str = "ATTENUO_TEST_KILLED_ARGV";
const NAME: &str = "enable_encryption_cmd::tests::killed::the_process_that_is_killed";

/// The process that the tests here start. It does nothing when it is run as a test.
#[test]
fn the_process_that_is_killed() {
    let Ok(argv) = std::env::var(ARGV) else {
        return;
    };
    let (store, argv): (String, Vec<String>) = serde_json::from_str(&argv).unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&store);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let a = answer(&args(&argv), NOW).unwrap();
    panic!("it was not killed: {a:?}");
}

/// The command in a process of its own, killed at the end of the test at the latest.
struct Run(Child);

impl Run {
    fn start(keys: &Keys, store: &str, flags: &[&str]) -> Self {
        let config = keys.config();
        let mut argv = vec!["--config", config.to_str().unwrap(), "--operator", "ops"];
        argv.extend(flags);
        argv.extend(REAL);
        let child = Process::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(ARGV, serde_json::to_string(&(store, argv)).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }

    /// Wait until `there` says that the process is where it is to be killed.
    #[track_caller]
    fn wait_until(&mut self, mut there: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !there() {
            let ended = self.0.try_wait().unwrap();
            assert!(ended.is_none(), "it ended by itself: {ended:?}");
            assert!(Instant::now() < end, "it did not get there");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Kill it: it closes nothing and rolls nothing back.
    #[track_caller]
    fn kill(mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "it runs");
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(status.signal(), Some(9), "{status:?}");
        }
        assert!(!status.success());
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Killed inside the write transaction of each point, with the write-ahead log, its index and the
/// lock file left as they are. The store is what the last commit left, and the next run finishes
/// the step.
#[test]
fn a_killed_run_on_a_file_is_finished_by_the_next() {
    let enable = &STEP[..1];
    for (write, committed, state) in [
        (
            "INSERT ON audit WHEN NEW.tool = 'encryption.enable'",
            &[][..],
            EncryptionState::NotEnabled,
        ),
        (
            "INSERT ON encryption_keys WHEN NEW.purpose = 'index'",
            enable,
            EncryptionState::Unfinished,
        ),
        (
            "INSERT ON audit WHEN NEW.tool = 'encryption.dek_created'",
            &STEP[..2],
            EncryptionState::Unfinished,
        ),
        // The last of the three keys: the other two are written and not committed.
        (
            "UPDATE ON budget_meta WHEN NEW.key = 'user_key'",
            &STEP[..],
            EncryptionState::Unfinished,
        ),
    ] {
        let f = File::new();
        let clear = f.rows("SELECT value FROM budget_meta");
        // A statement that does not end in the time of a test: three rows, joined 40 times.
        let rows: Vec<String> = (0..40).map(|i| format!("budget_meta b{i}")).collect();
        f.sql(&format!(
            "CREATE TRIGGER hold BEFORE {write} BEGIN \
             SELECT count(*) FROM {} WHERE b0.value > random(); END",
            rows.join(", ")
        ));
        let db = f.db();
        let path = db.to_str().unwrap();
        let mut run = Run::start(&f.keys, path, &["--db", path]);
        let look = rusqlite::Connection::open(&db).unwrap();
        look.busy_timeout(Duration::ZERO).unwrap();
        let mut held = 0;
        run.wait_until(|| {
            // It holds the write lock for as long as it is in that statement, after the commit of
            // what comes before. Every other transaction of the step ends at once.
            let tools = "SELECT count(*) FROM audit WHERE seq > 3";
            let done: i64 = look.query_row(tools, [], |r| r.get(0)).unwrap();
            let free = look.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_ok();
            held = if done == committed.len() as i64 && !free {
                held + 1
            } else {
                0
            };
            held == 10
        });
        drop(look);
        run.kill();

        let mut wal = db.clone().into_os_string();
        wal.push("-wal");
        assert!(Path::new(&wal).exists(), "{write}: nobody closed the file");
        // The first program that reads what was left is the command's own dry run.
        report_shape(&f.run(DRY), state.as_str(), false);
        assert_eq!(f.state(), state, "{write}");
        let log = SqliteAudit::open(&db).unwrap();
        assert_eq!(&tools(&log)[3..], committed, "{write}");
        drop(log);
        assert_eq!(f.rows("SELECT value FROM budget_meta"), clear, "{write}");

        f.sql("DROP TRIGGER hold");
        report_shape(&f.run(REAL), "enabled", true);
        let mut files = f.bytes();
        files.extend(std::fs::read(&wal).unwrap_or_default());
        for key in &clear {
            let left = files.windows(key.len()).any(|w| w == key.as_bytes());
            assert!(!left, "{write}: a clear key is left");
        }
        f.a_server_goes_on();
    }
}

#[cfg(feature = "postgres")]
mod on_postgres {
    use super::super::postgres::{connect, Db};
    use super::*;

    /// The same on a schema. The killed run keeps the lease until it runs out, and the next run
    /// says so.
    #[test]
    fn a_killed_run_on_a_schema_is_finished_by_the_next() {
        let test = "a_killed_run_on_a_schema_is_finished_by_the_next";
        for (table, column, value, committed) in [
            ("audit", "tool", STEP[2], 2),
            ("budget_meta", "key", "user_key", 3),
        ] {
            let Some(db) = Db::new(test) else { return };
            db.s.sql(&format!(
                "ALTER TABLE {{schema}}.{table} ADD CONSTRAINT hold CHECK \
                 (CASE WHEN {column} = '{value}' THEN pg_sleep(600)::text IS NOT NULL \
                  ELSE true END) NOT VALID"
            ));
            let mut run = Run::start(&db.keys, &db.s.config.schema, &connect(&db.s));
            // Other suites may use the cluster: only a session that sleeps in this schema's lock
            // is the one. The table's lock names it.
            let sleeps = format!(
                "SELECT string_agg(DISTINCT a.pid::text, ',') FROM pg_stat_activity a \
                 JOIN pg_locks l ON l.pid = a.pid WHERE a.wait_event = 'PgSleep' \
                 AND l.relation = '{}.{table}'::regclass",
                db.s.config.schema
            );
            let mut pid = String::new();
            run.wait_until(|| {
                pid = db.text(&sleeps);
                !pid.is_empty()
            });
            run.kill();
            // The server ends the session of a client that is gone when its statement is done.
            db.text(&format!("SELECT pg_terminate_backend({pid})"));
            run_ended(&db, &sleeps);

            let steps: Vec<&str> = STEP[..committed].to_vec();
            assert_eq!(db.tools(), steps.join(","), "{table}");
            let clear = "SELECT count(*) FROM budget_meta WHERE length(value) = 64";
            assert_eq!(db.text(clear), "3", "{table}");
            db.s.sql(&format!(
                "ALTER TABLE {{schema}}.{table} DROP CONSTRAINT hold"
            ));
            refusal(&db.run(REAL), "in_use");
            let end = Instant::now() + Duration::from_secs(30);
            let finished = loop {
                let a = db.run(REAL);
                if a.outcome == Outcome::Ok {
                    break a;
                }
                refusal(&a, "in_use");
                assert!(
                    Instant::now() < end,
                    "the lease of the killed run did not end"
                );
                std::thread::sleep(Duration::from_millis(500));
            };
            report_shape(&finished, "enabled", true);
            db.a_server_goes_on();
        }
    }

    #[track_caller]
    fn run_ended(db: &Db, sleeps: &str) {
        let end = Instant::now() + Duration::from_secs(30);
        while !db.text(sleeps).is_empty() {
            assert!(Instant::now() < end, "its session did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
