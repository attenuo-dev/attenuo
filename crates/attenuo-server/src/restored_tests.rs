//! What a start on a restored backup says it ended: the numbers in the log line, and in the digest
//! of the audit record.

use attenuo_audit::{EndedAccess, SqliteAudit};
use attenuo_core::ToolCall;

use super::*;
use crate::tenancy::platform::platform_tests::logged;

const NOW: OffsetDateTime = time::macros::datetime!(2026-12-25 12:00 UTC);

/// A start that ended the access of a backup, with another number of each kind.
fn ended() -> RestoredStart {
    RestoredStart {
        mark: BackupMark {
            taken_at: Some("2026-12-24T00:00:00Z".into()),
            head_seq: Some(41),
            head_hash: Some("ab".into()),
            access: RestoredAccess::End,
            ended: Some(EndedAccess {
                at: "2026-12-25T12:00:00Z".into(),
                leases: 2,
                console_sessions: 5,
                user_connections: 7,
            }),
            by_operator: false,
        },
        ended_now: true,
    }
}

/// The operator reads the numbers in the log line, and can prove them with the record: its
/// digest is that of the details, the numbers with them.
#[test]
fn the_log_line_and_the_record_hold_what_was_ended() {
    let dir = tempfile::tempdir().unwrap();
    let audit = SqliteAudit::open(dir.path().join("audit.sqlite")).unwrap();
    let mut forgotten = false;
    let ((), lines) = logged(|| {
        record_at_start("a.sqlite", &audit, &ended(), None, NOW, || {
            forgotten = true;
            Ok(())
        });
    });
    assert!(forgotten, "{lines}");
    let told: Vec<&str> = lines
        .lines()
        .filter(|l| l.contains("this database is a restored backup"))
        .collect();
    assert_eq!(told.len(), 1, "{lines}");
    for field in [
        "taken_at=\"2026-12-24T00:00:00Z\"",
        "head_seq=41",
        "leases=2",
        "console_sessions=5",
        "user_connections=7",
    ] {
        assert!(told[0].contains(field), "{field}: {lines}");
    }

    let entries = audit.range(1, 10).unwrap();
    assert_eq!(entries.len(), 1);
    let record = &entries[0].record;
    let details = json!({
        "taken_at": "2026-12-24T00:00:00Z",
        "head_seq": 41,
        "head_hash": "ab",
        "ended": {
            "at": "2026-12-25T12:00:00Z",
            "leases": 2,
            "console_sessions": 5,
            "user_connections": 7,
        },
    });
    let call = ToolCall::new(record.server.clone(), RESTORE_TOOL, details);
    assert_eq!(record.tool, RESTORE_TOOL);
    assert_eq!(record.reason, ACCESS_ENDED);
    assert_eq!(record.arguments_digest, call.arguments_digest());
}
