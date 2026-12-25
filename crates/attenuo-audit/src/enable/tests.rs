use super::*;
use crate::chain::ChainRef;

fn at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_790_000_000).unwrap()
}

fn code(e: AuditError) -> &'static str {
    match e {
        AuditError::Tenancy { code, .. } => code,
        other => panic!("not a tenancy refusal: {other}"),
    }
}

/// A store's facts after the command and both records: the default chain has 3 records
/// before `P1`, and `E` is its 4th.
struct World {
    marker: TenancyMarker,
    text: String,
    p1: AuditEntry,
    e: AuditEntry,
}

impl World {
    fn new() -> Self {
        Self::marked_at(0)
    }

    /// The world of a store whose default head was `default_head` when it was marked.
    fn marked_at(default_head: u64) -> Self {
        let mut marker = TenancyMarker::new("ops.team-1", at()).unwrap();
        marker.default_head = default_head;
        let text = marker.to_text();
        let digest = marker_digest(&text);
        let genesis = crate::chain::genesis_v2(attenuo_core::tenant::PLATFORM);
        let p1_info = TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: genesis.clone(),
            platform_kid: "platform-kid".into(),
            default_head_seq: Some(3),
            default_head_hash: Some("ab".repeat(32)),
            platform_first_hash: None,
            marker: digest.clone(),
        };
        let platform = ChainRef::of(&TenantId::platform());
        let p1 = AuditEntry::next_in(
            &platform,
            None,
            platform
                .stamp(enable_record(
                    &marker,
                    marker.platform_record_id,
                    p1_info,
                    at(),
                ))
                .unwrap(),
        );
        let e_info = TenancyInfo {
            step: TenancyStep::DefaultMark,
            platform_genesis: genesis,
            platform_kid: "platform-kid".into(),
            default_head_seq: None,
            default_head_hash: None,
            platform_first_hash: Some(p1.entry_hash.clone()),
            marker: digest,
        };
        let mut e = AuditEntry::next(
            None,
            enable_record(&marker, marker.default_record_id, e_info, at()),
        );
        e.seq = 4;
        Self {
            marker,
            text,
            p1,
            e,
        }
    }

    /// The command's marker alone.
    fn marked(&self) -> TenancyFacts {
        TenancyFacts {
            marker: Some(self.text.clone()),
            ..TenancyFacts::default()
        }
    }

    /// The marker and `P1`.
    fn after_platform(&self) -> TenancyFacts {
        TenancyFacts {
            tenant_chains: true,
            platform_rows: true,
            platform_first: Some(self.p1.clone()),
            platform_record: Some(self.p1.clone()),
            default_at_head: Some("ab".repeat(32)),
            ..self.marked()
        }
    }

    /// The marker, `P1` and `E`.
    fn enabled(&self) -> TenancyFacts {
        TenancyFacts {
            default_record: Some(self.e.clone()),
            ..self.after_platform()
        }
    }
}

#[test]
fn a_marker_reads_back_only_in_the_form_the_command_writes() {
    let w = World::new();
    assert_eq!(TenancyMarker::parse(&w.text).unwrap(), w.marker);
    assert_eq!(w.marker.reader_before, attenuo_core::RECORD_FORMAT_FIRST);
    assert_eq!(w.marker.subject(), "urn:attenuo:cli:ops.team-1");
    // Pretty printed, a member more, another version, an operator not allowed: refused.
    let value: serde_json::Value = serde_json::from_str(&w.text).unwrap();
    let pretty = serde_json::to_string_pretty(&value).unwrap();
    let mut more = value.clone();
    more["extra"] = serde_json::json!(1);
    let mut later = value.clone();
    later["version"] = serde_json::json!(2);
    let mut operator = value;
    operator["operator"] = serde_json::json!("Root User");
    for text in [
        pretty,
        attenuo_core::jcs::to_string(&more).unwrap(),
        attenuo_core::jcs::to_string(&later).unwrap(),
        attenuo_core::jcs::to_string(&operator).unwrap(),
        "{}".to_owned(),
        String::new(),
    ] {
        let e = TenancyMarker::parse(&text).unwrap_err();
        assert_eq!(code(e), TENANCY_MARKER_MISMATCH, "{text}");
    }
}

#[test]
fn an_operator_name_is_short_and_plain() {
    for ok in ["a", "ops", "ops.team_1-x", &"a".repeat(64)] {
        check_operator(ok).unwrap();
    }
    for bad in [
        "",
        "Ops",
        "ops team",
        "ops/x",
        "ops:x",
        &"a".repeat(65),
        "é",
    ] {
        assert_eq!(
            code(check_operator(bad).unwrap_err()),
            "operator_invalid",
            "{bad}"
        );
    }
    assert!(TenancyMarker::new("", at()).is_err());
}

#[test]
fn the_state_is_read_from_the_marker_and_the_chains() {
    let w = World::new();
    assert_eq!(
        judge(&TenancyFacts::default()).unwrap(),
        TenancyState::NotEnabled
    );
    let marked = judge(&w.marked()).unwrap();
    assert_eq!((marked.as_number(), marked.as_str()), (1, "pending"));
    let p = marked.progress().unwrap();
    assert!(!p.platform_done && !p.default_done);
    assert_eq!(p.platform_kid(), None);
    assert_eq!(p.marker_digest, marker_digest(&w.text));

    let half = judge(&w.after_platform()).unwrap();
    assert_eq!(half.as_str(), "pending");
    let p = half.progress().unwrap();
    assert!(p.platform_done && !p.default_done);
    assert_eq!(p.platform_kid(), Some("platform-kid"));

    let done = judge(&w.enabled()).unwrap();
    assert_eq!((done.as_number(), done.as_str()), (2, "enabled"));
}

/// A prune of the default chain past `E` keeps the store enabled: an anchor past the head `P1`
/// names, with the rows after that head gone. An anchor row alone, or an anchor of the
/// platform chain, says nothing of `E`.
#[test]
fn a_prune_past_the_records_keeps_the_store_enabled() {
    let w = World::new();
    // An anchor of the platform chain, which is never pruned: E is not done.
    let platform_pruned = TenancyFacts {
        marker: Some(w.text.clone()),
        tenant_chains: true,
        platform_anchor: Some(5),
        ..TenancyFacts::default()
    };
    let p = judge(&platform_pruned).unwrap();
    assert_eq!(p.as_str(), "pending");
    assert!(!p.progress().unwrap().default_done);
    // The default chain pruned past E, P1 kept.
    let default_pruned = TenancyFacts {
        default_record: None,
        default_anchor: Some(4),
        default_pruned_after_head: true,
        ..w.after_platform()
    };
    assert_eq!(judge(&default_pruned).unwrap().as_str(), "enabled");
    // An anchor past the head with the rows after it still there: someone inserted an
    // anchor row, nothing was pruned, and E is still to be written.
    let anchor_only = TenancyFacts {
        default_record: None,
        default_anchor: Some(4),
        ..w.after_platform()
    };
    assert_eq!(judge(&anchor_only).unwrap().as_str(), "pending");
    // An anchor at the head P1 names is not past it: E may not be written yet.
    let at_head = TenancyFacts {
        default_anchor: Some(3),
        ..w.after_platform()
    };
    assert_eq!(judge(&at_head).unwrap().as_str(), "pending");
}

#[test]
fn tenant_rows_without_a_marker_are_refused() {
    let w = World::new();
    for facts in [
        TenancyFacts {
            tenant_chains: true,
            ..TenancyFacts::default()
        },
        TenancyFacts {
            platform_rows: true,
            ..TenancyFacts::default()
        },
        TenancyFacts {
            platform_anchor: Some(1),
            ..TenancyFacts::default()
        },
        TenancyFacts {
            marker: None,
            ..w.enabled()
        },
    ] {
        assert_eq!(
            code(judge(&facts).unwrap_err()),
            TENANT_ROWS_WITHOUT_TENANCY
        );
    }
}

#[test]
fn a_marker_that_differs_from_its_records_is_refused() {
    let w = World::new();
    // Another marker with the same ids (another time): the digest differs.
    let other = TenancyMarker {
        at: at() + time::Duration::seconds(1),
        ..w.marker.clone()
    };
    let facts = TenancyFacts {
        marker: Some(other.to_text()),
        ..w.enabled()
    };
    assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_MARKER_MISMATCH);
    // Only E names the marker: E checked too.
    let facts = TenancyFacts {
        marker: Some(other.to_text()),
        platform_first: None,
        platform_record: None,
        platform_anchor: Some(2),
        ..w.enabled()
    };
    assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_MARKER_MISMATCH);
    // A marker that does not parse.
    let facts = TenancyFacts {
        marker: Some(format!("{} ", w.text)),
        ..w.marked()
    };
    assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_MARKER_MISMATCH);
}

/// The record of the digests in force a marker names (the last made before the enable) is
/// bound to the enable records by the marker's digest: a marker that names another record
/// differs from its records. A marker with one reads back as written; one without reads as
/// before.
#[test]
fn the_record_before_the_enable_is_bound_to_the_records() {
    let w = World::new();
    let named = |epoch, seq| TenancyMarker {
        pre_enable_in_force: Some(crate::enable::InForceMark { epoch, seq }),
        ..w.marker.clone()
    };
    let text = named(3, 2).to_text();
    assert_eq!(TenancyMarker::parse(&text).unwrap(), named(3, 2));
    assert!(!w.text.contains("pre_enable_in_force"), "{}", w.text);
    let facts = TenancyFacts {
        marker: Some(named(3, 1).to_text()),
        ..w.enabled()
    };
    assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_MARKER_MISMATCH);
}

#[test]
fn records_not_where_the_marker_says_are_refused() {
    let w = World::new();
    let mismatch = |facts: TenancyFacts| {
        assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_RECORDS_MISMATCH);
    };
    // Another record first in the platform chain.
    let mut first = w.p1.clone();
    first.record.id = Uuid::new_v4();
    mismatch(TenancyFacts {
        platform_first: Some(first.clone()),
        ..w.after_platform()
    });
    // Platform rows, none of them the marker's.
    mismatch(TenancyFacts {
        platform_first: Some(first),
        platform_record: None,
        ..w.after_platform()
    });
    // P1 not at seq 1.
    let mut later = w.p1.clone();
    later.seq = 2;
    mismatch(TenancyFacts {
        platform_record: Some(later),
        ..w.after_platform()
    });
    // P1 of another step, another tool, or without the default head.
    let mut step = w.p1.clone();
    step.record.tenancy.as_mut().unwrap().step = TenancyStep::DefaultMark;
    let mut tool = w.p1.clone();
    tool.record.tool = "other".into();
    let mut head = w.p1.clone();
    head.record.tenancy.as_mut().unwrap().default_head_seq = None;
    let mut genesis = w.p1.clone();
    genesis.record.tenancy.as_mut().unwrap().platform_genesis = "00".repeat(32);
    for p1 in [step, tool, head, genesis] {
        mismatch(TenancyFacts {
            platform_first: Some(p1.clone()),
            platform_record: Some(p1),
            ..w.after_platform()
        });
    }
    // E without P1.
    mismatch(TenancyFacts {
        default_record: Some(w.e.clone()),
        ..w.marked()
    });
    // E naming another hash, E before the head P1 names, E with another kid.
    let mut hash = w.e.clone();
    hash.record.tenancy.as_mut().unwrap().platform_first_hash = Some("cd".repeat(32));
    let mut early = w.e.clone();
    early.seq = 3;
    let mut kid = w.e.clone();
    kid.record.tenancy.as_mut().unwrap().platform_kid = "other-kid".into();
    let mut malformed = w.e.clone();
    malformed.record.tenancy.as_mut().unwrap().default_head_seq = Some(1);
    for e in [hash, early, kid, malformed] {
        mismatch(TenancyFacts {
            default_record: Some(e),
            ..w.after_platform()
        });
    }
}

/// A first record names a head the default chain holds: the row at that seq has that hash,
/// or the row was pruned; a head of 0 is the genesis hash.
#[test]
fn the_platform_record_names_a_head_the_default_chain_holds() {
    let w = World::new();
    let mismatch = |facts: TenancyFacts| {
        assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_RECORDS_MISMATCH);
    };
    // Another hash at that seq, or no row there and nothing pruned.
    mismatch(TenancyFacts {
        default_at_head: Some("cd".repeat(32)),
        ..w.after_platform()
    });
    mismatch(TenancyFacts {
        default_at_head: None,
        ..w.after_platform()
    });
    mismatch(TenancyFacts {
        default_at_head: None,
        default_anchor: Some(2),
        ..w.after_platform()
    });
    // The row pruned: past checking.
    assert!(matches!(
        judge(&TenancyFacts {
            default_at_head: None,
            default_anchor: Some(3),
            ..w.after_platform()
        })
        .unwrap(),
        TenancyState::Pending(_)
    ));
    // A head of 0 names the genesis hash, and nothing else.
    let at_genesis = |hash: &str| {
        let mut p1 = w.p1.clone();
        let info = p1.record.tenancy.as_mut().unwrap();
        info.default_head_seq = Some(0);
        info.default_head_hash = Some(hash.to_owned());
        TenancyFacts {
            platform_first: Some(p1.clone()),
            platform_record: Some(p1),
            default_at_head: None,
            ..w.after_platform()
        }
    };
    assert!(judge(&at_genesis(crate::log::GENESIS_HASH)).is_ok());
    mismatch(at_genesis(&"ab".repeat(32)));
}

/// Both records are in the form the server writes, with the marker's subject.
#[test]
fn the_records_carry_the_markers_subject_and_form() {
    let w = World::new();
    let mismatch = |facts: TenancyFacts| {
        assert_eq!(code(judge(&facts).unwrap_err()), TENANCY_RECORDS_MISMATCH);
    };
    let changes: [fn(&mut DecisionRecord); 4] = [
        |r| r.originating_subject = "urn:attenuo:cli:someone-else".into(),
        |r| r.reason = "other".into(),
        |r| r.decision = Decision::Deny,
        |r| r.arguments_digest = "ef".repeat(32),
    ];
    for change in changes {
        let mut p1 = w.p1.clone();
        change(&mut p1.record);
        mismatch(TenancyFacts {
            platform_first: Some(p1.clone()),
            platform_record: Some(p1),
            ..w.after_platform()
        });
        let mut e = w.e.clone();
        change(&mut e.record);
        mismatch(TenancyFacts {
            default_record: Some(e),
            ..w.after_platform()
        });
    }
    assert!(matches!(
        judge(&w.enabled()).unwrap(),
        TenancyState::Enabled(_)
    ));
}

#[test]
fn the_command_reports_a_store_it_finds_marked() {
    let w = World::new();
    assert_eq!(already(&TenancyFacts::default()).unwrap(), None);
    assert_eq!(
        already(&w.marked()).unwrap(),
        Some(EnableReport::Already(Box::new(judge(&w.marked()).unwrap())))
    );
    assert_eq!(
        already(&w.enabled()).unwrap(),
        Some(EnableReport::Already(Box::new(
            judge(&w.enabled()).unwrap()
        )))
    );
    let bad = TenancyFacts {
        marker: Some("x".into()),
        ..TenancyFacts::default()
    };
    let e = already(&bad).unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(e.to_string().starts_with(TENANCY_MARKER_MISMATCH), "{e}");
}

#[test]
fn the_command_errors_have_their_exit_codes() {
    assert_eq!(
        EnableCommandError::refused(REFUSED_IN_USE, "x").exit_code(),
        2
    );
    assert_eq!(EnableCommandError::NotConfirmed("x".into()).exit_code(), 4);
    assert_eq!(
        EnableCommandError::from(AuditError::Poisoned).exit_code(),
        1
    );
    let refused = EnableCommandError::from(AuditError::Tenancy {
        code: REFUSED_TENANT_ROWS,
        detail: "x".into(),
    });
    assert_eq!(refused.exit_code(), 2);
    assert_eq!(refused.to_string(), "tenant_rows: x");
}

/// The records' fixed members.
#[test]
fn an_enable_record_names_the_operator_and_the_step() {
    let w = World::new();
    let r = &w.p1.record;
    assert_eq!(r.id, w.marker.platform_record_id);
    assert_eq!(
        (r.tool.as_str(), r.server.as_str()),
        (ENABLE_TOOL, ENABLE_SERVER)
    );
    assert_eq!(r.kind, RecordKind::Admin);
    assert_eq!(r.decision, Decision::Allow);
    assert_eq!(r.reason, ENABLE_REASON);
    assert_eq!(r.originating_subject, "urn:attenuo:cli:ops.team-1");
    assert_eq!(w.e.record.id, w.marker.default_record_id);
}

/// `P1` is written after the mark, so it names no default head older than the one the store
/// held then: a first record planted on a store pruned before it was marked, naming a head
/// below the anchor, is refused, and is never read as enabled with `E` pruned.
#[test]
fn a_first_record_naming_a_head_older_than_the_mark_is_refused() {
    // Marked at head 5; P1 names head 3, a row pruned under an anchor at 4.
    let w = World::marked_at(5);
    let planted = TenancyFacts {
        default_at_head: None,
        default_anchor: Some(4),
        default_pruned_after_head: true,
        ..w.after_platform()
    };
    assert_eq!(code(judge(&planted).unwrap_err()), TENANCY_RECORDS_MISMATCH);
    // The same record on a store marked at head 3 is the server's form, still pending.
    let w = World::marked_at(3);
    assert_eq!(judge(&w.after_platform()).unwrap().as_str(), "pending");
    assert_eq!(judge(&w.enabled()).unwrap().as_str(), "enabled");
}
