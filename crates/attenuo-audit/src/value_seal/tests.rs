//! Every read rule and every codec, over the test sealer (`testing.rs`, the real sealing
//! code). The codec tests run over [`TABLES`] and [`SEALED_COLUMNS`], and
//! `every_column_of_the_design_has_a_case` fails when a column is in one and not in the other.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::{
    AgentId, Capability, CapabilitySet, LeaseId, Limits, OriginatingUser, UntrustedKind,
};
use serde_json::json;
use time::OffsetDateTime;

use super::testing::{TestSealer, TestSealing};
use super::*;
use crate::approval::{ApprovalMethod, ApprovalState, Approver};
use crate::seal::KeyMaterial;

const TENANT: &str = "acme";

/// The columns of a row by name, `None` for `NULL`.
type Row = BTreeMap<&'static str, Option<Vec<u8>>>;

/// One table: two row keys, how a row is written and how it is read. A row's content
/// holds the marker it is written with.
struct Table {
    name: &'static str,
    keys: [&'static str; 2],
    write: fn(&ValueWriter<'_>, &str, &str) -> Result<Row, AuditError>,
    read: fn(&ValueReader<'_>, &str, &Row) -> Result<String, AuditError>,
}

fn text(row: &Row, column: &str) -> String {
    opt(row, column).expect("not NULL")
}

fn opt(row: &Row, column: &str) -> Option<String> {
    row[column]
        .as_ref()
        .map(|b| String::from_utf8(b.clone()).unwrap())
}

fn some(s: String) -> Option<Vec<u8>> {
    Some(s.into_bytes())
}

fn digest(key: &str) -> [u8; 32] {
    hex::decode(key).unwrap().try_into().unwrap()
}

fn approval(id: &str, v: &str) -> Approval {
    let at = OffsetDateTime::UNIX_EPOCH;
    Approval {
        id: id.into(),
        chain_id: LeaseId::new("run"),
        lease: LeaseId::new("run"),
        call_hash: format!("call_hash {v}"),
        server: format!("server {v}"),
        tool: format!("tool {v}"),
        arguments: json!({"n": 1.5, "text": format!("arguments {v}")}),
        labels: vec![ApprovalLabel {
            source: format!("labels {v}"),
            seq: 7,
        }],
        untrusted_args: vec![UntrustedArg {
            arg: format!("untrusted_args {v}"),
            seq: Some(3),
            kind: UntrustedKind::Leaf,
        }],
        untrusted_args_left_out: 2,
        index_incomplete: true,
        decision_id: "decision".into(),
        chain: DelegationChain::root(
            OriginatingUser {
                issuer: "https://idp.example".into(),
                subject: format!("chain {v}"),
                authenticated_at: at,
                attributes: BTreeMap::new(),
            },
            AgentId("agent:a".into()),
            CapabilitySet::from_iter([Capability::new("github", "create_issue")]),
            at,
            time::Duration::hours(1),
            LeaseId::new("run"),
        )
        .unwrap(),
        created_at: at,
        expires_at: at,
        state: ApprovalState::Granted,
        approver: Some(Approver {
            subject: format!("approver_subject {v}"),
            method: ApprovalMethod::IdToken,
        }),
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

const TABLES: &[Table] = &[
    Table {
        name: "approvals",
        keys: ["approval-1", "approval-2"],
        write: |w, key, v| {
            let c = w.approval(&approval(key, v))?;
            Ok(Row::from([
                ("call_hash", some(c.call_hash)),
                ("server", some(c.server)),
                ("tool", some(c.tool)),
                ("arguments", some(c.arguments)),
                ("labels", some(c.labels)),
                ("chain", some(c.chain)),
                ("untrusted_args", c.untrusted_args.map(String::into_bytes)),
                (
                    "approver_subject",
                    c.approver_subject.map(String::into_bytes),
                ),
            ]))
        },
        read: |r, key, row| {
            let c = r.approval(
                key,
                &ApprovalCells {
                    call_hash: text(row, "call_hash"),
                    server: text(row, "server"),
                    tool: text(row, "tool"),
                    arguments: text(row, "arguments"),
                    labels: text(row, "labels"),
                    chain: text(row, "chain"),
                    untrusted_args: opt(row, "untrusted_args"),
                    approver_subject: opt(row, "approver_subject"),
                },
            )?;
            Ok(json!([
                c.call_hash,
                c.server,
                c.tool,
                c.arguments,
                c.labels,
                c.chain,
                c.untrusted_args,
                c.approver_subject
            ])
            .to_string())
        },
    },
    Table {
        name: "notice_outbox",
        keys: ["event-1", "event-2"],
        write: |w, key, v| {
            // Not UTF-8 at its end: a body is bytes.
            let body = [format!("body {v}").as_bytes(), &[0xff]].concat();
            Ok(Row::from([("body", Some(w.notice_body(key, &body)?))]))
        },
        read: |r, key, row| {
            let body = r.notice_body(key, row["body"].as_ref().unwrap())?;
            assert_eq!(body.last(), Some(&0xff));
            Ok(String::from_utf8_lossy(&body).into_owned())
        },
    },
    Table {
        name: "lease_subjects",
        keys: ["lease-1", "lease-2"],
        write: |w, key, v| {
            let c = w.lease_user(key, Some(&format!("issuer {v}")), &format!("subject {v}"))?;
            Ok(Row::from([
                ("subject", some(c.subject)),
                ("issuer", c.issuer.map(String::into_bytes)),
            ]))
        },
        read: |r, key, row| {
            let c = r.lease_user(
                key,
                &LeaseUserCells {
                    subject: text(row, "subject"),
                    issuer: opt(row, "issuer"),
                },
            )?;
            Ok(json!([c.issuer, c.subject]).to_string())
        },
    },
    Table {
        name: "hop_limits",
        keys: ["lease-1", "lease-2"],
        write: |w, key, v| {
            let limits = [HopLimit {
                cap: 0,
                server: format!("limits {v}"),
                tool: "*".into(),
                limits: Limits::default(),
            }];
            Ok(Row::from([("limits", some(w.hop_limits(key, &limits)?))]))
        },
        read: |r, key, row| {
            let limits = r.hop_limits(key, &text(row, "limits"))?;
            Ok(json!(limits).to_string())
        },
    },
    Table {
        name: "leases",
        keys: ["lease-1", "lease-2"],
        write: |w, key, v| {
            let reason = w.revoke_reason(key, &format!("revoke_reason {v}"))?;
            Ok(Row::from([("revoke_reason", some(reason))]))
        },
        read: |r, key, row| r.revoke_reason(key, &text(row, "revoke_reason")),
    },
    Table {
        name: "console_sessions",
        keys: [
            "0101010101010101010101010101010101010101010101010101010101010101",
            "abababababababababababababababababababababababababababababababab",
        ],
        write: |w, key, v| {
            let claims = json!({"groups": [format!("claims {v}")]});
            let c = w.console_session(
                &digest(key),
                &format!("subject {v}"),
                &format!("display {v}"),
                claims.as_object().unwrap(),
            )?;
            Ok(Row::from([
                ("subject", some(c.subject)),
                ("display", some(c.display)),
                ("claims", some(c.claims)),
            ]))
        },
        read: |r, key, row| {
            let c = r.console_session(
                &digest(key),
                &ConsoleCells {
                    subject: text(row, "subject"),
                    display: text(row, "display"),
                    claims: text(row, "claims"),
                },
            )?;
            Ok(json!([c.subject, c.display, c.claims]).to_string())
        },
    },
    Table {
        name: "user_connections",
        keys: ["connection-1", "connection-2"],
        write: |w, key, v| {
            let user = ConnectionUser::new(format!("user_info {v}"), format!("key {v}"))?;
            let c = w.connection(key, "github", &user, &credential(v))?;
            Ok(Row::from([
                ("user_tag", some(c.user_tag)),
                ("user_info", some(c.user_info)),
                ("credential", c.credential.map(String::into_bytes)),
            ]))
        },
        read: |r, key, row| {
            let c = r.connection(
                key,
                "github",
                &ConnectionCells {
                    user_tag: text(row, "user_tag"),
                    user_info: text(row, "user_info"),
                    credential: opt(row, "credential"),
                },
            )?;
            let credential = c.credential.unwrap();
            Ok(json!([
                c.user.issuer(),
                c.user.key(),
                credential.kind().as_str(),
                credential.token(),
                credential.data()
            ])
            .to_string())
        },
    },
];

fn credential(v: &str) -> ConnectionCredential {
    ConnectionCredential::new(
        CredentialKind::RefreshToken,
        Zeroizing::new(format!("credential {v}")),
        Map::from_iter([("scope".to_owned(), json!(format!("data {v}")))]),
    )
    .unwrap()
}

fn table(name: &str) -> &'static Table {
    TABLES.iter().find(|t| t.name == name).unwrap()
}

/// `f` for every column of every table, with the case's table.
fn each_column(mut f: impl FnMut(&'static Table, &'static SealedColumn)) {
    for column in &SEALED_COLUMNS {
        f(table(column.table), column);
    }
}

/// A sealed row of `t` with content `v`, under the current keys of `s`.
fn sealed(s: &TestSealer, t: &Table, key: &str, v: &str) -> Row {
    let ready = s.prepare().unwrap();
    (t.write)(&ValueWriter::new(s.tenant(), Some(&*ready)), key, v).unwrap()
}

/// A clear row of `t`. No store writes one of `user_connections`: it is what the sealed one says.
fn clear(t: &Table, key: &str, v: &str) -> Row {
    if t.name == "user_connections" {
        let info = json!({"issuer": format!("user_info {v}"), "ix": "ix-1", "provider": "github", "user_key": v});
        let credential =
            json!({"data": {}, "kind": "refresh_token", "provider": "github", "token": v});
        return Row::from([
            ("user_tag", some(v.to_owned())),
            ("user_info", some(info.to_string())),
            ("credential", some(credential.to_string())),
        ]);
    }
    (t.write)(&ValueWriter::new(TENANT, None), key, v).unwrap()
}

fn read(
    s: Option<&TestSealer>,
    values_sealed: bool,
    t: &Table,
    key: &str,
    row: &Row,
) -> Result<String, AuditError> {
    let sealer = s.map(|s| s as &dyn TenantSealer);
    let reader = ValueReader::new(TENANT, sealer, values_sealed).unwrap();
    (t.read)(&reader, key, row)
}

/// `got` is a refusal that names `column` and holds no content, tag or ciphertext.
fn assert_refused(got: Result<String, AuditError>, column: &SealedColumn, what: &str) {
    let e = got.expect_err(&format!("{column}: {what}: read"));
    let AuditError::Sealing { kind, detail } = &e else {
        panic!("{column}: {what}: {e}");
    };
    assert_eq!(*kind, SealingFault::Refused, "{column}: {what}");
    assert!(
        detail.starts_with(&column.to_string()),
        "{column}: {what}: {detail}"
    );
    for content in ["zq", "t1:", "\"ct\"", SEALED_VALUE_V1] {
        assert!(!detail.contains(content), "{column}: {what}: {detail}");
    }
}

fn with(row: &Row, column: &SealedColumn, value: &Option<Vec<u8>>) -> Row {
    let mut row = row.clone();
    row.insert(column.column, value.clone());
    row
}

fn is_envelope(value: &Option<Vec<u8>>) -> bool {
    std::str::from_utf8(value.as_ref().unwrap()).is_ok_and(|t| ValueEnvelope::parse(t).is_ok())
}

#[test]
fn every_column_of_the_design_has_a_case() {
    // ADR-0040 section 1, its second table, without `audit_pending` (whose record is a
    // record's envelope).
    let design: BTreeSet<(&str, &str)> = [
        ("approvals", "arguments"),
        ("approvals", "call_hash"),
        ("approvals", "untrusted_args"),
        ("approvals", "chain"),
        ("approvals", "labels"),
        ("approvals", "server"),
        ("approvals", "tool"),
        ("approvals", "approver_subject"),
        ("notice_outbox", "body"),
        ("lease_subjects", "issuer"),
        ("lease_subjects", "subject"),
        ("hop_limits", "limits"),
        ("leases", "revoke_reason"),
        ("console_sessions", "display"),
        ("console_sessions", "claims"),
        ("console_sessions", "subject"),
        ("user_connections", "user_info"),
        ("user_connections", "user_tag"),
        ("user_connections", "credential"),
    ]
    .into();
    let listed: BTreeSet<_> = SEALED_COLUMNS.iter().map(|c| (c.table, c.column)).collect();
    assert_eq!(listed, design);
    assert_eq!(SEALED_COLUMNS.len(), design.len());
    let mut written = BTreeSet::new();
    for t in TABLES {
        for (column, value) in clear(t, t.keys[0], "zq") {
            assert!(value.is_some(), "{}.{column}", t.name);
            written.insert((t.name, column));
        }
    }
    assert_eq!(written, design);
    // Each tag column has one carrier in its table.
    for c in SEALED_COLUMNS.iter().filter(|c| c.holds == Holds::Tag) {
        let carriers = SEALED_COLUMNS.iter().filter(|o| {
            o.table == c.table && matches!(o.holds, Holds::Carrier { tag, .. } if tag == c.column)
        });
        assert_eq!(carriers.count(), 1, "{c}");
    }
}

/// Each column holds an envelope or a tag, never its content, and the row reads back as the
/// clear one does. The envelope opens in the cell the design names, written out here, and
/// nowhere else.
#[test]
fn every_column_is_sealed_in_its_own_cell_and_reads_back() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let key = t.keys[0];
        let row = sealed(&s, t, key, "zq one");
        let stored = row[c.column].as_ref().unwrap();
        let stored = std::str::from_utf8(stored).unwrap();
        assert!(!stored.contains("zq one"), "{c}: {stored}");
        if c.holds == Holds::Tag {
            assert!(is_tag(stored), "{c}: {stored}");
        } else {
            let parts = [KeyPart::Text(key)];
            let own = Cell {
                tenant: "acme",
                table: c.table,
                column: c.column,
                row_key: &parts,
            };
            let plain = s.open(&own, stored).unwrap();
            let plain = String::from_utf8_lossy(&plain);
            assert!(
                plain.contains(&format!("{} zq one", c.column)),
                "{c}: {plain}"
            );
        }
        let content = if c.never_clear() {
            r#"["user_info zq one","key zq one","refresh_token","credential zq one",{"scope":"data zq one"}]"#
                .to_owned()
        } else {
            read(None, false, t, key, &clear(t, key, "zq one")).unwrap()
        };
        assert_eq!(read(Some(&s), true, t, key, &row).unwrap(), content, "{c}");
    });
}

#[test]
fn a_value_moved_to_another_row_is_refused() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let one = sealed(&s, t, t.keys[0], "zq one");
        let two = sealed(&s, t, t.keys[1], "zq two");
        let moved = with(&one, c, &two[c.column]);
        assert_refused(read(Some(&s), true, t, t.keys[0], &moved), c, "moved");
    });
}

#[test]
fn a_value_moved_to_another_column_is_refused() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        for other in SEALED_COLUMNS.iter().filter(|o| *o != c) {
            // The same row key where the tables differ, so that only the table or the column
            // says no.
            let from = table(other.table);
            let same_key = from.name != "console_sessions" && t.name != "console_sessions";
            let key = if same_key || from.name == t.name {
                t.keys[0]
            } else {
                from.keys[0]
            };
            let row = sealed(&s, t, t.keys[0], "zq");
            let source = sealed(&s, from, key, "zq");
            // One user's subject has one tag in every table (the field's name is the same).
            let same_tag = c.holds == Holds::Tag && other.holds == Holds::Tag;
            if same_tag && c.column == other.column {
                continue;
            }
            let moved = with(&row, c, &source[other.column]);
            assert_refused(
                read(Some(&s), true, t, t.keys[0], &moved),
                c,
                &format!("from {other}"),
            );
        }
    });
}

#[test]
fn a_value_of_another_tenant_is_refused() {
    let sealing = TestSealing::default();
    let (acme, globex) = (sealing.sealer(TENANT), sealing.sealer("globex"));
    each_column(|t, c| {
        let own = sealed(&acme, t, t.keys[0], "zq");
        let theirs = sealed(&globex, t, t.keys[0], "zq");
        let moved = with(&own, c, &theirs[c.column]);
        assert_refused(
            read(Some(&acme), true, t, t.keys[0], &moved),
            c,
            "of globex",
        );
    });
    // Another tenant's sealer given for this one: refused before it reads or seals.
    let e = ValueReader::new(TENANT, Some(&globex), true)
        .err()
        .expect("another tenant's sealer");
    assert!(matches!(
        e,
        AuditError::Sealing {
            kind: SealingFault::Refused,
            ..
        }
    ));
    let ready = globex.prepare().unwrap();
    for t in TABLES {
        let writer = ValueWriter::new(TENANT, Some(&*ready));
        assert!(
            matches!(
                (t.write)(&writer, t.keys[0], "zq"),
                Err(AuditError::Sealing { .. })
            ),
            "{}",
            t.name
        );
    }
}

/// The same key bytes and id for two tenants, so that only the tenant in the cell differs.
#[test]
fn the_tenant_is_in_every_cell() {
    let bytes = || KeyMaterial::from_bytes(Zeroizing::new([7u8; 32]));
    let nonce = [1u8; 12];
    each_column(|t, c| {
        let parts = [KeyPart::Text(t.keys[0])];
        let aad = |tenant| cell(c, tenant, &parts).associated_data("dek-1");
        assert_ne!(aad("acme"), aad("globex"), "{c}");
    });
    let dek =
        crate::seal::SealingDek::with_fixed_nonces("acme", "dek-1", bytes(), vec![nonce]).unwrap();
    let parts = [KeyPart::Text("lease-1")];
    let refused = dek.seal_value(&cell(&HOP_LIMITS, "globex", &parts), b"[]");
    assert_eq!(refused.unwrap_err(), SealError::WrongTenant);
}

#[test]
fn a_changed_envelope_or_tag_is_refused() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let row = sealed(&s, t, t.keys[0], "zq");
        let stored = String::from_utf8(row[c.column].clone().unwrap()).unwrap();
        let changed = if c.holds == Holds::Tag {
            // The last digit of the tag.
            let last = if stored.ends_with('0') { '1' } else { '0' };
            format!("{}{last}", &stored[..stored.len() - 1])
        } else {
            // One character of the ciphertext.
            let at = stored.find("\"ct\":\"").unwrap() + 6;
            let other = if &stored[at..=at] == "A" { "B" } else { "A" };
            format!("{}{other}{}", &stored[..at], &stored[at + 1..])
        };
        let changed = with(&row, c, &some(changed));
        assert_refused(read(Some(&s), true, t, t.keys[0], &changed), c, "changed");
    });
}

/// The tag of the row's value under another index key than the carrier names, and the tag of
/// another value: neither is accepted, though both are tags of this tenant.
#[test]
fn a_tag_is_checked_against_the_rows_value_and_index_key() {
    let s = TestSealer::new(TENANT);
    let tags = SEALED_COLUMNS.iter().filter(|c| c.holds == Holds::Tag);
    for c in tags {
        let t = table(c.table);
        let before = sealed(&s, t, t.keys[0], "zq");
        let other = sealed(&s, t, t.keys[0], "other");
        s.rotate_index();
        let after = sealed(&s, t, t.keys[0], "zq");
        assert_ne!(before[c.column], after[c.column], "{c}");
        for (what, source) in [("another epoch's tag", &after), ("another value's", &other)] {
            let row = with(&before, c, &source[c.column]);
            assert_refused(read(Some(&s), true, t, t.keys[0], &row), c, what);
        }
        // Rows of both epochs read.
        for row in [&before, &after] {
            read(Some(&s), true, t, t.keys[0], row).unwrap();
        }
    }
}

#[test]
fn a_clear_value_is_read_until_every_value_is_sealed() {
    let s = TestSealer::new(TENANT);
    for t in TABLES.iter().filter(|t| t.name != "user_connections") {
        let row = clear(t, t.keys[0], "zq");
        let today = read(None, false, t, t.keys[0], &row).unwrap();
        // Without a sealer, the mark in the store changes nothing.
        assert_eq!(read(None, true, t, t.keys[0], &row).unwrap(), today);
        assert_eq!(read(Some(&s), false, t, t.keys[0], &row).unwrap(), today);
        assert!(
            read(Some(&s), true, t, t.keys[0], &row).is_err(),
            "{}",
            t.name
        );
    }
    // Column by column: one clear cell in a sealed row.
    each_column(|t, c| {
        if c.never_clear() {
            return;
        }
        let row = sealed(&s, t, t.keys[0], "zq");
        let mixed = with(&row, c, &clear(t, t.keys[0], "zq")[c.column]);
        assert_refused(read(Some(&s), true, t, t.keys[0], &mixed), c, "clear");
        let before = read(Some(&s), false, t, t.keys[0], &mixed);
        match c.holds {
            // A value alone may still be clear before every value is sealed.
            Holds::Value => assert!(before.is_ok(), "{c}: {before:?}"),
            // A clear call hash says that the arguments are clear (the test below).
            Holds::Tag if c.column == "call_hash" => assert!(before.is_ok(), "{before:?}"),
            Holds::Tag => assert_refused(before, c, "clear beside a sealed carrier"),
            // The tag is what is refused beside a clear carrier.
            Holds::Carrier { tag, .. } => {
                let tag = SEALED_COLUMNS
                    .iter()
                    .find(|o| o.table == c.table && o.column == tag)
                    .unwrap();
                assert_refused(before, tag, "sealed beside a clear carrier");
            }
        }
    });
}

/// The connections of users were never stored clear: a clear cell is refused with a sealer and
/// without, whatever the mark in the store says, and none is written.
#[test]
fn a_connection_is_never_clear() {
    let s = TestSealer::new(TENANT);
    let t = table("user_connections");
    let never: Vec<_> = SEALED_COLUMNS.iter().filter(|c| c.never_clear()).collect();
    assert_eq!(never.len(), 3);
    for values_sealed in [false, true] {
        for c in &never {
            let row = sealed(&s, t, t.keys[0], "zq");
            let mixed = with(&row, c, &clear(t, t.keys[0], "zq")[c.column]);
            let got = read(Some(&s), values_sealed, t, t.keys[0], &mixed);
            assert_refused(got, c, "clear");
            for sealer in [false, true] {
                let form = stored_form(c, b"zq", sealer, values_sealed);
                assert!(form.is_err(), "{c}: {form:?}");
            }
        }
        let row = clear(t, t.keys[0], "zq");
        for sealer in [None, Some(&s)] {
            let got = read(sealer, values_sealed, t, t.keys[0], &row);
            assert_refused(got, never[0], "a clear row");
        }
        let row = sealed(&s, t, t.keys[0], "zq");
        let got = read(None, values_sealed, t, t.keys[0], &row);
        assert_refused(got, never[0], "no sealer");
    }
    let clear = ValueWriter::new(TENANT, None);
    let e = (t.write)(&clear, t.keys[0], "zq").unwrap_err();
    let of_a_replacement = clear.connection_credential(t.keys[0], "github", &credential("zq"));
    for e in [e, of_a_replacement.unwrap_err()] {
        let AuditError::Sealing { kind, detail } = &e else {
            panic!("{e}");
        };
        assert_eq!(*kind, SealingFault::NotConfigured);
        assert!(detail.contains("[encryption]"), "{detail}");
    }
}

/// Both sealed values of a connection name the provider they were made for, and each is compared
/// with the one the row names: the user alone, the credential alone, and with no look at the tag.
#[test]
fn a_connection_opens_for_its_own_provider_only() {
    let s = TestSealer::new(TENANT);
    let ready = s.prepare().unwrap();
    let writer = ValueWriter::new(TENANT, Some(&*ready));
    let reader = ValueReader::new(TENANT, Some(&s as &dyn TenantSealer), true).unwrap();
    let user = ConnectionUser::new("a", "bc").unwrap();
    let of = |provider| {
        let cells = writer.connection("c", provider, &user, &credential("zq"));
        cells.unwrap()
    };
    let refused_in = |got: Result<ConnectionContent, AuditError>, column: &str| {
        let e = got.unwrap_err();
        let AuditError::Sealing { kind, detail } = &e else {
            panic!("{e}");
        };
        assert_eq!(*kind, SealingFault::Refused);
        assert!(detail.contains(column), "{column}: {detail}");
        assert!(detail.contains("another provider"), "{detail}");
        assert!(!detail.contains("git"), "{detail}");
    };
    let own = of("github");
    let both = |provider, cells: &ConnectionCells| {
        [
            reader.connection("c", provider, cells),
            reader.connection_by_id("c", provider, cells),
        ]
    };
    for got in both("github", &own) {
        assert!(got.unwrap().user == user);
    }
    for got in both("gitlab", &own) {
        refused_in(got, "user_info");
    }
    let got = reader.connection_user("c", "gitlab", &own.user_info);
    let none = got.map(|user| ConnectionContent {
        user,
        credential: None,
    });
    refused_in(none, "user_info");
    // A credential that was made for another provider under the same row id.
    let mixed = ConnectionCells {
        credential: of("gitlab").credential,
        ..own.clone()
    };
    for got in both("github", &mixed) {
        refused_in(got, "credential");
    }
    let mixed = ConnectionCells {
        user_info: of("gitlab").user_info,
        ..own
    };
    for got in both("github", &mixed) {
        refused_in(got, "user_info");
    }
}

/// The tag of a connection's user covers the issuer and the user key, and where one ends.
#[test]
fn the_tag_of_a_user_covers_the_issuer_and_the_key() {
    let s = TestSealer::new(TENANT);
    let ready = s.prepare().unwrap();
    let tag = |issuer, key| {
        let user = ConnectionUser::new(issuer, key).unwrap();
        let writer = ValueWriter::new(TENANT, Some(&*ready));
        writer
            .connection("c", "github", &user, &credential("zq"))
            .unwrap()
    };
    let one = tag("a", "bc").user_tag;
    let of = ready.tag(TagField::User, r#"["a","bc"]"#).unwrap();
    assert_eq!(one, of.tag);
    assert_eq!(tag("a", "bc").user_tag, one);
    for (issuer, key) in [("ab", "c"), ("x", "bc"), ("a", "bd"), ("a\",\"b", "c")] {
        assert_ne!(tag(issuer, key).user_tag, one, "{issuer} {key}");
    }
    // It is not the tag of a subject that reads the same.
    let subject = ready.tag(TagField::Subject, r#"["a","bc"]"#).unwrap();
    assert_ne!(subject.tag, one);
}

#[test]
fn a_sealed_value_with_no_sealer_is_refused() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        if c.never_clear() {
            return;
        }
        let row = clear(t, t.keys[0], "zq");
        let one = with(&row, c, &sealed(&s, t, t.keys[0], "zq")[c.column]);
        // The arguments are judged by the hash beside them (the test below).
        if c.column != "arguments" {
            for values_sealed in [false, true] {
                let got = read(None, values_sealed, t, t.keys[0], &one);
                assert_refused(got, c, "no sealer");
            }
        }
    });
}

/// With no sealer, and with one while clear rows are read, the call hash says what the
/// arguments are: beside a hash they are a caller's content, whatever they look like, also a
/// whole envelope of the tenant itself, and beside a tag they are never read as clear. Once
/// every value is sealed nothing is clear, and a text of the form of an envelope is judged as
/// one.
#[test]
fn while_clear_rows_are_read_the_call_hash_says_whether_the_arguments_are_clear() {
    let s = TestSealer::new(TENANT);
    let ready = s.prepare().unwrap();
    let sealed = ValueWriter::new(TENANT, Some(&*ready))
        .approval(&approval("approval-1", "zq"))
        .unwrap();
    let clear = ValueWriter::new(TENANT, None);
    let sealer: &dyn TenantSealer = &s;
    let readers = [
        ValueReader::new(TENANT, None, false).unwrap(),
        ValueReader::new(TENANT, Some(sealer), false).unwrap(),
    ];
    let strict = ValueReader::new(TENANT, Some(sealer), true).unwrap();
    for arguments in [
        serde_json::from_str(&sealed.arguments).unwrap(),
        json!({ "sealed": "attenuo-sealed-x" }),
        json!({ "ct": "A", "sealed": SEALED_VALUE_V1 }),
    ] {
        let mut like = approval("approval-1", "zq");
        like.arguments = arguments;
        let cells = clear.approval(&like).unwrap();
        let mut beside_a_tag = cells.clone();
        beside_a_tag.call_hash.clone_from(&sealed.call_hash);
        let refused = |reader: &ValueReader<'_>, cells: &ApprovalCells| {
            let e = reader.approval("approval-1", cells).err().unwrap();
            assert!(matches!(e, AuditError::Sealing { .. }), "{e}");
        };
        for reader in &readers {
            let read = reader.approval("approval-1", &cells).unwrap();
            assert_eq!(read.arguments, like.arguments);
            assert_eq!(read.call_hash, like.call_hash);
        }
        refused(&strict, &cells);
        // Beside the tag the tenant's own envelope is what it is: the sealed arguments.
        refused(&readers[0], &beside_a_tag);
        if beside_a_tag.arguments == sealed.arguments {
            let read = readers[1].approval("approval-1", &beside_a_tag).unwrap();
            assert_eq!(read.arguments, approval("approval-1", "zq").arguments);
        } else {
            refused(&readers[1], &beside_a_tag);
        }
    }
    assert!(readers[0].approval("approval-1", &sealed).is_err());
}

/// Texts that are damaged, or of another sealed form, made from `envelope`.
fn broken(envelope: &str) -> Vec<(&'static str, String)> {
    let mut v: Value = serde_json::from_str(envelope).unwrap();
    v["extra"] = json!(1);
    vec![
        ("an extra member", v.to_string()),
        ("a space", envelope.replacen(':', ": ", 1)),
        ("cut short", envelope[..envelope.len() - 1].to_owned()),
        (
            "cut within its mark",
            envelope[..envelope.len() - 2].to_owned(),
        ),
        ("cut in half", envelope[..envelope.len() / 2].to_owned()),
        ("only its start", envelope[..8].to_owned()),
        ("its start cut", envelope[1..].to_owned()),
        ("text after it", format!("{envelope} ")),
        (
            "a short nonce",
            json!({"ct": "AAAAAAAAAAAAAAAAAAAAAA", "dek": "d", "nonce": "AA",
                   "sealed": SEALED_VALUE_V1})
            .to_string(),
        ),
        (
            "a later version",
            envelope.replace("sealed-value-v1", "sealed-value-v2"),
        ),
        (
            "a record's envelope",
            envelope.replace("sealed-value-v1", "sealed-record-v1"),
        ),
        (
            "the mark with an escape",
            envelope.replace("attenuo-sealed", "\\u0061ttenuo-sealed"),
        ),
        (
            "the member's name with an escape",
            envelope
                .replace("\"sealed\"", "\"\\u0073ealed\"")
                .replace("attenuo-sealed", "\\u0061ttenuo-seale\\u0064"),
        ),
    ]
}

#[test]
fn a_broken_envelope_is_never_clear() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let source = if c.holds == Holds::Tag {
            "claims"
        } else {
            c.column
        };
        let from = if c.holds == Holds::Tag {
            table("console_sessions")
        } else {
            t
        };
        let envelope = sealed(&s, from, from.keys[0], "zq")[source].clone();
        let envelope = String::from_utf8(envelope.unwrap()).unwrap();
        for (what, bad) in broken(&envelope) {
            let sealed = with(&sealed(&s, t, t.keys[0], "zq"), c, &some(bad.clone()));
            let clear = with(&clear(t, t.keys[0], "zq"), c, &some(bad));
            assert_refused(read(Some(&s), true, t, t.keys[0], &sealed), c, what);
            // The arguments of a clear row are judged by the hash beside them.
            if c.column != "arguments" && !c.never_clear() {
                assert_refused(read(Some(&s), false, t, t.keys[0], &clear), c, what);
                assert_refused(read(None, false, t, t.keys[0], &clear), c, what);
            }
        }
    });
}

/// The rule itself, for each kind of text, with and without a sealer, before and after every
/// value is sealed.
#[test]
fn the_read_rule_of_each_kind_of_text() {
    let s = TestSealer::new(TENANT);
    let t = table("hop_limits");
    let row = sealed(&s, t, t.keys[0], "zq");
    let envelope = text(&row, "limits");
    let quoted = json!({ "body": envelope }).to_string();
    let clears: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"plain text".to_vec(),
        b"[]".to_vec(),
        b"{\"sealed\":true}".to_vec(),
        b"{\"sealed\":\"yes\"}".to_vec(),
        b"attenuo-sealed-value-v1".to_vec(),
        vec![0xff, 0xfe],
        quoted.into_bytes(),
        // The mark, or an envelope, below the top of valid JSON is a caller's content.
        format!("[{envelope}]").into_bytes(),
        json!({ "note": SEALED_VALUE_V1 }).to_string().into_bytes(),
        json!({ "a": { "sealed": SEALED_VALUE_V1 } })
            .to_string()
            .into_bytes(),
        json!(SEALED_VALUE_V1).to_string().into_bytes(),
    ];
    for sealer in [false, true] {
        for values_sealed in [false, true] {
            let form = |b: &[u8]| stored_form(&HOP_LIMITS, b, sealer, values_sealed);
            for b in &clears {
                let got = form(b);
                if sealer && values_sealed {
                    assert!(got.is_err(), "{}", String::from_utf8_lossy(b));
                } else {
                    assert_eq!(got.unwrap(), StoredForm::Clear);
                }
            }
            match form(envelope.as_bytes()) {
                Ok(StoredForm::Envelope(e)) if sealer => assert_eq!(e.to_json(), envelope),
                Err(AuditError::Sealing { detail, .. }) if !sealer => {
                    assert!(detail.contains("`dek-1`"), "{detail}");
                }
                other => panic!("sealer {sealer}: {other:?}"),
            }
            for (what, bad) in broken(&envelope) {
                assert!(form(bad.as_bytes()).is_err(), "{what}");
            }
            let binary = [envelope.as_bytes(), &[0xff]].concat();
            assert!(form(&binary).is_err(), "an envelope and a byte of no text");
        }
    }
}

/// A command that moves rows as they are stored refuses a row exactly when a reader with the
/// tenant's keys may not read it, and names the data key of each envelope it takes: for each
/// column of a sealed and of a clear row, with the column's sealed text, its clear one, every
/// broken one and a `NULL` in its place.
#[cfg(feature = "postgres")]
#[test]
fn a_moved_row_is_judged_as_a_reader_judges_it() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let key = t.keys[0];
        let bases = [sealed(&s, t, key, "zq"), clear(t, key, "zq")];
        let envelope = text(&sealed(&s, table("hop_limits"), "lease-1", "zq"), "limits");
        let mut texts: Vec<_> = bases.iter().map(|row| row[c.column].clone()).collect();
        texts.extend(broken(&envelope).into_iter().map(|(_, bad)| some(bad)));
        if ["issuer", "untrusted_args", "approver_subject"].contains(&c.column) {
            texts.push(None);
        }
        for (base, text) in bases.iter().flat_map(|b| texts.iter().map(move |t| (b, t))) {
            let row = with(base, c, text);
            for values_sealed in [false, true] {
                let what = format!("{c}: {row:?}, values sealed: {values_sealed}");
                let read = read(Some(&s), values_sealed, t, key, &row);
                // Any other error is of the content of a clear value.
                let may = !matches!(read, Err(AuditError::Sealing { .. }));
                let cell = |column: &str| row[column].as_deref();
                let named = data_keys_of_row(t.name, cell, values_sealed);
                assert_eq!(named.is_ok(), may, "{what}: {named:?}");
                let Ok(named) = named else { continue };
                let clear_hash = !values_sealed && t.name == "approvals" && !is_tag(&text_of(&row));
                let mut want = Vec::new();
                for column in SEALED_COLUMNS.iter().filter(|c| c.table == t.name) {
                    let envelope = row[column.column].is_some() && is_envelope(&row[column.column]);
                    if envelope && !(clear_hash && column.column == "arguments") {
                        want.push((*column, "dek-1".to_owned()));
                    }
                }
                assert_eq!(named, want, "{what}");
            }
        }
    });
}

/// `call_hash`, or nothing for a table without one.
#[cfg(feature = "postgres")]
fn text_of(row: &Row) -> String {
    row.get("call_hash")
        .cloned()
        .flatten()
        .map(|b| String::from_utf8(b).unwrap())
        .unwrap_or_default()
}

/// A clear store refuses to write what it would refuse to read, so one such value fails its
/// own write and not a later read of a list.
#[test]
fn a_clear_value_of_the_form_of_a_sealed_one_is_not_written() {
    let s = TestSealer::new(TENANT);
    let ready = s.prepare().unwrap();
    let own = ValueWriter::new(TENANT, Some(&*ready));
    let envelope = own.revoke_reason("lease-1", "why").unwrap();
    let tag = ready.tag(TagField::Subject, "alice").unwrap().tag;
    let clear = ValueWriter::new(TENANT, None);
    let mut like = approval("approval-1", "zq");
    like.arguments = json!({ "body": envelope });
    clear.approval(&like).unwrap();
    like.arguments = json!({ "note": SEALED_VALUE_V1 });
    clear.approval(&like).unwrap();
    like.tool.clone_from(&envelope);
    assert!(clear.approval(&like).is_err());
    assert!(clear.revoke_reason("lease-1", &envelope).is_err());
    assert!(clear.notice_body("event-1", envelope.as_bytes()).is_err());
    assert!(clear.lease_user("lease-1", None, &tag).is_err());
    assert!(clear
        .lease_user("lease-1", Some(&envelope), "alice")
        .is_err());
    let none = Map::new();
    assert!(clear
        .console_session(&[1; 32], &tag, "Alice", &none)
        .is_err());
    // Sealed, the same values are content like any other.
    let cells = own.lease_user("lease-1", Some(&envelope), &tag).unwrap();
    let reader = ValueReader::new(TENANT, Some(&s), true).unwrap();
    let user = reader.lease_user("lease-1", &cells).unwrap();
    assert_eq!((user.issuer, user.subject), (Some(envelope), tag));
}

#[test]
fn an_absent_value_stays_null_and_an_absent_issuer_is_sealed() {
    let s = TestSealer::new(TENANT);
    let ready = s.prepare().unwrap();
    let mut bare = approval("approval-1", "zq");
    bare.untrusted_args.clear();
    bare.approver = None;
    for (writer, sealer) in [
        (ValueWriter::new(TENANT, None), None),
        (
            ValueWriter::new(TENANT, Some(&*ready)),
            Some(&s as &dyn TenantSealer),
        ),
    ] {
        let reader = ValueReader::new(TENANT, sealer, sealer.is_some()).unwrap();
        let cells = writer.approval(&bare).unwrap();
        assert_eq!(
            (&cells.untrusted_args, &cells.approver_subject),
            (&None, &None)
        );
        let content = reader.approval("approval-1", &cells).unwrap();
        assert!(content.untrusted_args.is_empty() && content.approver_subject.is_none());

        let cells = writer.lease_user("lease-1", None, "alice").unwrap();
        assert_eq!(cells.issuer.is_some(), writer.seals());
        let user = reader.lease_user("lease-1", &cells).unwrap();
        assert_eq!((user.issuer, user.subject.as_str()), (None, "alice"));
        // A clear row with no issuer is a clear row: refused once every value is sealed.
        let clear = LeaseUserCells {
            subject: "alice".into(),
            issuer: None,
        };
        assert_eq!(
            reader.lease_user("lease-1", &clear).is_err(),
            writer.seals()
        );
    }
    // A tag beside a `NULL` issuer.
    let row = LeaseUserCells {
        subject: ready.tag(TagField::Subject, "alice").unwrap().tag,
        issuer: None,
    };
    for sealer in [None, Some(&s as &dyn TenantSealer)] {
        let reader = ValueReader::new(TENANT, sealer, false).unwrap();
        assert!(reader.lease_user("lease-1", &row).is_err());
    }
}

/// A known limit (ADR-0040 section 1): the database can put back an older value of a cell.
#[test]
fn an_older_value_of_the_same_cell_opens() {
    let s = TestSealer::new(TENANT);
    let t = table("hop_limits");
    let older = sealed(&s, t, t.keys[0], "older");
    let newer = sealed(&s, t, t.keys[0], "newer");
    assert_ne!(older, newer);
    let back = with(&newer, &HOP_LIMITS, &older["limits"]);
    let got = read(Some(&s), true, t, t.keys[0], &back).unwrap();
    assert!(got.contains("limits older"), "{got}");
}

/// Two seals of one value differ, and a sealed text is written once per call.
#[test]
fn sealing_a_value_twice_gives_two_texts() {
    let s = TestSealer::new(TENANT);
    each_column(|t, c| {
        let one = sealed(&s, t, t.keys[0], "zq");
        let two = sealed(&s, t, t.keys[0], "zq");
        assert_eq!(one[c.column] == two[c.column], c.holds == Holds::Tag, "{c}");
        assert_eq!(is_envelope(&one[c.column]), c.holds != Holds::Tag, "{c}");
    });
}

#[test]
fn a_lookup_covers_every_index_key_and_the_clear_value_while_it_is_read() {
    let s = TestSealer::new(TENANT);
    let first = s
        .prepare()
        .unwrap()
        .tag(TagField::Subject, "alice")
        .unwrap();
    s.rotate_index();
    let second = s
        .prepare()
        .unwrap()
        .tag(TagField::Subject, "alice")
        .unwrap();
    assert_ne!(first.ix, second.ix);
    let lookup = |sealer, values_sealed| {
        ValueReader::new(TENANT, sealer, values_sealed)
            .unwrap()
            .lookup(TagField::Subject, "alice", true)
            .unwrap()
    };
    let tags = vec![first.tag.clone(), second.tag.clone()];
    assert_eq!(lookup(Some(&s as &dyn TenantSealer), true), tags);
    let both = vec![first.tag, second.tag, "alice".to_owned()];
    assert_eq!(lookup(Some(&s as &dyn TenantSealer), false), both);
    assert_eq!(lookup(None, false), ["alice"]);
    assert_eq!(lookup(None, true), ["alice"]);

    // A name of the form of a tag does not match the rows of the user whose tag it is.
    let reader = ValueReader::new(TENANT, Some(&s), false).unwrap();
    let alices = &tags[0];
    let found = reader.lookup(TagField::Subject, alices, true).unwrap();
    assert_eq!(found.len(), 2);
    assert!(!found.contains(alices));
}

/// What the cells hold is content: their `Debug` does not show it.
#[test]
fn the_debug_form_of_a_row_holds_no_content() {
    let cells = ValueWriter::new(TENANT, None)
        .lease_user("lease-1", None, "alice")
        .unwrap();
    assert_eq!(format!("{cells:?}"), "LeaseUserCells([redacted])");
}
