//! Sizes of the bytes the issuer key signs (ADR-0041 section 2), measured on tokens made by the
//! real issuer. A key service may limit the message it signs: AWS KMS takes at most 4,096
//! bytes.
//!
//! The measured sizes are in `tests/fixtures/signing-input-sizes.txt`; a change to the shape
//! of a token fails this test. To write the file again:
//!
//! ```text
//! ATTENUO_WRITE_SIGNING_SIZES=1 cargo test -p attenuo-token --test signing_input_sizes
//! ```
//!
//! Then update the tables in ADR-0041 section 2 to match.
//!
//! Every input is fixed. Ids (`jti`, leases) are random but of one length, and so are keys and
//! signatures. The clock has a nine-digit fraction of a second, as the system clock of a
//! server usually gives, which each `issued_at` and `expires_at` carries. Every hop holds the
//! same capabilities and every token is bound to a DPoP key. No `may_act`, no resource and no
//! run limit is set; each would add bytes.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use attenuo_core::{AgentId, ArgConstraint, Capability, CapabilitySet, OriginatingUser, ToolCall};
use attenuo_token::{
    ApprovalGrant, Confirmation, DelegatedKey, ExternalSigner, IssueOptions, IssuedToken, Issuer,
    IssuerConfig, SignerError, UserKeyClaim, UserStatement,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const DEPTHS: [usize; 5] = [1, 2, 3, 5, 8];
const COUNTS: [usize; 5] = [1, 5, 10, 20, 50];
/// The most AWS KMS signs, and the same with a quarter to spare.
const LIMITS: [usize; 2] = [4096, 3072];
/// The bound for a message the issuer signs for itself.
const SMALL: usize = 256;

/// One agent per hop, root first.
const AGENTS: [&str; 8] = [
    "release-orchestrator",
    "code-review-agent",
    "test-runner-agent",
    "deploy-agent",
    "incident-triage-agent",
    "docs-writer-agent",
    "security-scan-agent",
    "billing-report-agent",
];

/// Server, the argument a constrained capability restricts, its allowed values, and tools.
type Server = (
    &'static str,
    &'static str,
    [&'static str; 2],
    [&'static str; 12],
);

const SERVERS: [Server; 10] = [
    (
        "github",
        "repo",
        ["example-org/payments-api", "example-org/billing-web"],
        [
            "read_file",
            "create_issue",
            "list_pull_requests",
            "create_pull_request",
            "search_code",
            "get_commit",
            "list_branches",
            "add_issue_comment",
            "merge_pull_request",
            "get_pull_request_diff",
            "list_workflow_runs",
            "update_issue",
        ],
    ),
    (
        "jira",
        "project",
        ["PAYMENTS", "BILLING"],
        [
            "get_issue",
            "create_issue",
            "search_issues",
            "add_comment",
            "transition_issue",
            "assign_issue",
            "list_projects",
            "get_sprint",
            "update_issue",
            "link_issues",
            "list_transitions",
            "add_worklog",
        ],
    ),
    (
        "slack",
        "channel",
        ["#release-status", "#payments-oncall"],
        [
            "post_message",
            "read_channel",
            "search_messages",
            "add_reaction",
            "list_channels",
            "reply_in_thread",
            "get_user_profile",
            "upload_file",
            "update_message",
            "schedule_message",
            "get_thread",
            "set_status",
        ],
    ),
    (
        "postgres",
        "database",
        ["payments_replica", "reporting"],
        [
            "query",
            "list_tables",
            "describe_table",
            "explain_query",
            "list_schemas",
            "list_indexes",
            "get_table_stats",
            "list_views",
            "export_rows",
            "list_functions",
            "get_slow_queries",
            "check_health",
        ],
    ),
    (
        "filesystem",
        "path",
        ["/workspace/src", "/workspace/docs"],
        [
            "read_file",
            "write_file",
            "list_directory",
            "search_files",
            "create_directory",
            "move_file",
            "get_file_info",
            "directory_tree",
            "edit_file",
            "read_multiple_files",
            "list_allowed_directories",
            "delete_file",
        ],
    ),
    (
        "google-drive",
        "folder",
        ["finance-reports", "release-notes"],
        [
            "search_files",
            "read_file",
            "list_recent_files",
            "create_file",
            "get_file_metadata",
            "download_file",
            "share_file",
            "move_file",
            "copy_file",
            "list_revisions",
            "update_file",
            "trash_file",
        ],
    ),
    (
        "kubernetes",
        "namespace",
        ["payments-staging", "billing-staging"],
        [
            "list_pods",
            "get_pod_logs",
            "describe_pod",
            "list_deployments",
            "scale_deployment",
            "restart_deployment",
            "get_events",
            "list_services",
            "apply_manifest",
            "rollback_deployment",
            "get_config_map",
            "list_nodes",
        ],
    ),
    (
        "pagerduty",
        "service",
        ["payments-api", "billing-web"],
        [
            "list_incidents",
            "get_incident",
            "acknowledge_incident",
            "resolve_incident",
            "add_incident_note",
            "get_on_call",
            "list_services",
            "create_incident",
            "escalate_incident",
            "list_schedules",
            "list_alerts",
            "snooze_incident",
        ],
    ),
    (
        "salesforce",
        "object",
        ["Opportunity", "Case"],
        [
            "query_records",
            "get_record",
            "create_record",
            "update_record",
            "search_records",
            "list_objects",
            "describe_object",
            "run_report",
            "list_reports",
            "add_case_comment",
            "get_dashboard",
            "delete_record",
        ],
    ),
    (
        "datadog",
        "env",
        ["staging", "production"],
        [
            "query_metrics",
            "search_logs",
            "list_monitors",
            "get_dashboard",
            "list_dashboards",
            "get_monitor",
            "mute_monitor",
            "list_events",
            "search_traces",
            "list_hosts",
            "create_event",
            "get_slo",
        ],
    ),
];

/// The most capabilities the names above can make.
const MOST: usize = SERVERS.len() * 12;

/// The first `n` capabilities, taken from the servers in turn.
fn capabilities(n: usize, constrained: bool) -> CapabilitySet {
    assert!(n <= MOST);
    CapabilitySet::from_iter((0..n).map(|i| {
        let (server, arg, values, tools) = &SERVERS[i % SERVERS.len()];
        let cap = Capability::new(*server, tools[i / SERVERS.len()]);
        if constrained {
            let values = values.iter().map(|v| json!(v)).collect();
            cap.with_constraint(*arg, ArgConstraint::OneOf(values))
        } else {
            cap
        }
    }))
}

/// An external signer that records the length of every message it is asked to sign.
struct Recorder {
    key: Ed25519KeyPair,
    lengths: Mutex<Vec<usize>>,
}

impl ExternalSigner for Recorder {
    fn backend(&self) -> &'static str {
        "recorder"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().expect("32 bytes"),
        )
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.lengths.lock().expect("lock").push(message.len());
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

struct Bench {
    issuer: Issuer,
    signer: Arc<Recorder>,
}

impl Bench {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key");
        let signer = Arc::new(Recorder {
            key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key"),
            lengths: Mutex::default(),
        });
        let config = IssuerConfig {
            issuer: "https://attenuo.internal.example.com".into(),
            audience: "attenuo".into(),
            max_depth: AGENTS.len(),
            default_ttl: Duration::seconds(900),
        };
        let issuer = Issuer::with_external_signer(config, signer.clone()).expect("an issuer");
        Self { issuer, signer }
    }

    fn lengths(&self) -> Vec<usize> {
        std::mem::take(&mut *self.signer.lengths.lock().expect("lock"))
    }

    /// A chain of `depth` hops, each with the same `n` capabilities: the last token and the
    /// length of the `ou_sig` message.
    fn chain(&self, depth: usize, n: usize, constrained: bool) -> (IssuedToken, usize) {
        let options = IssueOptions {
            cnf: Some(Confirmation::jkt(URL_SAFE_NO_PAD.encode([7u8; 32]))),
            ..IssueOptions::default()
        };
        let user = OriginatingUser {
            subject: "00u8f3k2m9qXr4TnB5d7".into(),
            issuer: "https://login.example.com/oauth2/default".into(),
            authenticated_at: datetime!(2026-12-01 09:00:00 UTC),
            attributes: [
                ("email", json!("priya.sharma@example.com")),
                ("mfa", json!(true)),
                ("roles", json!(["engineering", "release-manager"])),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        };
        self.lengths();
        let mut token = self
            .issuer
            .issue_root_with(
                user,
                AgentId::new(AGENTS[0]),
                capabilities(n, constrained),
                None,
                now(0),
                &options,
            )
            .expect("a root token");
        // A root mint signs `ou_sig`, then the token.
        let signed = self.lengths();
        assert_eq!(signed.len(), 2);
        let ou_sig = signed[0];
        for (i, agent) in AGENTS.iter().enumerate().take(depth).skip(1) {
            token = self
                .issuer
                .exchange_with(
                    &token.token,
                    AgentId::new(*agent),
                    capabilities(n, constrained),
                    None,
                    now(i),
                    &options,
                )
                .expect("an exchange");
        }
        assert_eq!(token.chain.hops.len(), depth);
        // The last message signed is the last token's signing input (a root mint's was taken
        // above).
        if let Some(&last) = self.lengths().last() {
            assert_eq!(last, signing_input(&token.token));
        }
        (token, ou_sig)
    }

    fn size(&self, depth: usize, n: usize, constrained: bool) -> usize {
        signing_input(&self.chain(depth, n, constrained).0.token)
    }

    /// The largest number of capabilities whose token fits in `limit` bytes.
    fn most_that_fit(&self, depth: usize, constrained: bool, limit: usize) -> usize {
        let over = (1..=MOST).find(|&n| self.size(depth, n, constrained) > limit);
        over.expect("more capability names than fit") - 1
    }
}

fn now(seconds: usize) -> OffsetDateTime {
    datetime!(2026-12-01 09:30:00.123456789 UTC) + Duration::seconds(seconds as i64)
}

/// The length of `base64url(header) "." base64url(claims)`.
fn signing_input(token: &str) -> usize {
    token.rfind('.').expect("a compact JWS")
}

fn measure() -> String {
    let bench = Bench::new();
    let mut out = String::from(
        "# Sizes in bytes of what the issuer key signs. Written by tests/signing_input_sizes.rs.\n\
         \n[token] depth capabilities plain one_of\n",
    );
    for depth in DEPTHS {
        for n in COUNTS {
            let plain = bench.size(depth, n, false);
            let constrained = bench.size(depth, n, true);
            writeln!(out, "{depth} {n} {plain} {constrained}").expect("a line");
        }
    }
    out.push_str("\n[most capabilities that fit] depth limit plain one_of\n");
    for depth in DEPTHS {
        for limit in LIMITS {
            let plain = bench.most_that_fit(depth, false, limit);
            let constrained = bench.most_that_fit(depth, true, limit);
            writeln!(out, "{depth} {limit} {plain} {constrained}").expect("a line");
        }
    }
    out.push_str("\n[ou_sig] capabilities plain one_of\n");
    for n in COUNTS {
        let (plain_token, plain) = bench.chain(1, n, false);
        let (constrained_token, constrained) = bench.chain(1, n, true);
        // `ou_sig` covers the user and hop 0, which every token of the chain carries, so it
        // is never the larger of the two messages.
        assert!(plain < signing_input(&plain_token.token));
        assert!(constrained < signing_input(&constrained_token.token));
        writeln!(out, "{n} {plain} {constrained}").expect("a line");
    }

    let (token, _) = bench.chain(2, 1, false);
    let call = ToolCall::new("github", "create_pull_request", json!({"base": "main"}));
    let approval = bench
        .issuer
        .issue_approval(&ApprovalGrant {
            approval_id: "4f9d2c1e-7a3b-4c8d-9e10-5b6a7c8d9e0f",
            approver: "00u1a2b3c4d5e6f7g8h9",
            by: "user",
            chain_id: &token.chain.hops[0].lease.0,
            lease: &token.lease.0,
            call_hash: &call.call_hash(),
            granted_at: now(5),
            expires_at: now(605),
            jkt: Some(&URL_SAFE_NO_PAD.encode([7u8; 32])),
            x5t_s256: None,
        })
        .expect("an approval token");
    let approval = signing_input(&approval);
    writeln!(out, "\n[approval token]\n{approval}").expect("a line");

    // A statement for a token broker (ADR-0046) holds no capability. The limits of its other
    // values are those of a `sub` (255 bytes) and of `assertion_audience` (2,048).
    out.push_str("\n[user statement] agents, bytes\n");
    let agents = AGENTS.map(AgentId::new);
    for depth in DEPTHS {
        let statement = UserStatement {
            provider: "https://login.example.com/oauth2/default",
            user_key: "00u8f3k2m9qXr4TnB5d7",
            user_key_claim: UserKeyClaim::Sub,
            agents: &agents[..depth],
            audience: "https://sso.example.com/realms/corp",
        };
        let statement = bench.issuer.issue_user_statement(&statement, now(5));
        let bytes = signing_input(&statement.expect("a user statement"));
        writeln!(out, "{depth} {bytes}").expect("a line");
    }

    bench.lengths();
    bench.issuer.self_test().expect("the self-test");
    let self_test = bench.lengths();
    bench.issuer.secret_material().expect("secret material");
    let secret = bench.lengths();
    assert_eq!(self_test.len(), 2);
    assert_eq!(secret.len(), 1);
    assert!(self_test[0] < SMALL && secret[0] < SMALL);
    writeln!(out, "\n[self-test]\n{}", self_test[0]).expect("a line");
    writeln!(out, "\n[secret material]\n{}", secret[0]).expect("a line");

    // The names of a small deployment, and the longest the server takes for a tenant and a node.
    let key = DelegatedKey::generate().expect("a key");
    let certificate = |tenant: &str, node: &str| {
        let (to, until) = (now(3600), now(7200));
        let certificate = bench.issuer.certify(&key, tenant, node, now(0), to, until);
        let statement = certificate.expect("a certificate").statement().len();
        assert_eq!(bench.lengths(), [statement]);
        statement
    };
    let (usual, longest) = (
        certificate("default", "attenuo-0"),
        certificate(&"t".repeat(40), &"n".repeat(64)),
    );
    writeln!(
        out,
        "\n[delegated key certificate] usual longest_names\n{usual} {longest}"
    )
    .expect("a line");
    out
}

#[test]
fn signing_input_sizes_are_as_recorded() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/signing-input-sizes.txt"
    );
    let measured = measure();
    if std::env::var_os("ATTENUO_WRITE_SIGNING_SIZES").is_some() {
        std::fs::write(path, &measured).expect("write the sizes");
    }
    let recorded = std::fs::read_to_string(path).expect("the recorded sizes");
    assert_eq!(
        measured,
        recorded.replace("\r\n", "\n"),
        "the sizes changed; see the top of this file"
    );
}
