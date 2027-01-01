//! Policy decision point for `attenuo`.
//!
//! Given a verified [`DelegationChain`] and a [`ToolCall`], [`PolicyEngine::authorize`] decides
//! [`Decision::Allow`] or [`Decision::Deny`] in two stages:
//!
//! 1. **Capability stage** (structural, always on). The call must be permitted by the
//!    capabilities in force for the current agent, `chain.effective_capabilities()`. This is
//!    what makes attenuation bite: no policy can grant what the chain did not delegate.
//!    Reason code: `capability_denied`.
//! 2. **Cedar stage**. The call is evaluated against the loaded [Cedar](https://www.cedarpolicy.com)
//!    policies. Cedar's semantics apply: any matching `forbid` wins, otherwise at least one
//!    `permit` must match, otherwise deny. Reason codes: `policy_allow`, `policy_deny`.
//!    The policies that determined the outcome are reported in [`Outcome::policy_ids`]
//!    (use `@id("...")` annotations to name them).
//!
//! The engine fails closed. If the request cannot be translated into Cedar terms, or if any
//! policy raises an evaluation error (Cedar would otherwise silently skip that policy, which
//! for a `forbid` means a silent grant), the outcome is Deny with reason `policy_error` and the
//! details in [`Outcome::diagnostics`].
//!
//! Declared `originating_user.attributes` types (the built-in `mfa`, `roles`, `tenant`,
//! `email` and anything added with [`PolicyEngineBuilder::with_user_attr`]) are enforced at
//! this boundary: a value of another type is denied with reason `attribute_type_mismatch`
//! rather than passed on, because Cedar's `!=` across types is `true` and would let a
//! `!= "suspended"` permit fire on `["suspended"]`. Nothing is coerced. Call arguments get the
//! same treatment against the types the catalog declares in [`ToolAttrs::inputs`]: a present,
//! non-null argument of another type is denied with reason `input_type_mismatch` before Cedar
//! (an integral number, `5.0` included, is a `long`). Arguments the catalog declares no type
//! for, and every argument of a tool evaluated under [`UnknownTools::Sensitive`] or
//! [`UnknownTools::Allow`], are passed to Cedar unchecked.
//!
//! Before the capability stage, a call with a top-level argument name that differs only in
//! case from a name the decision reads for the tool (its catalog entry, a constraint or run
//! limit of a capability that covers it, a name a loaded policy reads) without being that name
//! is denied with reason `argument_case_mismatch` (SR-133): an upstream that ignores case would
//! read it as the name every check saw absent.
//!
//! Before that, a call is denied with reason `argument_control_character` when a string or a
//! member name anywhere in its arguments holds a control character other than tab, line feed
//! or carriage return (U+0000 to U+001F, U+007F, U+0080 to U+009F), unless the catalog lets
//! that input carry them ([`ToolAttrs::allow_control_characters`]): every stage compares values
//! as they are, so `"prod"` with U+0000 after it is not `"prod"` to them.
//!
//! The first check of all after the server and tool names: a call is denied with reason
//! `argument_name_too_long` when an argument name, or a member name at any depth of the
//! arguments, has more than [`MAX_ARGUMENT_NAME_BYTES`] bytes.
//!
//! The last check before Cedar: what the policies cost on arguments of the call's size is
//! counted, those of the guard included, and above [`MAX_POLICY_COST`] the call is denied with
//! reason `policy_cost_exceeded`. The arguments are not translated then.
//!
//! # Request shape
//!
//! The Cedar request mirrors the shape used by AWS Bedrock AgentCore policies, so policies
//! port in either direction with little more than renaming.
//!
//! | Part        | Value |
//! |-------------|-------|
//! | `principal` | `Agent::"<current agent id>"` (the last hop of the chain) |
//! | `action`    | `Action::"<server>/<tool>"`, a member of the generic `Action::"invoke"` |
//! | `resource`  | `Tool::"<server>/<tool>"`, `in` its `Server::"<server>"` |
//! | `context`   | the record below |
//!
//! ```json
//! {
//!   "input": { "...": "the call's arguments, verbatim (see below)" },
//!   "originating_user": {
//!     "subject": "alice",
//!     "issuer": "https://idp.example",
//!     "attributes": { "mfa": true, "roles": ["dev"] },
//!     "authenticated_at_unix": 1760000000
//!   },
//!   "chain": {
//!     "depth": 2,
//!     "agents": ["planner", "coder"],
//!     "root_agent": "planner",
//!     "leases": ["l1", "l2"]
//!   },
//!   "session_id": "s-123",
//!   "now_unix": 1760000100,
//!   "session": { "tainted": true, "tainted_by": ["web/fetch"], "index_incomplete": false },
//!   "args_contain_untrusted": true,
//!   "untrusted_args": ["body"],
//!   "untrusted_outbound": false,
//!   "approval": { "present": false, "by": "" },
//!   "budget": {
//!     "limited": false,
//!     "calls_remaining": 9223372036854775807,
//!     "amount_remaining": 9223372036854775807,
//!     "destination_new": true
//!   },
//!   "usage": {
//!     "calls": 0, "amount": 0, "destination_seen": false,
//!     "user_window": { "hour": { "calls": 0, "amount": 0 }, "day": { "calls": 0, "amount": 0 } }
//!   }
//! }
//! ```
//!
//! `session`, `args_contain_untrusted`, `untrusted_args`, `untrusted_outbound` and `approval`
//! come from output labelling (ADR-0009) and are always present, so policies need no `has`
//! guard.
//! `session.tainted` is true once the delegation run has read an untrusted upstream result
//! (or when its taint state could not be read), and `session.tainted_by` names the sources as
//! `"<server>/<tool>"`. `session.index_incomplete` is true when the index the arguments are
//! matched with may lack some of what the run has read: a result was cut when it was indexed, or
//! taken out again to make room, or the run's state could not be read. An argument that matched
//! nothing may then still carry untrusted text. They come from [`CallLabels`], which
//! [`PolicyEngine::authorize_labelled`] takes; [`PolicyEngine::authorize`] evaluates an
//! untainted run. `untrusted_args` names the arguments of the call that carry a verbatim span
//! of an untrusted result of the run (phase 2: the server's span index, matched on a tainted
//! run for every call when a loaded policy reads either attribute
//! ([`PolicyEngine::reads_arg_taint`]) and otherwise only for a destructive tool, with
//! arguments pinned by `equals` or `one_of` exempt),
//! and `args_contain_untrusted` is `true` when there is at least one ([`ArgLabels`]); both
//! come from [`CallLabels::args`]. `untrusted_outbound` is `true` when one of those arguments is
//! one the catalog marks outbound ([`ToolAttrs::outbound`], [`ToolAttrs::untrusted_outbound`]),
//! an `unreadable` one (the fail-closed case) included, so a policy can ask on outbound matches
//! without listing argument names; it is computed by the engine from `untrusted_args` and the
//! tool's attributes. `approval.present` is `true` only when the call
//! carries a granted approval for its exact call hash ([`ApprovalContext`]), with
//! `approval.by` set to `user` or `operator`; otherwise it is `false` and `by` is empty.
//!
//! `budget` comes from run limits (ADR-0010) and is always present too ([`BudgetContext`]).
//! `budget.limited` is true when some limit in the chain matches the call;
//! `budget.calls_remaining` and `budget.amount_remaining` are, before this call, the smallest
//! `max - used` over every matching `calls` (or `sum`) limit in the chain, or Cedar's largest
//! `Long` when none applies; `budget.destination_new` is false when the call's value of a
//! `calls_per` argument appeared in an earlier allowed call under that limit (`true` when no
//! such limit applies). The server enforces the token's limits itself, in the capability
//! stage before Cedar (`budget_exhausted`, `budget_error`, `limit_arg_invalid`, set through
//! [`BudgetContext::refusal`]); policies read these figures to explain or to ask earlier.
//!
//! `usage` is the run's usage of the called tool (run-limits design section 3.5, phase 2),
//! always present too ([`UsageContext`]): `usage.calls` is how many calls of this server and
//! tool the run has had allowed so far, by any hop; `usage.amount` the sum of the catalog's
//! `amount` input over them (`0` when the catalog names none); `usage.destination_seen` whether
//! the catalog's `destination` input value, or a value of one of its `outbound` inputs, appeared
//! in one of them. The server keeps usage only for tools the catalog marks destructive or gives
//! an `outbound` input; for any other tool all three are zero or false.
//! It keeps it at all only when it can matter ([`PolicyEngine::tracks_usage`]): some loaded
//! policy reads `context.usage`, the catalog declares `amount` or `destination`, or
//! [`TrackUsage::Always`]; otherwise every tool sees zeros, which no loaded policy reads.
//! Nothing refuses a call because of usage unless a policy says so, which is how a deployment
//! writes limits without a number in every token, hard (`forbid`) or soft
//! (`@obligation("approval")`).
//!
//! `usage.user_window` (run limits phase 3, [`UserWindowContext`]) is the originating user's
//! usage of the same tool across all their runs, in the current fixed UTC hour (`hour`) and
//! UTC day (`day`): `calls` and the summed `amount`, before this call. Users are told apart by
//! issuer and subject. The server keeps a kind only when some loaded policy reads it
//! ([`PolicyEngine::user_window_kinds`]); a kind not kept is zero.
//!
//! # Obligations
//!
//! A `forbid` annotated `@obligation("approval")` asks rather than refuses. When every
//! `forbid` that applied to a denied call carries it, and the call would be allowed without
//! those forbids, the reason is `approval_required` instead of `policy_deny`. Any other
//! `forbid` that applies wins, so an approval can never unlock what the policy forbids for
//! another reason, and a call no `permit` allows stays `policy_deny`. The capability stage and
//! the catalog run first, as for every call. Any other `@obligation` value, or one on a
//! `permit`, is refused at load.
//!
//! Through the MCP proxy, `session_id` is a 12-hex-digit SHA-256 prefix of the `Mcp-Session-Id`,
//! never the id itself. It is **absent** when the call carries none (Cedar has no `null`); test it with
//! `context has session_id`. The same goes for every `null` inside `input` and
//! `originating_user.attributes`: null-valued members are dropped, so write
//! `context.input has repo && context.input.repo like "acme/*"`. Integers (and floats with no
//! fractional part in the `i64` range, so `5.0` is `5` and `1e15` is `1000000000000000`) are
//! Cedar `Long`, other floats are Cedar `decimal` rounded to four fractional digits (a string
//! beyond the `decimal` range), and argument keys beginning with `__` are rejected (Cedar
//! reserves them for escapes). An argument the catalog declares [`ArgType::Decimal`] is a Cedar
//! `decimal` whole or not (`100` is `decimal("100.0")`), never rounded: a number with more than
//! four fractional digits is denied with `input_type_mismatch`.
//!
//! ## Entities
//!
//! | Entity | Attributes | Parents |
//! |--------|-----------|---------|
//! | `User::"<subject>"` | `subject`, `issuer`, `authenticated_at_unix`, `attributes` (record) | none |
//! | `Agent::"<id>"`, one per hop | `id`, `chain_depth` (1-based position of the hop) | the `User`, and the previous hop's `Agent` |
//! | `Server::"<server>"` | `name` | none |
//! | `Tool::"<server>/<tool>"` | `server`, `name`, `readonly`, `sensitive`, `destructive`, `outbound` (from the [`ToolCatalog`]; `destructive` defaults to `!readonly`, `outbound` is whether the entry names an `outbound` input) | the `Server` |
//!
//! So policies can say `principal in User::"alice"`, `principal in Agent::"planner"`,
//! `resource in Server::"github"`, `resource.readonly`, or `principal.chain_depth > 2`.
//!
//! ## Actions are server-scoped (SR-13)
//!
//! The action id names the server: `action == Action::"github/read_file"` matches `read_file`
//! on `github` only, never `evil/read_file`. Server names cannot contain `/` and tool names
//! cannot either (except the MCP method names the proxy maps other requests to, such as
//! `resources/read`), see [`attenuo_core::names`]; a call with a name outside those rules is
//! denied with reason `invalid_name` before anything else runs, and so is a catalog entry at
//! build time.
//!
//! Before SR-13 the action was the bare tool name, `Action::"read_file"`, which matched that
//! tool on every server. That form is still available, deprecated, behind
//! [`PolicyEngineBuilder::with_legacy_bare_actions`] (`[policy] legacy_bare_actions = true`);
//! the two forms cannot be mixed in one policy set. [`lint`] flags bare actions.
//!
//! ## Schema and validation
//!
//! Every policy set is validated (Cedar strict mode) against a schema at load time, and
//! validation errors are returned as [`PolicyError::Validation`]. The schema is the base
//! entity schema ([`DEFAULT_SCHEMA`], or [`PolicyEngineBuilder::with_schema_str`]) plus a
//! generated fragment: one action per catalog entry, typed `context.input`
//! attributes from [`ToolAttrs::inputs`], and `UserAttributes` from
//! [`PolicyEngineBuilder::with_user_attr`]. Because Cedar requires actions to be declared, a
//! policy that names `Action::"s/x"` validates only if the catalog has tool `x` on server `s`.
//! Evaluation itself is schema-free. A call to a tool that is not in the catalog is handled
//! as [`UnknownTools`] says: denied with reason `tool_not_in_catalog` by default
//! ([`PolicyEngineBuilder::with_unknown_tools`]), evaluated as sensitive, or evaluated with
//! default attributes.
//!
//! A starter policy set lives in `policies/default.cedar` ([`DEFAULT_POLICIES`]).
//!
//! # Example
//!
//! ```
//! use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, ToolCall};
//! use attenuo_policy::{PolicyEngineBuilder, ToolAttrs, ToolCatalog, ArgType};
//! use serde_json::json;
//! use time::{Duration, OffsetDateTime};
//!
//! let now = OffsetDateTime::now_utc();
//! let user = OriginatingUser {
//!     subject: "alice".into(),
//!     issuer: "https://idp.example".into(),
//!     authenticated_at: now,
//!     attributes: Default::default(),
//! };
//! let chain = DelegationChain::root(
//!     user,
//!     AgentId::new("coder"),
//!     CapabilitySet::from_iter([Capability::new("github", "*")]),
//!     now,
//!     Duration::hours(1),
//!     LeaseId::new("l1"),
//! )
//! .unwrap();
//!
//! let engine = PolicyEngineBuilder::new()
//!     .with_catalog(ToolCatalog::new().with(
//!         "github",
//!         "read_file",
//!         ToolAttrs::new().readonly(true).with_input("repo", ArgType::String),
//!     ))
//!     .with_policies_str(
//!         r#"@id("public_only")
//!            permit(principal, action == Action::"github/read_file", resource)
//!            when { context.input has repo && context.input.repo like "alice/public-*" };"#,
//!     )
//!     .build()
//!     .unwrap();
//!
//! let ok = engine.authorize(&chain, &ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"})), now);
//! assert!(ok.decision.is_allow());
//! assert_eq!(ok.policy_ids, vec!["public_only"]);
//!
//! let no = engine.authorize(&chain, &ToolCall::new("github", "read_file", json!({"repo": "alice/private-salaries"})), now);
//! assert_eq!(no.reason, "policy_deny");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

mod arg_name_length;
pub use arg_name_length::{check_argument_names, MAX_ARGUMENT_NAME_BYTES};
mod arg_names;
pub mod authzen;
mod catalog;
mod check_count;
use check_count::Bound;
mod control_chars;
mod guard;
pub use guard::{
    is_platform_id, tenant_policy_id_problem, Guard, PLATFORM_POLICY_PREFIX, POLICY_SOURCE_PLATFORM,
};
mod lint;
mod nesting;
pub use nesting::{MAX_NESTING, MAX_SCHEMA_NESTING};
mod schema_size;
pub use schema_size::{
    MAX_ACTIONS, MAX_DECLARATION_ITEMS, MAX_ENTITY_TYPES, MAX_GROUP_PAIRS, MAX_NAMESPACE_BYTES,
    MAX_NAMESPACE_WORDS, MAX_NAME_BYTES, MAX_SCHEMA_PARTS,
};
mod policy_cost;
pub use policy_cost::{HeaviestPolicy, MAX_POLICY_COST};
mod request;
pub use request::ATTENUO_TENANT;
mod schema;
mod screen;
pub mod testing;
mod usage;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use attenuo_core::{Decision, DelegationChain, ToolCall};
use cedar_policy::{
    Authorizer, Decision as CedarDecision, Effect, Policy, PolicyId, PolicySet, Request, Schema,
    Template,
};
use time::OffsetDateTime;

pub use catalog::{
    parse_user_attributes, AnnotationImport, ArgType, Narrowing, OutputLabel, ToolAttrs,
    ToolCatalog, UnknownTools,
};
pub use lint::{lint, LintIssue, LintReport, LintSeverity};
pub use lint::{lint_with_options, policy_action_names, LintOptions};
pub use schema::{
    action_id, default_user_attrs, DEFAULT_SCHEMA, GENERIC_ACTION, REQUIRED_ENTITY_TYPES,
};
pub use screen::{
    ListScreen, HIDE_INVALID_NAME, HIDE_NOT_IN_CATALOG, HIDE_POLICY, SCREEN_MEMO_CAPACITY,
};
pub use usage::{policies_read_usage, policies_read_user_window, TrackUsage};

/// The starter policy set shipped with the crate (`policies/default.cedar`).
///
/// It references `Action::"github/create_issue"` and `Action::"github/delete_repo"`, so it
/// validates only when the catalog registers both tools on server `github`.
pub const DEFAULT_POLICIES: &str = include_str!("../policies/default.cedar");

/// Reason code when the capability stage denies.
pub const REASON_CAPABILITY_DENIED: &str = "capability_denied";
/// Reason code when Cedar allows.
pub const REASON_POLICY_ALLOW: &str = "policy_allow";
/// Reason code when Cedar denies (explicit `forbid` or no matching `permit`).
pub const REASON_POLICY_DENY: &str = "policy_deny";
/// Reason code when the request could not be evaluated safely; always a deny.
pub const REASON_POLICY_ERROR: &str = "policy_error";
/// Reason code when the tool is not in the catalog and [`UnknownTools::Deny`] is in force.
pub const REASON_TOOL_NOT_IN_CATALOG: &str = "tool_not_in_catalog";

/// Reason code when the call's server or tool name breaks [`attenuo_core::names`].
pub const REASON_INVALID_NAME: &str = "invalid_name";

/// Reason code when an originating-user attribute does not have its declared type (SR-33).
pub const REASON_ATTRIBUTE_TYPE_MISMATCH: &str = "attribute_type_mismatch";

/// Reason code when a call argument does not have the type the catalog declares for it
/// ([`ToolAttrs::inputs`]). Decided before Cedar, so never `policy_error`.
pub const REASON_INPUT_TYPE_MISMATCH: &str = "input_type_mismatch";

/// Reason code when an argument name, or an object member name at any depth of a call's
/// arguments, has more than [`MAX_ARGUMENT_NAME_BYTES`] bytes. Decided before the capability
/// stage.
pub const REASON_ARGUMENT_NAME_TOO_LONG: &str = "argument_name_too_long";

/// Reason code when the policies that take the call's action would cost more than
/// [`MAX_POLICY_COST`] units on arguments of the call's size. Decided before Cedar.
pub const REASON_POLICY_COST_EXCEEDED: &str = "policy_cost_exceeded";

/// Reason code when a string value or a member name anywhere in a call's arguments holds a
/// control character other than tab, line feed or carriage return, outside an input the
/// catalog lets carry them ([`ToolAttrs::allow_control_characters`]). Decided before the
/// capability stage, so no constraint or policy compares such a value.
pub const REASON_ARGUMENT_CONTROL_CHARACTER: &str = "argument_control_character";

/// Reason code when a top-level argument name differs only in case from a name the decision
/// reads for the tool (its catalog entry, a constraint or run limit of a capability that
/// covers it, or a loaded policy) without being that name. An upstream that matches names
/// without regard to case (Go's `encoding/json`) would read it as the name the checks saw
/// absent (SR-133). Decided before the capability stage.
pub const REASON_ARGUMENT_CASE_MISMATCH: &str = "argument_case_mismatch";

/// Reason code when Cedar denies only through forbids annotated `@obligation("approval")`
/// and would allow without them (ADR-0009). Always a deny.
pub const REASON_APPROVAL_REQUIRED: &str = "approval_required";

/// Every reason code the engine decides itself, one per `REASON_*` constant above. A run-limit
/// refusal ([`BudgetRefusal`]) carries the reason the server gave it, which is not listed here.
pub const REASONS: &[&str] = &[
    REASON_CAPABILITY_DENIED,
    REASON_POLICY_ALLOW,
    REASON_POLICY_DENY,
    REASON_POLICY_ERROR,
    REASON_TOOL_NOT_IN_CATALOG,
    REASON_INVALID_NAME,
    REASON_ATTRIBUTE_TYPE_MISMATCH,
    REASON_INPUT_TYPE_MISMATCH,
    REASON_ARGUMENT_NAME_TOO_LONG,
    REASON_ARGUMENT_CONTROL_CHARACTER,
    REASON_ARGUMENT_CASE_MISMATCH,
    REASON_APPROVAL_REQUIRED,
    REASON_POLICY_COST_EXCEEDED,
];

/// The annotation that turns a `forbid` into a request for approval.
pub const OBLIGATION_ANNOTATION: &str = "obligation";

/// The one `@obligation` value the engine knows.
pub const OBLIGATION_APPROVAL: &str = "approval";

/// What the engine knows about the delegation run a call belongs to (output labelling,
/// ADR-0009): `context.session` in Cedar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionLabels {
    /// The run has read at least one untrusted result, or its taint state could not be read.
    pub tainted: bool,
    /// `"<server>/<tool>"` of every source that labelled the run.
    pub tainted_by: BTreeSet<String>,
    /// The run's span index may lack some of what its untrusted results held, so an argument that
    /// matched nothing ([`ArgLabels`]) is not known to be clean.
    pub index_incomplete: bool,
}

impl SessionLabels {
    /// A run that has read nothing untrusted.
    pub fn untainted() -> Self {
        Self::default()
    }

    /// The labels of a run whose taint state could not be read: tainted, with no known
    /// source and an index that may lack something (fail closed).
    pub fn unknown() -> Self {
        Self {
            tainted: true,
            tainted_by: BTreeSet::new(),
            index_incomplete: true,
        }
    }

    /// A run labelled by these sources, its index complete; tainted when there is at least one.
    pub fn from_sources<S: Into<String>>(sources: impl IntoIterator<Item = S>) -> Self {
        let tainted_by: BTreeSet<String> = sources.into_iter().map(Into::into).collect();
        Self {
            tainted: !tainted_by.is_empty(),
            tainted_by,
            index_incomplete: false,
        }
    }

    /// The labels someone states for a dry run or a policy test. What follows from the rest of
    /// them cannot be denied: a run with a source, or whose index lacks some of a result, is
    /// tainted.
    pub fn stated<S: Into<String>>(
        sources: impl IntoIterator<Item = S>,
        tainted: Option<bool>,
        index_incomplete: Option<bool>,
    ) -> Self {
        let mut session = Self::from_sources(sources);
        session.index_incomplete = index_incomplete.unwrap_or_default();
        session.tainted |= tainted.unwrap_or_default() || session.index_incomplete;
        session
    }
}

/// `context.args_contain_untrusted` and `context.untrusted_args` (output labelling phase 2,
/// ADR-0009): which arguments of the call matched an untrusted result of the run. The default
/// is no match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArgLabels {
    /// `context.args_contain_untrusted`. True when `untrusted` is non-empty; a policy test may
    /// also set it alone.
    pub contain_untrusted: bool,
    /// `context.untrusted_args`: the top-level names of the arguments that matched.
    pub untrusted: BTreeSet<String>,
}

impl ArgLabels {
    /// These arguments matched; `contain_untrusted` when there is at least one.
    pub fn from_args<S: Into<String>>(args: impl IntoIterator<Item = S>) -> Self {
        let untrusted: BTreeSet<String> = args.into_iter().map(Into::into).collect();
        Self {
            contain_untrusted: !untrusted.is_empty(),
            untrusted,
        }
    }
}

/// The per-call inputs to the Cedar context that the server computes from run state: output
/// labelling (ADR-0009) and run limits (ADR-0010). The default is an untainted run with no
/// limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallLabels {
    /// `context.session`.
    pub session: SessionLabels,
    /// `context.args_contain_untrusted` and `context.untrusted_args`.
    pub args: ArgLabels,
    /// `context.approval`.
    pub approval: ApprovalContext,
    /// `context.budget`, and a refusal from the run-limit check.
    pub budget: BudgetContext,
    /// `context.usage`.
    pub usage: UsageContext,
}

/// `context.usage` (run-limits design section 3.5): the delegation run's usage of the called
/// tool before this call, computed by the server from the lease store. The default (all zero,
/// `destination_seen` false) is what a tool without usage, or a run's first call, sees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageContext {
    /// `context.usage.calls`: allowed calls of this server and tool in the run so far, all
    /// hops.
    pub calls: i64,
    /// `context.usage.amount`: the sum of the catalog's `amount` input over those calls.
    pub amount: i64,
    /// `context.usage.destination_seen`: the catalog's `destination` input value appeared in an
    /// earlier allowed call of this tool in the run.
    pub destination_seen: bool,
    /// `context.usage.user_window`: the originating user's usage of this tool across all their
    /// runs, per fixed UTC window (run limits phase 3).
    pub user_window: UserWindowContext,
}

/// `context.usage.user_window` (run limits phase 3): the originating user's per-user windows
/// of the called tool, before this call. Always present; a kind the server does not keep (no
/// loaded policy reads it, [`PolicyEngine::user_window_kinds`]) is zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserWindowContext {
    /// `context.usage.user_window.hour`: the current UTC hour.
    pub hour: WindowFigures,
    /// `context.usage.user_window.day`: the current UTC day.
    pub day: WindowFigures,
}

impl UserWindowContext {
    /// The figures of `kind`.
    pub fn get(&self, kind: attenuo_core::WindowKind) -> &WindowFigures {
        match kind {
            attenuo_core::WindowKind::Hour => &self.hour,
            attenuo_core::WindowKind::Day => &self.day,
        }
    }

    /// The figures of `kind`, to set.
    pub fn get_mut(&mut self, kind: attenuo_core::WindowKind) -> &mut WindowFigures {
        match kind {
            attenuo_core::WindowKind::Hour => &mut self.hour,
            attenuo_core::WindowKind::Day => &mut self.day,
        }
    }
}

/// One per-user window as Cedar sees it: `{calls, amount}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WindowFigures {
    /// Allowed calls of the tool by any run of the user in the window.
    pub calls: i64,
    /// The sum of the catalog's `amount` input over those calls.
    pub amount: i64,
}

/// `context.budget` (ADR-0010): what the run limits that match a call have left, computed by
/// the server from the lease store before evaluation. The default is a call no limit applies
/// to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetContext {
    /// `context.budget.limited`: some limit in the chain matches the call.
    pub limited: bool,
    /// `context.budget.calls_remaining`: before this call, the smallest `max - used` over
    /// every matching `calls` limit; `i64::MAX` when none applies.
    pub calls_remaining: i64,
    /// `context.budget.amount_remaining`: the same for `sum` limits.
    pub amount_remaining: i64,
    /// `context.budget.destination_new`: no value of the call's `calls_per` argument has
    /// appeared in an earlier allowed call under that limit; `true` when none applies.
    pub destination_new: bool,
    /// When set, the call is denied in the capability stage, after the capability check and
    /// before the catalog and Cedar, with this reason (`budget_exhausted`, `budget_error` or
    /// `limit_arg_invalid`). Token limits are hard: no policy or approval can pass the call.
    pub refusal: Option<BudgetRefusal>,
}

impl Default for BudgetContext {
    fn default() -> Self {
        Self {
            limited: false,
            calls_remaining: i64::MAX,
            amount_remaining: i64::MAX,
            destination_new: true,
            refusal: None,
        }
    }
}

/// Why the run-limit check refuses a call (see [`BudgetContext::refusal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRefusal {
    /// The reason code.
    pub reason: String,
    /// A diagnostic naming the limit.
    pub detail: String,
}

/// `context.approval` (ADR-0009): whether the call carries a granted approval for its exact
/// call hash, and who granted it. The default is no approval.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalContext {
    /// `context.approval.present`.
    pub present: bool,
    /// `context.approval.by`: `user`, `operator` or `policy`; empty when absent.
    pub by: String,
}

impl ApprovalContext {
    /// An approval granted by `by` (`user` or `operator`).
    pub fn by(by: impl Into<String>) -> Self {
        Self {
            present: true,
            by: by.into(),
        }
    }
}

/// Errors from loading policies or schema.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The policy text does not parse, or a policy in it is nested deeper than
    /// [`MAX_NESTING`].
    #[error("policy parse error: {0}")]
    Parse(String),
    /// The policies parse but do not type-check against the schema.
    #[error("policy validation error: {0}")]
    Validation(String),
    /// The schema text does not parse.
    #[error("schema error: {0}")]
    Schema(String),
    /// A catalog entry names a server or tool that breaks [`attenuo_core::names`].
    #[error("tool catalog: {0}")]
    Catalog(String),
    /// An `@obligation` annotation the engine cannot honour: an unknown value, or one on a
    /// `permit`.
    #[error("policy obligation error: {0}")]
    Obligation(String),
    /// A policy file added with [`PolicyEngineBuilder::with_policies_file`] could not be read.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// The result of one authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Allow or Deny. An approval requirement is a Deny with reason `approval_required`.
    pub decision: Decision,
    /// One of `invalid_name`, `argument_name_too_long`, `argument_control_character`,
    /// `argument_case_mismatch`, `capability_denied`, `tool_not_in_catalog`, `attribute_type_mismatch`,
    /// `input_type_mismatch`, `policy_cost_exceeded`, `policy_allow`, `policy_deny`,
    /// `approval_required`, `policy_error`.
    pub reason: String,
    /// Ids of the policies that determined the decision (permits that matched for an allow,
    /// forbids that matched for a deny, the approval forbids for `approval_required`), in
    /// sorted order. Empty for a capability denial or a default deny.
    pub policy_ids: Vec<String>,
    /// Human-readable details: evaluation errors, translation problems, capability mismatches.
    pub diagnostics: Vec<String>,
    /// Who decided, when it is not the engine's own policy set: `Some("platform")`
    /// ([`POLICY_SOURCE_PLATFORM`]) for a deny of the platform guard (a guard forbid applied or
    /// a guard policy raised an error), set only by the guard's evaluation. `None` for every
    /// other outcome, so an outcome without a guard is as before. A reader tells a guard deny
    /// by this field, never by the `platform:` prefix of an id.
    pub policy_source: Option<String>,
}

impl Outcome {
    fn deny(reason: &str, diagnostics: Vec<String>) -> Self {
        Self {
            decision: Decision::Deny,
            reason: reason.to_string(),
            policy_ids: Vec::new(),
            diagnostics,
            policy_source: None,
        }
    }

    /// Whether the platform guard decided this outcome ([`Outcome::policy_source`]).
    pub fn by_platform_guard(&self) -> bool {
        self.policy_source.as_deref() == Some(POLICY_SOURCE_PLATFORM)
    }
}

#[derive(Debug, Clone)]
enum PolicySource {
    Text(String),
    File(PathBuf),
}

/// Builder for [`PolicyEngine`].
#[derive(Debug, Clone)]
pub struct PolicyEngineBuilder {
    policy_sources: Vec<PolicySource>,
    base_schema: String,
    catalog: ToolCatalog,
    user_attrs: BTreeMap<String, ArgType>,
    unknown_tools: UnknownTools,
    legacy_bare_actions: bool,
    annotation_import: AnnotationImport,
    track_usage: TrackUsage,
    tenant: String,
    guard: Option<Arc<Guard>>,
    reserve_platform_ids: bool,
    max_policy_checks: Option<u64>,
}

impl Default for PolicyEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngineBuilder {
    /// The defaults: no policies, [`DEFAULT_SCHEMA`], an empty catalog, the built-in user
    /// attributes (`mfa`, `roles`, `tenant`, `email`), unknown tools denied, server-qualified
    /// actions, no annotation import and [`TrackUsage::Auto`].
    pub fn new() -> Self {
        Self {
            policy_sources: Vec::new(),
            base_schema: DEFAULT_SCHEMA.to_string(),
            catalog: ToolCatalog::new(),
            user_attrs: default_user_attrs(),
            unknown_tools: UnknownTools::default(),
            legacy_bare_actions: false,
            annotation_import: AnnotationImport::default(),
            track_usage: TrackUsage::default(),
            tenant: attenuo_core::tenant::DEFAULT_TENANT.to_owned(),
            guard: None,
            reserve_platform_ids: false,
            max_policy_checks: None,
        }
    }

    /// Put the platform guard `guard` with the engine (ADR-0039 section 5): evaluated apart
    /// from the policy set and before it, with the same request, so a guard forbid denies
    /// whatever the set says (see [`Guard`]). [`build`](Self::build) validates it against the
    /// engine's schema. Implies [`with_platform_ids_reserved`](Self::with_platform_ids_reserved).
    pub fn with_platform_guard(mut self, guard: Arc<Guard>) -> Self {
        self.guard = Some(guard);
        self.reserve_platform_ids = true;
        self
    }

    /// Refuse, at build and at every reload, a policy or template whose id only the platform
    /// guard may use ([`is_platform_id`]). Off by default, so a policy set loads as before; a
    /// server with tenancy on turns it on for every tenant's engine, and an engine with a guard
    /// always has it.
    pub fn with_platform_ids_reserved(mut self, on: bool) -> Self {
        self.reserve_platform_ids = on;
        self
    }

    /// The attenuo tenant the engine decides for: the value of `context.attenuo_tenant` in
    /// every request it builds (ADR-0039 section 3, "Naming in Cedar"). Default `"default"`.
    /// It is not `originating_user.attributes.tenant`, the IdP's own tenant claim.
    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = tenant.into();
        self
    }

    /// Whether the server keeps run usage when nothing reads it (`[policy] track_usage`).
    /// Default [`TrackUsage::Auto`]; see [`PolicyEngine::tracks_usage`].
    pub fn with_track_usage(mut self, track_usage: TrackUsage) -> Self {
        self.track_usage = track_usage;
        self
    }

    /// Whether MCP tool annotations reported through [`PolicyEngine::import_annotations`] are
    /// used, narrowing only (`[policy] import_annotations`). Default
    /// [`AnnotationImport::Never`].
    pub fn with_annotation_import(mut self, import: AnnotationImport) -> Self {
        self.annotation_import = import;
        self
    }

    /// Use the pre-SR-13 action ids, the bare tool name (`Action::"read_file"`), instead of
    /// `Action::"<server>/<tool>"`. **Deprecated**: a bare action matches that tool on every
    /// server. Off by default; meant only to keep an old policy set loading while it is
    /// rewritten. Callers should warn when it is on.
    pub fn with_legacy_bare_actions(mut self, on: bool) -> Self {
        self.legacy_bare_actions = on;
        self
    }

    /// What to do with calls to tools that are not in the catalog. Default
    /// [`UnknownTools::Deny`].
    pub fn with_unknown_tools(mut self, unknown_tools: UnknownTools) -> Self {
        self.unknown_tools = unknown_tools;
        self
    }

    /// Refuse a policy set, and a platform guard, that takes more than `max` checks against
    /// the schema (`[tenancy] max_policy_checks`). A policy takes one check for every 5 actions
    /// and entity types of the schema, one for every 2 requests it describes (an action with a
    /// type of principal and a type of resource) and, where its scope takes the action, one more
    /// for every 20 bytes of it. A list of actions in the scope and an `in` can take more in a
    /// schema with many actions, and what the mistakes in a policy could cost is counted for each
    /// policy alone. Counted before Cedar validates the policies, at every reload too. With a
    /// bound these are refused as well: a template, a policy above 20,000 bytes, a policy id
    /// above 200, a name of an attribute above 1,000, and a `has` with more than 10 names. Of a
    /// set with mistakes those of the first policy with one are told. Default `None`: no bound.
    pub fn with_max_policy_checks(mut self, max: Option<u64>) -> Self {
        self.max_policy_checks = max;
        self
    }

    /// Add Cedar policy text. May be called more than once; the sources are concatenated.
    pub fn with_policies_str(mut self, policies: &str) -> Self {
        self.policy_sources
            .push(PolicySource::Text(policies.to_string()));
        self
    }

    /// Add Cedar policy text read from `path` at build time. The builder stays infallible;
    /// an unreadable file surfaces as [`PolicyError::Io`] from [`build`](Self::build).
    pub fn with_policies_file(mut self, path: impl AsRef<Path>) -> Self {
        self.policy_sources
            .push(PolicySource::File(path.as_ref().to_path_buf()));
        self
    }

    /// Replace the base (entity) schema. See [`DEFAULT_SCHEMA`] for what it must declare.
    /// Actions and context types are still generated and appended.
    pub fn with_schema_str(mut self, schema: &str) -> Self {
        self.base_schema = schema.to_string();
        self
    }

    /// Set the tool catalog (tool attributes and declared actions).
    pub fn with_catalog(mut self, catalog: ToolCatalog) -> Self {
        self.catalog = catalog;
        self
    }

    /// Declare (or re-type) an attribute of `originating_user.attributes` for validation.
    pub fn with_user_attr(mut self, name: impl Into<String>, ty: ArgType) -> Self {
        self.user_attrs.insert(name.into(), ty);
        self
    }

    /// The complete schema text this builder would validate against.
    pub fn schema_text(&self) -> String {
        schema::generate(
            &self.base_schema,
            &self.catalog,
            &self.user_attrs,
            self.legacy_bare_actions,
        )
    }

    /// Parse the complete schema and, when the base schema was replaced
    /// ([`with_schema_str`](Self::with_schema_str)), check that it still declares what the
    /// engine builds requests from: the entity types `User`, `Agent`, `Server` and `Tool` with
    /// every attribute of [`DEFAULT_SCHEMA`] (required, same type), `Agent in [User, Agent]`
    /// and `Tool in [Server]`. Actions are always generated, so a base that declares
    /// `Action::"invoke"` or a catalog action fails to parse. [`build`](Self::build) runs this
    /// too.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Schema`] when the generated schema text does not parse, is larger than a
    /// schema may be ([`MAX_SCHEMA_PARTS`] and the limits next to it) or has more than
    /// [`MAX_SCHEMA_NESTING`] levels in a type, or, for a replaced
    /// base schema, when it lacks one of the four entity types or one of their required
    /// attributes or parent relations; the message starts `custom base schema:` in that case.
    pub fn check_schema(&self) -> Result<(), PolicyError> {
        self.parse_schema().map(drop)
    }

    /// The schema, its text, and the bound on the checks of a policy set against it.
    fn parse_schema(&self) -> Result<(Schema, String, Option<Arc<Bound>>), PolicyError> {
        // User attributes reach Cedar without the catalog's typed conversion, so a declared
        // decimal would be a `Long` for a whole value and fail every `.lessThan()`.
        if let Some((name, _)) = self.user_attrs.iter().find(|(_, t)| t.contains_decimal()) {
            return Err(PolicyError::Schema(format!(
                "user attribute `{name}`: decimal is a catalog input type only"
            )));
        }
        let custom = self.base_schema != DEFAULT_SCHEMA;
        let what = |e: String| {
            if custom {
                PolicyError::Schema(format!("custom base schema: {e}"))
            } else {
                PolicyError::Schema(e)
            }
        };
        if custom {
            let missing = schema::missing_entity_types(&self.base_schema);
            if !missing.is_empty() {
                return Err(what(format!(
                    "it does not declare the entity type(s) {}",
                    missing.join(", ")
                )));
            }
        }
        // Before the text is made, which has each tool with all its inputs.
        schema_size::check_actions(self.catalog.action_count(self.legacy_bare_actions))
            .map_err(what)?;
        let text = self.schema_text();
        let (schema, json) = nesting::parse_schema(&text).map_err(what)?;
        if custom {
            schema::check_required_shape(&schema).map_err(what)?;
        }
        let bound = self.max_policy_checks;
        let bound = bound
            .map(|max| nesting::on_a_large_stack(|| Bound::new(max, &schema, &json)).map(Arc::new));
        Ok((schema, text, bound.transpose().map_err(what)?))
    }

    /// Validate the catalog and the schema, read and concatenate the policy sources in the order
    /// they were added, then parse and validate the policies against the schema.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Catalog`] when [`ToolCatalog::validate`] refuses the catalog; the errors
    /// of [`check_schema`](Self::check_schema); [`PolicyError::Io`] when a policy file cannot
    /// be read; [`PolicyError::Parse`] when the policy text does not parse, two policies share
    /// an `@id`, or (with platform ids reserved) an id is one only the guard may use;
    /// [`PolicyError::Validation`] when a policy, or the platform guard, does not type-check
    /// against the schema (strict mode; all errors, joined); [`PolicyError::Obligation`] for an
    /// `@obligation` the engine cannot honour.
    pub fn build(self) -> Result<PolicyEngine, PolicyError> {
        self.catalog.validate().map_err(PolicyError::Catalog)?;
        let (schema, schema_text, bound) = self.parse_schema()?;
        let mut text = String::new();
        for src in &self.policy_sources {
            match src {
                PolicySource::Text(t) => text.push_str(t),
                PolicySource::File(path) => text.push_str(&std::fs::read_to_string(path)?),
            }
            text.push('\n');
        }
        let reserved = self.reserve_platform_ids;
        let loaded = load_policies(&text, &schema, reserved, bound.as_deref())?;
        let mut tenant_warnings = loaded.warnings;
        tenant_warnings.extend(self.catalog.warnings());
        let guard_warnings = match &self.guard {
            Some(g) => g.validate(&schema, bound.as_deref())?,
            None => Vec::new(),
        };
        let catalog_names_usage = self
            .catalog
            .iter()
            .any(|(_, a)| a.amount.is_some() || a.destination.is_some());
        Ok(PolicyEngine {
            reads: effective_reads(&loaded.reads, self.guard.as_deref()),
            validation_warnings: [tenant_warnings.clone(), guard_warnings].concat(),
            tenant_reads: loaded.reads,
            tenant_warnings,
            guard: self.guard,
            platform_ids_reserved: self.reserve_platform_ids,
            check_bound: bound,
            catalog_names_usage,
            track_usage: self.track_usage,
            schema,
            schema_text,
            policies: loaded.policies,
            obligations: loaded.obligations,
            catalog: self.catalog,
            user_attrs: self.user_attrs,
            unknown_tools: self.unknown_tools,
            legacy_bare_actions: self.legacy_bare_actions,
            annotation_import: self.annotation_import,
            narrowed: Arc::new(RwLock::new(HashMap::new())),
            authorizer: Authorizer::new(),
            request_cache: request::RequestCache::new(request::REQUEST_CACHE_CAPACITY),
            generation: 0,
            screen_memo: screen::ScreenMemo::default(),
            tenant: self.tenant,
        })
    }
}

/// What the engine reads for a call: its tenant set's reads with the guard's, when it has one.
fn effective_reads(tenant: &Reads, guard: Option<&Guard>) -> Reads {
    match guard {
        Some(g) => tenant.union(&g.reads),
        None => tenant.clone(),
    }
}

/// A validated policy set and what the engine derives from it.
struct LoadedPolicies {
    policies: PolicySet,
    obligations: Obligations,
    warnings: Vec<String>,
    /// What the policies may read.
    reads: Reads,
}

/// What a policy set may read, which decides what the server computes for a call. The engine
/// takes the union of its tenant set's and its platform guard's ([`Reads::union`]), so a guard
/// that reads `context.usage` makes the server keep usage as a tenant policy would: a figure
/// the guard reads is never left at zero.
#[derive(Debug, Clone, Default)]
pub(crate) struct Reads {
    /// Some policy may read `context.usage` ([`policies_read_usage`]).
    usage: bool,
    /// The window kinds some policy may read ([`policies_read_user_window`]), shortest first.
    user_window: Vec<attenuo_core::WindowKind>,
    /// Some policy may read `context.session_id`, the one optional context member (the list
    /// screen evaluates both its presence and its absence then).
    session_id: bool,
    /// Some policy may read `context.args_contain_untrusted`, `context.untrusted_args` or
    /// `context.untrusted_outbound` ([`PolicyEngine::reads_arg_taint`]).
    arg_taint: bool,
    /// The argument names the policies read (`context.input`, `context.untrusted_args`).
    arg_names: arg_names::PolicyArgNames,
    /// What each policy costs by the size of what it reads ([`policy_cost`]).
    costs: policy_cost::PolicyCosts,
}

impl Reads {
    /// What `policies` may read. `approval_ids` are the ones that ask for an approval, which the
    /// engine may leave out in a second evaluation ([`Obligations`]).
    fn of(policies: &PolicySet, approval_ids: &BTreeSet<String>) -> Result<Self, PolicyError> {
        let costs = policy_cost::PolicyCosts::of(policies, approval_ids);
        // A set that cannot be rendered as JSON is refused rather than decided without what it
        // reads.
        let policies = policies.clone().to_json().map_err(|e| {
            PolicyError::Parse(format!(
                "cannot read which argument names the policies use: {e}"
            ))
        })?;
        let read = |name| usage::reads_attr(&policies, name);
        Ok(Self {
            costs,
            arg_names: arg_names::PolicyArgNames::of(&policies),
            usage: read("usage"),
            user_window: usage::user_window(&policies),
            session_id: read("session_id"),
            arg_taint: read("args_contain_untrusted")
                || read("untrusted_args")
                || read("untrusted_outbound"),
        })
    }

    /// What either may read.
    fn union(&self, other: &Self) -> Self {
        let user_window = attenuo_core::WindowKind::ALL
            .into_iter()
            .filter(|k| self.user_window.contains(k) || other.user_window.contains(k))
            .collect();
        Self {
            usage: self.usage || other.usage,
            user_window,
            session_id: self.session_id || other.session_id,
            arg_taint: self.arg_taint || other.arg_taint,
            arg_names: self.arg_names.union(&other.arg_names),
            costs: self.costs.union(&other.costs),
        }
    }
}

/// The forbids annotated `@obligation("approval")`, and the policy set without them, used to
/// tell `approval_required` from `policy_deny`.
#[derive(Debug, Default)]
struct Obligations {
    approval_ids: BTreeSet<String>,
    /// `None` when no policy carries the annotation.
    without_approval: Option<PolicySet>,
}

/// Every `@obligation` annotation must be `"approval"` on a `forbid`. Returns the ids of the
/// policies (and templates) that carry it.
pub(crate) fn approval_obligations(
    policies: &PolicySet,
) -> Result<BTreeSet<String>, Vec<(String, String)>> {
    let mut ids = BTreeSet::new();
    let mut errors = Vec::new();
    let all = policies
        .policies()
        .map(|p| {
            (
                p.id().to_string(),
                p.effect(),
                p.annotation(OBLIGATION_ANNOTATION),
            )
        })
        .chain(policies.templates().map(|t| {
            (
                t.id().to_string(),
                t.effect(),
                t.annotation(OBLIGATION_ANNOTATION),
            )
        }));
    for (id, effect, value) in all {
        let Some(value) = value else { continue };
        if value != OBLIGATION_APPROVAL {
            errors.push((
                id,
                format!(
                    "unknown obligation `@obligation(\"{value}\")`: the only obligation is \
                     \"{OBLIGATION_APPROVAL}\""
                ),
            ));
        } else if effect != Effect::Forbid {
            errors.push((
                id,
                "`@obligation(\"approval\")` on a permit has no effect: put it on the forbid \
                 that should ask for approval"
                    .to_string(),
            ));
        } else {
            ids.insert(id);
        }
    }
    if errors.is_empty() {
        Ok(ids)
    } else {
        Err(errors)
    }
}

/// Parse, re-id (from `@id` annotations) and validate a policy set. With `reserved`, an id
/// only the platform guard may use ([`is_platform_id`]) is refused, on a policy or a template.
/// A set above `bound` is refused before it is validated.
fn load_policies(
    text: &str,
    schema: &Schema,
    reserved: bool,
    bound: Option<&Bound>,
) -> Result<LoadedPolicies, PolicyError> {
    nesting::on_a_large_stack(|| load_on_this_stack(text, schema, reserved, bound))
}

fn load_on_this_stack(
    text: &str,
    schema: &Schema,
    reserved: bool,
    bound: Option<&Bound>,
) -> Result<LoadedPolicies, PolicyError> {
    let cut = |e| match e {
        PolicyError::Parse(said) => PolicyError::Parse(check_count::message(&said, bound)),
        e => e,
    };
    let parsed = nesting::parse_for_load(text).map_err(cut)?;
    let policies = apply_id_annotations(&parsed).map_err(cut)?;
    if reserved {
        refuse_platform_ids(&policies, bound)?;
    }
    let results =
        check_count::validate(&policies, schema, bound).map_err(PolicyError::Validation)?;
    if let Some(mistakes) = check_count::mistakes(&results, bound) {
        return Err(PolicyError::Validation(mistakes));
    }
    let warnings = check_count::warnings(&results, bound);
    let approval_ids = approval_obligations(&policies).map_err(|errs| {
        let errs = errs.into_iter().map(|(id, msg)| format!("[{id}] {msg}"));
        PolicyError::Obligation(check_count::joined(errs, bound))
    })?;
    let without_approval = if approval_ids.is_empty() {
        None
    } else {
        let mut set = PolicySet::new();
        for p in policies.policies() {
            if !approval_ids.contains(&p.id().to_string()) {
                set.add(p.clone())
                    .map_err(|e| PolicyError::Parse(format!("policy set: {e}")))?;
            }
        }
        Some(set)
    };
    Ok(LoadedPolicies {
        reads: Reads::of(&policies, &approval_ids)?,
        policies,
        obligations: Obligations {
            approval_ids,
            without_approval,
        },
        warnings,
    })
}

/// Refuse every policy, template or template link of `policies` whose id a tenant's set may
/// not use with tenancy on ([`tenant_policy_id_problem`]): one only the platform guard may use,
/// so that a tenant can neither name nor shadow a guard policy, nor pass one of its own for one
/// in a record, and one that is not printable ASCII or has a space at either end, so that no
/// look-alike passes the prefix check.
fn refuse_platform_ids(policies: &PolicySet, bound: Option<&Bound>) -> Result<(), PolicyError> {
    let problems = tenant_id_problems(policies);
    if problems.is_empty() {
        return Ok(());
    }
    let problems = problems.into_iter().map(|(_, why)| why);
    Err(PolicyError::Parse(check_count::joined(problems, bound)))
}

/// Each id of `policies` (policies, templates, links) a tenant's set may not use with tenancy
/// on, with why ([`tenant_policy_id_problem`]), sorted by id.
pub(crate) fn tenant_id_problems(policies: &PolicySet) -> Vec<(String, String)> {
    let mut bad: Vec<(String, String)> = policies
        .policies()
        // The raw id, never `to_string()`: Cedar's `Display` of an id escapes what is not
        // printable (a zero-width space prints as `\u{200b}`), which would hide the very
        // characters this check is for.
        .map(|p| AsRef::<str>::as_ref(p.id()).to_owned())
        .chain(
            policies
                .templates()
                .map(|t| AsRef::<str>::as_ref(t.id()).to_owned()),
        )
        .filter_map(|id| tenant_policy_id_problem(&id).map(|why| (id, why)))
        .collect();
    bad.sort();
    bad.dedup();
    bad
}

/// Cedar names policies `policy0`, `policy1`, ... when parsing a set. Rename each one that
/// carries an `@id("...")` annotation so reports and audit records use stable names.
fn apply_id_annotations(parsed: &PolicySet) -> Result<PolicySet, PolicyError> {
    let mut out = PolicySet::new();
    let mut add_policy = |p: Policy| {
        out.add(p)
            .map_err(|e| PolicyError::Parse(format!("duplicate or invalid policy id: {e}")))
    };
    for p in parsed.policies() {
        match p.annotation("id") {
            Some(id) => add_policy(p.new_id(PolicyId::new(id)))?,
            None => add_policy(p.clone())?,
        }
    }
    let mut add_template = |t: Template| {
        out.add_template(t)
            .map_err(|e| PolicyError::Parse(format!("duplicate or invalid template id: {e}")))
    };
    for t in parsed.templates() {
        match t.annotation("id") {
            Some(id) => add_template(t.new_id(PolicyId::new(id)))?,
            None => add_template(t.clone())?,
        }
    }
    Ok(out)
}

/// A Cedar request ready to evaluate, with its entity store.
struct Prepared {
    request: Request,
    parts: std::sync::Arc<request::RequestParts>,
}

/// Hooks for `benches/policy_stage.rs`: the two halves of the Cedar stage, timed apart, and the
/// cost of the policies, for the tests that pin it.
/// Not a stable API.
#[doc(hidden)]
pub mod bench_support {
    use super::*;

    /// A prepared Cedar request (opaque).
    pub struct PreparedRequest(Prepared);

    /// Translate `(chain, call)` into a Cedar request and entity store, as
    /// [`PolicyEngine::authorize`] does after the capability and catalog stages.
    pub fn prepare(
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> PreparedRequest {
        let attrs = engine.catalog.get(&call.server, &call.tool);
        PreparedRequest(
            engine
                .prepare(chain, call, &attrs, &CallLabels::default(), now)
                .expect("request translates"),
        )
    }

    /// What the policies cost on `call`, in units of [`MAX_POLICY_COST`].
    pub fn policy_cost(engine: &PolicyEngine, chain: &DelegationChain, call: &ToolCall) -> u64 {
        let attrs = engine.catalog.get(&call.server, &call.tool);
        let parts = engine
            .request_cache
            .get_or_build(chain, call, &attrs, engine.legacy_bare_actions)
            .expect("chain translates");
        engine.cost_of(&parts, call, &CallLabels::default())
    }

    /// Evaluate a prepared request.
    pub fn evaluate(engine: &PolicyEngine, prepared: &PreparedRequest) -> Outcome {
        engine.evaluate_prepared(&prepared.0)
    }

    /// Empty the engine's request cache, so the next call translates the chain again.
    pub fn clear_request_cache(engine: &PolicyEngine) {
        engine.request_cache.clear();
    }

    /// The list screen's partial requests for `tools` (unknown `session_id` shape), built as
    /// [`PolicyEngine::screen_tool`] builds them (opaque).
    pub struct PreparedScreen(Vec<(cedar_policy::Request, cedar_policy::Entities)>);

    /// Build the list screen's partial requests for every catalog tool in `tools`.
    pub fn screen_prepare(
        engine: &PolicyEngine,
        chain: &DelegationChain,
        server: &str,
        tools: &[String],
    ) -> PreparedScreen {
        let base = request::ScreenBase::build(chain, server).expect("chain translates");
        PreparedScreen(
            tools
                .iter()
                .map(|t| {
                    let attrs = engine.effective_attrs(server, t).expect("catalog tool");
                    base.partial_request(
                        t,
                        &attrs,
                        engine.legacy_bare_actions,
                        true,
                        &engine.tenant,
                    )
                    .expect("request translates")
                })
                .collect(),
        )
    }

    /// What one evaluation of the list screen costs for `tool`, in units of
    /// [`MAX_POLICY_COST`].
    pub fn screen_cost(
        engine: &PolicyEngine,
        chain: &DelegationChain,
        server: &str,
        tool: &str,
    ) -> u64 {
        let base = request::ScreenBase::build(chain, server).expect("chain translates");
        base.cost(
            &engine.reads.costs,
            tool,
            engine.legacy_bare_actions,
            &engine.tenant,
        )
    }

    /// Partially evaluate prepared screen requests as the list screen does (the platform
    /// guard, then the policy set without approval forbids); returns how many are a definite
    /// deny.
    pub fn screen_evaluate(engine: &PolicyEngine, prepared: &PreparedScreen) -> usize {
        prepared
            .0
            .iter()
            .filter(|(r, e)| engine.screen_denied(r, e))
            .count()
    }
}

/// The policy decision point. Build once per policy version and share behind an
/// `Arc`/`RwLock` if you need hot reload across threads.
///
/// The schema and policy set are parsed and validated once, at build or reload, never per
/// call. Translating a chain into Cedar entities and context records (Cedar parsing their
/// JSON) was about 90 percent of a decision, so the engine keeps the parts that depend only
/// on the chain and the tool (entity store, principal, action, resource, and the
/// `originating_user` and `chain` context records) in a bounded cache of 4,096 entries,
/// matched on every input they were built from. A call then builds only `context.input`,
/// `context.session_id` and `context.now_unix`. [`reload_policies_str`](Self::reload_policies_str)
/// empties the cache; a catalog change means a new engine, so a new cache.
#[derive(Debug)]
pub struct PolicyEngine {
    schema: Schema,
    schema_text: String,
    policies: PolicySet,
    obligations: Obligations,
    catalog: ToolCatalog,
    user_attrs: BTreeMap<String, ArgType>,
    unknown_tools: UnknownTools,
    legacy_bare_actions: bool,
    annotation_import: AnnotationImport,
    /// Narrowing imported from MCP tool annotations, per catalog tool (sticky; bounded by the
    /// catalog). Empty unless `annotation_import` is `Narrowing`. Shared with the engines
    /// [`with_policies_reloaded`](PolicyEngine::with_policies_reloaded) builds from this one (the
    /// catalog is the same), so a narrowing imported into either is never lost by a reload.
    narrowed: Arc<RwLock<HashMap<(String, String), Narrowing>>>,
    authorizer: Authorizer,
    validation_warnings: Vec<String>,
    request_cache: request::RequestCache,
    /// Bumped by every successful policy reload ([`PolicyEngine::policy_generation`]).
    generation: u64,
    /// The list screen's verdicts ([`PolicyEngine::screen_tools`]).
    screen_memo: screen::ScreenMemo,
    /// `context.attenuo_tenant` of every request ([`PolicyEngineBuilder::with_tenant`]).
    tenant: String,
    /// The platform guard, evaluated apart from `policies` and before it (ADR-0039 section
    /// 5, [`Guard`]); `None` without one.
    guard: Option<Arc<Guard>>,
    /// A policy id only the guard may use is refused in `policies`
    /// ([`PolicyEngineBuilder::with_platform_ids_reserved`]); kept by a reload.
    platform_ids_reserved: bool,
    /// The bound on the checks of a policy set or a guard
    /// ([`PolicyEngineBuilder::with_max_policy_checks`]); kept by a reload.
    check_bound: Option<Arc<Bound>>,
    /// What the loaded policies and the guard may read (usage, windows, `session_id`,
    /// argument taint, argument names); recomputed on reload and when the guard changes.
    reads: Reads,
    /// What the loaded policies alone may read, so a new guard is joined to them.
    tenant_reads: Reads,
    /// The validation warnings of the loaded policies, then the catalog's, without the
    /// guard's.
    tenant_warnings: Vec<String>,
    /// The catalog declares `amount` or `destination` for some tool.
    catalog_names_usage: bool,
    track_usage: TrackUsage,
}

impl PolicyEngine {
    /// Decide whether `call` may proceed for the agent at the end of `chain`, at time `now`.
    ///
    /// The chain is assumed to have been verified and `validate_at`-ed already; this method
    /// does not check signatures or expiry. The run is evaluated as untainted; the server's
    /// pipeline uses [`authorize_labelled`](Self::authorize_labelled) with the run's labels.
    pub fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> Outcome {
        self.authorize_labelled(chain, call, &CallLabels::default(), now)
    }

    /// [`authorize`](Self::authorize) with the output labels of the call's delegation run
    /// (`context.session`, ADR-0009).
    pub fn authorize_labelled(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        labels: &CallLabels,
        now: OffsetDateTime,
    ) -> Outcome {
        // Stage 0: names. A name outside the rules could not have come from a well-behaved
        // client, and `/` in a server name would make the action and resource ids ambiguous.
        if let Err(e) = call.check_names() {
            return Outcome::deny(REASON_INVALID_NAME, vec![e.to_string()]);
        }

        // Stage 0a: the length of the names in the arguments. The stages below read them again
        // and again, and put them in messages.
        if let Err(e) = check_argument_names(&call.arguments) {
            return Outcome::deny(REASON_ARGUMENT_NAME_TOO_LONG, vec![e]);
        }

        // Stage 0b: control characters. Every stage below compares values as they are, and a
        // value with a control character is another value to them than to a reader that stops
        // at it or shows it as a command.
        if let Err(e) = control_chars::check(
            &call.arguments,
            self.catalog.entry(&call.server, &call.tool),
        ) {
            return Outcome::deny(REASON_ARGUMENT_CONTROL_CHARACTER, vec![e]);
        }

        // Stage 0c: argument names (SR-133). Every stage below reads arguments by exact name,
        // and an upstream that ignores case would read `Path` as the `path` they saw absent.
        if let Err(e) = arg_names::check(
            call,
            chain,
            self.catalog.entry(&call.server, &call.tool),
            &self.reads.arg_names,
        ) {
            return Outcome::deny(REASON_ARGUMENT_CASE_MISMATCH, vec![e]);
        }

        // Stage 1: capabilities.
        let Some(caps) = chain.effective_capabilities() else {
            return Outcome::deny(
                REASON_CAPABILITY_DENIED,
                vec!["delegation chain has no hops".to_string()],
            );
        };
        if !caps.permits(call) {
            let have: Vec<String> = caps.iter().map(|c| c.display()).collect();
            // For each capability whose patterns match, the first constraint the call fails,
            // naming the argument and the bound or value the capability allows (already in the
            // list above), never the argument's value.
            let why: Vec<String> = caps
                .iter()
                .filter_map(|c| {
                    c.explain_denial(call)
                        .map(|w| format!("{}:{}: {w}", c.server, c.tool))
                })
                .collect();
            let mut detail = format!(
                "call {}:{} is not permitted by the effective capabilities [{}]",
                call.server,
                call.tool,
                have.join(", ")
            );
            if !why.is_empty() {
                detail.push_str(&format!("; {}", why.join("; ")));
            }
            return Outcome::deny(REASON_CAPABILITY_DENIED, vec![detail]);
        }

        // Stage 1a: run limits (ADR-0010). The server read the counters; a limit the call
        // would exceed, an argument a limit cannot count, or unreadable counters deny here,
        // before the catalog and Cedar, so no policy or approval can pass the call.
        if let Some(r) = &labels.budget.refusal {
            return Outcome::deny(&r.reason, vec![r.detail.clone()]);
        }

        // Stage 1b: the catalog. An unclassified tool would otherwise get default attributes,
        // so every `forbid ... when { resource.sensitive }` would fail open for it.
        let attrs = if self.catalog.contains(&call.server, &call.tool) {
            self.catalog.get(&call.server, &call.tool)
        } else {
            match self.unknown_tools {
                UnknownTools::Deny => {
                    return Outcome::deny(
                        REASON_TOOL_NOT_IN_CATALOG,
                        vec![format!(
                            "tool {}:{} is not in the tool catalog",
                            call.server, call.tool
                        )],
                    )
                }
                UnknownTools::Sensitive => ToolAttrs::new().sensitive(true),
                UnknownTools::Allow => ToolAttrs::default(),
            }
        };
        let attrs = self.narrow(&call.server, &call.tool, attrs);

        // Stage 1c: declared attribute types. Evaluation is schema-free, and Cedar's `!=`
        // across types is `true` without an error, so a value of the wrong type (a list where
        // a string is declared) would make `attributes.status != "suspended"` permit.
        if let Err(e) = request::check_user_attributes(&chain.originating_user, &self.user_attrs) {
            return Outcome::deny(REASON_ATTRIBUTE_TYPE_MISMATCH, vec![e]);
        }

        // Stage 1d: declared argument types, for the same reason. A number where the catalog
        // declares a string would otherwise make `like` raise a type error (`policy_error`),
        // or pass unread to the upstream when no policy tests it. A tool the catalog does not
        // know, or an argument it declares no type for, is not checked.
        if let Err(e) = request::check_tool_inputs(&call.arguments, &attrs.inputs) {
            return Outcome::deny(REASON_INPUT_TYPE_MISMATCH, vec![e]);
        }

        // Stage 2: Cedar.
        match self.prepare(chain, call, &attrs, labels, now) {
            Ok(prepared) => self.evaluate_prepared(&prepared),
            Err(denied) => denied,
        }
    }

    /// Stage 2, first half: the Cedar request and entity store for `call`, or the deny when the
    /// policies would cost more than [`MAX_POLICY_COST`] on it or it cannot be translated. The
    /// parts that depend only on the chain and tool come from the request cache.
    fn prepare(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        attrs: &ToolAttrs,
        labels: &CallLabels,
        now: OffsetDateTime,
    ) -> Result<Prepared, Outcome> {
        let not_translated =
            |e: request::TranslationError| Outcome::deny(REASON_POLICY_ERROR, vec![e.to_string()]);
        let parts = self
            .request_cache
            .get_or_build(chain, call, attrs, self.legacy_bare_actions)
            .map_err(not_translated)?;
        // Before the arguments are translated: what the policies cost on a call of this size.
        let cost = self.cost_of(&parts, call, labels);
        if cost > MAX_POLICY_COST {
            // The figure and the bound, never what the call holds.
            return Err(Outcome::deny(
                REASON_POLICY_COST_EXCEEDED,
                vec![format!(
                    "the policies would cost {cost} units on a call of this size, more than \
                     {MAX_POLICY_COST}"
                )],
            ));
        }
        let request = parts
            .request(call, attrs, labels, now, &self.tenant)
            .map_err(not_translated)?;
        Ok(Prepared { request, parts })
    }

    /// What the policies and the guard cost on `call`, whose request has these parts, in units
    /// of [`MAX_POLICY_COST`].
    fn cost_of(&self, parts: &request::RequestParts, call: &ToolCall, labels: &CallLabels) -> u64 {
        self.reads.costs.at(
            parts.action(),
            &parts.entities,
            &call.arguments,
            parts.size_beside_arguments(call, labels, &self.tenant),
        )
    }

    /// `attrs` with any narrowing imported from tool annotations applied.
    fn narrow(&self, server: &str, tool: &str, attrs: ToolAttrs) -> ToolAttrs {
        if self.annotation_import == AnnotationImport::Never {
            return attrs;
        }
        // A poisoned lock cannot be trusted to hold every narrowing: treat the tool as
        // neither read-only nor non-destructive (the most restricted reading).
        let narrowing = match self.narrowed.read() {
            Ok(map) => map
                .get(&(server.to_string(), tool.to_string()))
                .copied()
                .unwrap_or_default(),
            Err(_) => Narrowing {
                not_readonly: true,
                destructive: true,
            },
        };
        if narrowing.is_empty() {
            attrs
        } else {
            attrs.narrowed(&narrowing)
        }
    }

    /// Report the MCP annotations a server gave a tool in `tools/list` (`readOnlyHint`,
    /// `destructiveHint`). With [`AnnotationImport::Narrowing`] and a tool that is in the
    /// catalog, explicit hints that make the tool more restricted are kept for the life of
    /// the engine; nothing else changes anything (ADR-0009). Returns whether this narrowed
    /// the tool further.
    pub fn import_annotations(
        &self,
        server: &str,
        tool: &str,
        read_only_hint: Option<bool>,
        destructive_hint: Option<bool>,
    ) -> bool {
        if self.annotation_import == AnnotationImport::Never || !self.catalog.contains(server, tool)
        {
            return false;
        }
        let asked = Narrowing::from_hints(read_only_hint, destructive_hint);
        if asked.is_empty() {
            return false;
        }
        let Ok(mut map) = self.narrowed.write() else {
            return false;
        };
        let entry = map
            .entry((server.to_string(), tool.to_string()))
            .or_default();
        let merged = entry.union(asked);
        let changed = merged != *entry;
        *entry = merged;
        changed
    }

    /// The attributes a call to `(server, tool)` is evaluated with: the catalog entry with any
    /// imported narrowing, or what [`UnknownTools`] gives a tool missing from the catalog
    /// (`None` under [`UnknownTools::Deny`]).
    pub fn effective_attrs(&self, server: &str, tool: &str) -> Option<ToolAttrs> {
        let attrs = if self.catalog.contains(server, tool) {
            self.catalog.get(server, tool)
        } else {
            match self.unknown_tools {
                UnknownTools::Deny => return None,
                UnknownTools::Sensitive => ToolAttrs::new().sensitive(true),
                UnknownTools::Allow => ToolAttrs::default(),
            }
        };
        Some(self.narrow(server, tool, attrs))
    }

    /// The policy, the platform guard's among them, whose cost grows fastest with the size of an
    /// argument. `None` when no policy costs more on a larger argument.
    pub fn heaviest_policy(&self) -> Option<HeaviestPolicy> {
        self.reads.costs.heaviest()
    }

    /// What to tell the operator when the policies, the platform guard's among them, cost much of
    /// [`MAX_POLICY_COST`] on every call, whatever its arguments.
    pub fn policy_cost_warning(&self) -> Option<String> {
        self.reads.costs.warning()
    }

    /// How annotations are imported ([`PolicyEngineBuilder::with_annotation_import`]).
    pub fn annotation_import(&self) -> AnnotationImport {
        self.annotation_import
    }

    /// Stage 2, second half: evaluate a prepared request against the platform guard, then,
    /// when no guard forbid applies and the guard raised no error, against the policy set.
    fn evaluate_prepared(&self, prepared: &Prepared) -> Outcome {
        // The guard first, apart from the policy set (ADR-0039 section 5): a forbid of it
        // denies whatever the set says, and so does an error in it.
        if let Some(denied) = self.guard_denies(prepared) {
            return denied;
        }
        let response = self.authorizer.is_authorized(
            &prepared.request,
            &self.policies,
            &prepared.parts.entities,
        );
        let diagnostics = response.diagnostics();
        // Cedar hands both back from hash sets, so two identical calls could list the same
        // policies in a different order; sorted, the outcome is the same text every time.
        let mut errors: Vec<String> = diagnostics.errors().map(|e| e.to_string()).collect();
        let mut policy_ids: Vec<String> = diagnostics.reason().map(|id| id.to_string()).collect();
        errors.sort_unstable();
        policy_ids.sort_unstable();
        if !errors.is_empty() {
            // Fail closed: a policy that errored was skipped by Cedar, and a skipped forbid
            // is a silent grant. Do not trust the decision.
            return Outcome {
                decision: Decision::Deny,
                reason: REASON_POLICY_ERROR.to_string(),
                policy_ids,
                diagnostics: errors,
                policy_source: None,
            };
        }
        match response.decision() {
            CedarDecision::Allow => Outcome {
                decision: Decision::Allow,
                reason: REASON_POLICY_ALLOW.to_string(),
                policy_ids,
                diagnostics: Vec::new(),
                policy_source: None,
            },
            CedarDecision::Deny => self.deny_or_ask(prepared, policy_ids),
        }
    }

    /// The platform guard's verdict on a prepared request, evaluated alone (never merged into
    /// the policy set): `Some` deny when a guard forbid applies (`policy_deny`, the guard's ids)
    /// or a guard policy raised an evaluation error (`policy_error`: Cedar skips a policy that
    /// errors, and a skipped forbid is a silent grant); `None` when there is no guard or it lets
    /// the call go on to the policy set.
    fn guard_denies(&self, prepared: &Prepared) -> Option<Outcome> {
        let guard = self.guard.as_deref()?;
        let response = self.authorizer.is_authorized(
            &prepared.request,
            &guard.policies,
            &prepared.parts.entities,
        );
        let diagnostics = response.diagnostics();
        let mut errors: Vec<String> = diagnostics.errors().map(|e| e.to_string()).collect();
        let mut policy_ids: Vec<String> = diagnostics.reason().map(|id| id.to_string()).collect();
        errors.sort_unstable();
        policy_ids.sort_unstable();
        if !errors.is_empty() {
            return Some(Outcome {
                decision: Decision::Deny,
                reason: REASON_POLICY_ERROR.to_string(),
                policy_ids,
                diagnostics: errors,
                policy_source: Some(POLICY_SOURCE_PLATFORM.to_owned()),
            });
        }
        // The guard holds forbids only, so every policy that applied is a forbid that denies.
        if !policy_ids.is_empty() {
            return Some(Outcome {
                decision: Decision::Deny,
                reason: REASON_POLICY_DENY.to_string(),
                policy_ids,
                diagnostics: Vec::new(),
                policy_source: Some(POLICY_SOURCE_PLATFORM.to_owned()),
            });
        }
        None
    }

    /// A Cedar deny: `approval_required` when every forbid that applied carries
    /// `@obligation("approval")` and the call would be allowed without them, else
    /// `policy_deny`.
    fn deny_or_ask(&self, prepared: &Prepared, policy_ids: Vec<String>) -> Outcome {
        let deny = |policy_ids| Outcome {
            decision: Decision::Deny,
            reason: REASON_POLICY_DENY.to_string(),
            policy_ids,
            diagnostics: Vec::new(),
            policy_source: None,
        };
        let Some(relaxed) = &self.obligations.without_approval else {
            return deny(policy_ids);
        };
        let only_approval = !policy_ids.is_empty()
            && policy_ids
                .iter()
                .all(|id| self.obligations.approval_ids.contains(id));
        if !only_approval {
            return deny(policy_ids);
        }
        // Would a permit allow the call once the approval forbids are lifted? If not, an
        // approval could not help, and the answer is a plain deny.
        let response =
            self.authorizer
                .is_authorized(&prepared.request, relaxed, &prepared.parts.entities);
        let errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(|e| e.to_string())
            .collect();
        if !errors.is_empty() {
            return Outcome {
                decision: Decision::Deny,
                reason: REASON_POLICY_ERROR.to_string(),
                policy_ids,
                diagnostics: errors,
                policy_source: None,
            };
        }
        match response.decision() {
            CedarDecision::Allow => Outcome {
                decision: Decision::Deny,
                reason: REASON_APPROVAL_REQUIRED.to_string(),
                policy_ids,
                diagnostics: Vec::new(),
                policy_source: None,
            },
            CedarDecision::Deny => deny(policy_ids),
        }
    }

    /// Serve an AuthZEN evaluation request. The chain is taken from
    /// `subject.properties.chain`; see [`authzen`].
    ///
    /// # Errors
    ///
    /// [`PolicyError::Parse`] when the request cannot be turned back into a chain and a call (see
    /// [`authzen::to_chain_and_call`]). A request that translates always gets a response, with
    /// `decision: false` for a deny.
    pub fn evaluate(
        &self,
        req: &authzen::EvaluationRequest,
        now: OffsetDateTime,
    ) -> Result<authzen::EvaluationResponse, PolicyError> {
        let (chain, call) = authzen::to_chain_and_call(req)?;
        Ok(authzen::from_outcome(&self.authorize(&chain, &call, now)))
    }

    /// Replace the policy set. The new policies are parsed and validated against the engine's
    /// schema first; on error the previous policies stay in force. Same as replacing the
    /// engine with [`with_policies_reloaded`](Self::with_policies_reloaded).
    ///
    /// # Errors
    ///
    /// As for the policies in [`PolicyEngineBuilder::build`]: [`PolicyError::Parse`],
    /// [`PolicyError::Validation`] or [`PolicyError::Obligation`]. The engine is unchanged.
    pub fn reload_policies_str(&mut self, policies: &str) -> Result<(), PolicyError> {
        *self = self.with_policies_reloaded(policies)?;
        Ok(())
    }

    /// A new engine with `policies` in place of this one's policy set, and everything else
    /// (schema, catalog, settings, imported annotation narrowing) as here. It only reads
    /// `self`, so a server compiles a reload without holding any lock and then swaps the new
    /// engine in whole: a decision sees either the old engine or the new one, never a mix.
    /// The new engine starts with empty caches and the next
    /// [`policy_generation`](Self::policy_generation). The narrowing imported from tool
    /// annotations is shared, not copied: an import into either engine holds for both.
    ///
    /// # Errors
    ///
    /// As for the policies in [`PolicyEngineBuilder::build`]: [`PolicyError::Parse`],
    /// [`PolicyError::Validation`] or [`PolicyError::Obligation`].
    pub fn with_policies_reloaded(&self, policies: &str) -> Result<PolicyEngine, PolicyError> {
        let loaded = load_policies(
            policies,
            &self.schema,
            self.platform_ids_reserved,
            self.check_bound.as_deref(),
        )?;
        let mut tenant_warnings = loaded.warnings;
        tenant_warnings.extend(self.catalog.warnings());
        // The guard is kept as it is: the schema is the same, so it still validates.
        let guard_warnings = match &self.guard {
            Some(g) => g.validate(&self.schema, self.check_bound.as_deref())?,
            None => Vec::new(),
        };
        Ok(self.recomposed(
            loaded.policies,
            loaded.obligations,
            loaded.reads,
            tenant_warnings,
            self.guard.clone(),
            guard_warnings,
        ))
    }

    /// A new engine with `guard` in place of this one's platform guard (`None`: no guard), and
    /// everything else as here, the policy set included: the guard is held apart from it, never
    /// merged in. The guard is validated against the engine's schema first, and the policy set
    /// is checked for an id only the guard may use (an engine with a guard reserves them, and
    /// keeps them reserved at every reload). Like
    /// [`with_policies_reloaded`](Self::with_policies_reloaded), it only reads `self`, so a
    /// server compiles it with no lock held and swaps it in whole.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Validation`] when the guard does not validate against the schema;
    /// [`PolicyError::Parse`] when the policy set holds an id only the guard may use.
    pub fn with_guard(&self, guard: Option<Arc<Guard>>) -> Result<PolicyEngine, PolicyError> {
        let guard_warnings = match &guard {
            Some(g) => {
                refuse_platform_ids(&self.policies, self.check_bound.as_deref())?;
                g.validate(&self.schema, self.check_bound.as_deref())?
            }
            None => Vec::new(),
        };
        let mut engine = self.recomposed(
            self.policies.clone(),
            Obligations {
                approval_ids: self.obligations.approval_ids.clone(),
                without_approval: self.obligations.without_approval.clone(),
            },
            self.tenant_reads.clone(),
            self.tenant_warnings.clone(),
            guard.clone(),
            guard_warnings,
        );
        engine.platform_ids_reserved |= guard.is_some();
        Ok(engine)
    }

    /// Whether `guard` validates against this engine's schema and may be put with its policy
    /// set ([`with_guard`](Self::with_guard)), without building an engine.
    ///
    /// # Errors
    ///
    /// As [`with_guard`](Self::with_guard).
    pub fn check_guard(&self, guard: &Guard) -> Result<(), PolicyError> {
        refuse_platform_ids(&self.policies, self.check_bound.as_deref())?;
        guard
            .validate(&self.schema, self.check_bound.as_deref())
            .map(drop)
    }

    /// The engine with these parts, and the rest as here: new caches, the next generation.
    fn recomposed(
        &self,
        policies: PolicySet,
        obligations: Obligations,
        tenant_reads: Reads,
        tenant_warnings: Vec<String>,
        guard: Option<Arc<Guard>>,
        guard_warnings: Vec<String>,
    ) -> PolicyEngine {
        PolicyEngine {
            schema: self.schema.clone(),
            schema_text: self.schema_text.clone(),
            policies,
            obligations,
            catalog: self.catalog.clone(),
            user_attrs: self.user_attrs.clone(),
            unknown_tools: self.unknown_tools,
            legacy_bare_actions: self.legacy_bare_actions,
            annotation_import: self.annotation_import,
            narrowed: Arc::clone(&self.narrowed),
            authorizer: Authorizer::new(),
            validation_warnings: [tenant_warnings.clone(), guard_warnings].concat(),
            // The cached request parts do not depend on the policies, but a reload is the
            // operator's "start from scratch", so it starts with an empty cache too.
            request_cache: request::RequestCache::new(request::REQUEST_CACHE_CAPACITY),
            // A new policy set or guard may hide or show other tools.
            generation: self.generation + 1,
            screen_memo: screen::ScreenMemo::default(),
            tenant: self.tenant.clone(),
            reads: effective_reads(&tenant_reads, guard.as_deref()),
            tenant_reads,
            tenant_warnings,
            guard,
            platform_ids_reserved: self.platform_ids_reserved,
            check_bound: self.check_bound.clone(),
            catalog_names_usage: self.catalog_names_usage,
            track_usage: self.track_usage,
        }
    }

    /// The platform guard put with this engine, `None` without one.
    pub fn guard(&self) -> Option<&Arc<Guard>> {
        self.guard.as_ref()
    }

    /// Whether a policy id only the platform guard may use is refused in this engine's policy
    /// set ([`PolicyEngineBuilder::with_platform_ids_reserved`]).
    pub fn platform_ids_reserved(&self) -> bool {
        self.platform_ids_reserved
    }

    /// The most checks a policy set of this engine may take
    /// ([`PolicyEngineBuilder::with_max_policy_checks`]).
    pub fn max_policy_checks(&self) -> Option<u64> {
        self.check_bound.as_deref().map(Bound::max)
    }

    /// Ids of the loaded policies (static policies and templates), sorted.
    pub fn policy_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .policies
            .policies()
            .map(|p| p.id().to_string())
            .chain(self.policies.templates().map(|t| t.id().to_string()))
            .collect();
        ids.sort();
        ids
    }

    /// Each loaded policy (static policies and templates) with its Cedar text, sorted by id.
    ///
    /// The admin console shows what is in force, which may differ from the file on disk after
    /// an edit that was not reloaded. The text is Cedar's rendering of the parsed policy: the
    /// source text where Cedar kept it, so comments between policies are not included.
    pub fn policy_texts(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .policies
            .policies()
            .map(|p| (p.id().to_string(), p.to_string()))
            .chain(
                self.policies
                    .templates()
                    .map(|t| (t.id().to_string(), t.to_string())),
            )
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Validation warnings from the last successful load (for example "policy is impossible"),
    /// then the catalog's ([`ToolCatalog::warnings`]).
    pub fn validation_warnings(&self) -> &[String] {
        &self.validation_warnings
    }

    /// The attenuo tenant this engine decides for (`context.attenuo_tenant`).
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The complete schema text the policies were validated against.
    pub fn schema_text(&self) -> &str {
        &self.schema_text
    }

    /// The tool catalog the engine was built with, without any narrowing from imported
    /// annotations.
    pub fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    /// How many `(chain, tool)` translations the request cache holds (at most 4,096).
    pub fn cached_requests(&self) -> usize {
        self.request_cache.len()
    }

    /// The policy for tools that are not in the catalog.
    pub fn unknown_tools(&self) -> UnknownTools {
        self.unknown_tools
    }

    /// Whether the server should keep run usage (`context.usage`, run-limits design section
    /// 3.5) for calls to destructive tools under this engine: some loaded policy may read
    /// `context.usage` ([`policies_read_usage`]), the catalog declares `amount` or
    /// `destination` for some tool, or `[policy] track_usage = true`. Decided at build and at
    /// every [`reload_policies_str`](Self::reload_policies_str), so a call pays nothing to find
    /// out. When `false`, keeping usage would cost a store write per allowed destructive call
    /// for figures no loaded policy can observe, so the server skips it and evaluates with
    /// zeros.
    pub fn tracks_usage(&self) -> bool {
        self.track_usage == TrackUsage::Always || self.reads.usage || self.catalog_names_usage
    }

    /// The per-user window kinds (run limits phase 3) the server keeps under this engine: those
    /// some loaded policy may read as `context.usage.user_window.<kind>`
    /// ([`policies_read_user_window`]), shortest first. Empty when none is read, and then
    /// nothing about windows is charged or read. Only kept for calls that keep run usage
    /// ([`tracks_usage`](Self::tracks_usage), which a read of `context.usage` implies).
    /// Decided at build and at every [`reload_policies_str`](Self::reload_policies_str).
    pub fn user_window_kinds(&self) -> &[attenuo_core::WindowKind] {
        &self.reads.user_window
    }

    /// Whether some loaded policy (or template) may read `context.args_contain_untrusted`,
    /// `context.untrusted_args` or `context.untrusted_outbound` (output labelling phase 2, and
    /// the read-side exfiltration design's option d), by the conservative walk of
    /// [`policies_read_usage`]: a whole-`context` use counts, and so does a set that cannot be
    /// rendered as JSON. Decided at build and at every
    /// [`reload_policies_str`](Self::reload_policies_str). The server matches the arguments of
    /// every call on a tainted run when this holds, and only those of destructive calls
    /// otherwise (for the decision record), so a policy set that never looks at argument taint
    /// pays nothing for the calls of reads.
    pub fn reads_arg_taint(&self) -> bool {
        self.reads.arg_taint
    }

    /// Whether some loaded policy carries `@obligation("approval")`, so that the server may
    /// ask for approvals (`approval_required`). Recomputed at every
    /// [`reload_policies_str`](Self::reload_policies_str).
    pub fn asks_for_approval(&self) -> bool {
        !self.obligations.approval_ids.is_empty()
    }

    /// Why [`tracks_usage`](Self::tracks_usage) is what it is, for the server's log: the
    /// reasons that hold (`"policy"`, `"catalog"`, `"config"`), empty when usage is not kept.
    pub fn usage_tracking_reasons(&self) -> Vec<&'static str> {
        [
            (self.reads.usage, "policy"),
            (self.catalog_names_usage, "catalog"),
            (self.track_usage == TrackUsage::Always, "config"),
        ]
        .into_iter()
        .filter_map(|(on, why)| on.then_some(why))
        .collect()
    }

    /// Whether the deprecated bare action ids are in use
    /// ([`PolicyEngineBuilder::with_legacy_bare_actions`]).
    pub fn legacy_bare_actions(&self) -> bool {
        self.legacy_bare_actions
    }
}
