//! The platform guard (ADR-0039 section 5): a Cedar policy set the platform owns that applies to
//! every tenant's calls and can only take away.
//!
//! **What it may hold.** Only `forbid` policies. A `permit` is refused at load (the guard can
//! only take away), so is a template (it could never apply, since nothing links it), and so is
//! every `@obligation` annotation, whatever its value: a guard forbid is always a hard deny,
//! never a request for approval.
//!
//! **Its policy ids.** Each policy is renamed `platform:<name>`, where `<name>` is its
//! `@id("...")` or, without one, the name Cedar gave it (`policy0`, ...). A decision the guard
//! denies lists those ids in [`crate::Outcome::policy_ids`], and so in the audit record and the
//! AuthZEN answer, so a tenant can see which platform rule denied its call. A tenant's own set
//! may not use the prefix (see [`is_platform_id`]), so a tenant can neither name nor shadow a
//! guard policy.
//!
//! **How it is evaluated.** Apart from the tenant's set, never merged into it
//! ([`crate::PolicyEngineBuilder::with_platform_guard`], [`crate::PolicyEngine::with_guard`]):
//! with the same Cedar request (principal, action, resource, context and entities) as the
//! tenant's set, before it. A forbid of the guard that applies denies the call with reason
//! `policy_deny` and the guard's ids, whatever the tenant's set says; an evaluation error in the
//! guard denies it with `policy_error` (fail closed: Cedar skips a policy that errors, and a
//! skipped forbid would be a silent grant). Only when no guard forbid applies and the guard
//! raised no error does the tenant's set decide, exactly as it would without a guard, so the
//! reasons, ids and diagnostics of every call the guard does not deny are unchanged.
//!
//! **Validation.** The guard is validated (Cedar strict mode) against each schema it is put
//! with, so a guard that names an attribute or entity type a tenant's schema lacks is found at
//! load, not as an evaluation error at every call.

use std::collections::BTreeSet;

use cedar_policy::{Effect, PolicyId, PolicySet, Schema};

use crate::check_count::{self, Bound};
use crate::{nesting, PolicyError, Reads, OBLIGATION_ANNOTATION};

/// The prefix of every policy id of the platform guard, in decisions and audit records.
pub const PLATFORM_POLICY_PREFIX: &str = "platform:";

/// The [`crate::Outcome::policy_source`] of a decision the platform guard made: set only when
/// a guard forbid applied or a guard policy raised an error, never from a policy id. A reader
/// tells a guard deny from a tenant's by this field, not by the ids' prefix.
pub const POLICY_SOURCE_PLATFORM: &str = "platform";

/// Whether `id` is a policy id only the platform guard may use: it starts with
/// [`PLATFORM_POLICY_PREFIX`], ignoring leading white space and the case of its letters, so a
/// tenant cannot write `Platform:x` or ` platform:x` to pass for a guard policy in a record
/// either.
pub fn is_platform_id(id: &str) -> bool {
    id.trim_start()
        .to_lowercase()
        .starts_with(PLATFORM_POLICY_PREFIX)
}

/// Why `id` may not name a policy or template of a tenant's set with tenancy on, `None` when
/// it may. Two rules, both only for an engine that reserves the guard's ids
/// ([`crate::PolicyEngineBuilder::with_platform_ids_reserved`]):
///
/// - it is not one only the guard may use ([`is_platform_id`]);
/// - it is printable ASCII (`U+0020` to `U+007E`) with no space at either end. So no control,
///   format or separator character (a zero-width space, a byte order mark), no letter of
///   another script that looks like a Latin one, and no full-width colon can make an id that
///   reads as `platform:...` in a record but is not refused by the prefix check. ASCII is
///   unchanged by Unicode normalization (NFKC) and its case folding is the ASCII one, so the
///   prefix check above sees every id as a reader does.
pub fn tenant_policy_id_problem(id: &str) -> Option<String> {
    if is_platform_id(id) {
        return Some(format!(
            "policy id `{id}` is reserved: an id that starts with `{PLATFORM_POLICY_PREFIX}` \
             names a policy of the platform guard, and a tenant's policies may not use it"
        ));
    }
    if !id.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Some(format!(
            "policy id `{}` is not printable ASCII: with tenancy on a tenant's policy ids are \
             printable ASCII (U+0020 to U+007E), so that none can pass for a platform guard \
             policy in a record",
            id.escape_default()
        ));
    }
    if id.starts_with(' ') || id.ends_with(' ') {
        return Some(format!(
            "policy id `{id}` starts or ends with a space: with tenancy on a tenant's policy \
             ids may not"
        ));
    }
    None
}

/// A parsed platform guard: `forbid` policies only, renamed with [`PLATFORM_POLICY_PREFIX`].
/// Put it with a tenant's engine through [`crate::PolicyEngineBuilder::with_platform_guard`] or
/// [`crate::PolicyEngine::with_guard`], which validate it against that engine's schema.
#[derive(Debug)]
pub struct Guard {
    pub(crate) policies: PolicySet,
    pub(crate) reads: Reads,
    /// The text it was parsed from.
    text: String,
}

impl Guard {
    /// Parse a guard from Cedar text. An empty text is a guard with no policy.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Parse`] when the text does not parse or two policies end up with the same
    /// id; [`PolicyError::Obligation`] when a policy carries `@obligation` (any value);
    /// [`PolicyError::Validation`] when it holds a `permit` or a template. Every message starts
    /// with `platform guard:`.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        nesting::on_a_large_stack(|| Self::parse_on_this_stack(text))
    }

    fn parse_on_this_stack(text: &str) -> Result<Self, PolicyError> {
        let parsed = nesting::parse(text).map_err(|e| {
            let said = check_count::short(&nesting::load_message(&e));
            PolicyError::Parse(format!("platform guard: {said}"))
        })?;
        let mut shape = Vec::new();
        let mut obligations = Vec::new();
        for t in parsed.templates() {
            shape.push(format!(
                "[{}] a template is refused: the guard holds static forbid policies only",
                t.annotation("id").unwrap_or(t.id().as_ref())
            ));
        }
        let mut policies = PolicySet::new();
        for p in parsed.policies() {
            let name = p.annotation("id").unwrap_or(p.id().as_ref()).to_owned();
            if p.effect() == Effect::Permit {
                shape.push(format!(
                    "[{name:.200}] a permit is refused: the guard can only take away (forbid)"
                ));
                continue;
            }
            if p.annotation(OBLIGATION_ANNOTATION).is_some() {
                obligations.push(format!(
                    "[{name:.200}] `@obligation` is refused: a guard forbid is always a hard deny"
                ));
                continue;
            }
            let id = PolicyId::new(format!("{PLATFORM_POLICY_PREFIX}{name}"));
            policies.add(p.new_id(id)).map_err(|e| {
                PolicyError::Parse(format!(
                    "platform guard: duplicate or invalid policy id: {}",
                    check_count::short(&e)
                ))
            })?;
        }
        if !obligations.is_empty() {
            return Err(PolicyError::Obligation(format!(
                "platform guard: {}",
                check_count::short_list(obligations.into_iter())
            )));
        }
        if !shape.is_empty() {
            return Err(PolicyError::Validation(format!(
                "platform guard: {}",
                check_count::short_list(shape.into_iter())
            )));
        }
        let reads = Reads::of(&policies, &BTreeSet::new())?;
        Ok(Self {
            policies,
            reads,
            text: text.to_owned(),
        })
    }

    /// The Cedar text the guard was parsed from, as it was given: all of [`Guard::parse`]'s
    /// input, so two guards with the same text are the same guard.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The guard's policy ids, each with [`PLATFORM_POLICY_PREFIX`], sorted.
    pub fn policy_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .policies
            .policies()
            .map(|p| p.id().to_string())
            .collect();
        ids.sort();
        ids
    }

    /// Each guard policy with its Cedar text, sorted by id. A tenant admin may read it: a
    /// tenant must be able to understand a denial (ADR-0039 section 5, rule 4).
    pub fn policy_texts(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .policies
            .policies()
            .map(|p| (p.id().to_string(), p.to_string()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// How many policies the guard holds.
    pub fn len(&self) -> usize {
        self.policies.policies().count()
    }

    /// Whether the guard holds no policy.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Validate the guard against `schema` (strict mode); its warnings on success. One that
    /// is above `bound` is refused first.
    pub(crate) fn validate(
        &self,
        schema: &Schema,
        bound: Option<&Bound>,
    ) -> Result<Vec<String>, PolicyError> {
        // Cedar's validator does not say that its stack ran out.
        let results =
            nesting::on_a_large_stack(|| check_count::validate(&self.policies, schema, bound))
                .map_err(|e| PolicyError::Validation(format!("platform guard: {e}")))?;
        match check_count::mistakes(&results, bound) {
            Some(mistakes) => Err(PolicyError::Validation(format!(
                "platform guard does not validate against this schema: {mistakes}"
            ))),
            None => Ok(check_count::warnings(&results, bound)),
        }
    }
}
