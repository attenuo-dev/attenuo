//! Lint a Cedar policy file: parse it, then validate it against a schema, reporting every
//! problem with the line and column it points at.
//!
//! [`PolicyEngineBuilder::build`](crate::PolicyEngineBuilder::build) stops at the first failing
//! stage and flattens errors to a string. This module keeps going where it can and keeps the
//! source locations, which is what an editor or a CI log wants.
//!
//! It also flags bare actions (`Action::"read_file"`, stage `actions`): since SR-13 an action
//! names its server (`Action::"github/read_file"`). A bare action is an error by default and a
//! deprecation warning under [`LintOptions::legacy_bare_actions`].
//!
//! With [`LintOptions::many_user_issuers`] it warns on every `User::"<sub>"` (stage `users`):
//! the `User` id is the `sub` alone, so with several trusted issuers it names a user at each.
//! A policy statement that reads `context.originating_user.issuer` (or a `User` entity's
//! `issuer`) is not warned. Only the read is checked, not what the statement does with it.
//!
//! And it checks `@obligation` annotations (stage `obligations`, ADR-0009): the only value is
//! `"approval"`, and only on a `forbid`. The engine refuses to load anything else.

use cedar_policy::{PolicySet, ValidationMode, Validator};
use miette::Diagnostic;
use serde::Serialize;
use serde_json::Value;

use crate::nesting;

/// Whether an issue fails the lint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// The file would not load: the engine refuses it.
    Error,
    /// The file loads, but something in it is likely a mistake or deprecated.
    Warning,
}

/// One problem found in a policy file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintIssue {
    /// Whether the issue fails the lint.
    pub severity: LintSeverity,
    /// `schema`, `parse`, `ids`, `actions`, `users`, `obligations` or `validate`.
    pub stage: &'static str,
    /// The policy the issue is about, when Cedar names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// What is wrong, as Cedar or the stage words it.
    pub message: String,
    /// 1-based line in the policy text, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-based column (in characters), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
}

/// Everything [`lint`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LintReport {
    /// Every issue, in the order the stages found them.
    pub issues: Vec<LintIssue>,
    /// Ids of the policies that parsed (empty when parsing failed).
    pub policy_ids: Vec<String>,
}

impl LintReport {
    /// Number of [`LintSeverity::Error`] issues.
    pub fn error_count(&self) -> usize {
        self.count(LintSeverity::Error)
    }

    /// Number of [`LintSeverity::Warning`] issues.
    pub fn warning_count(&self) -> usize {
        self.count(LintSeverity::Warning)
    }

    /// At least one issue is an error, so the file fails the lint.
    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    fn count(&self, sev: LintSeverity) -> usize {
        self.issues.iter().filter(|i| i.severity == sev).count()
    }
}

type Loc = Option<(usize, usize)>;

/// Convert a byte offset into a 1-based (line, column).
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(text.len());
    let before = text.get(..offset).unwrap_or("");
    let line = before.matches('\n').count() + 1;
    let col = before
        .rsplit('\n')
        .next()
        .map(|l| l.chars().count())
        .unwrap_or(0)
        + 1;
    (line, col)
}

/// Flatten a (possibly multi-error) diagnostic into leaf messages with locations.
fn leaves(d: &dyn Diagnostic, text: &str, out: &mut Vec<(String, Loc)>) {
    let related: Vec<&dyn Diagnostic> = d.related().map(|r| r.collect()).unwrap_or_default();
    if related.is_empty() {
        let loc = d
            .labels()
            .and_then(|mut l| l.next())
            .map(|l| line_col(text, l.offset()));
        out.push((d.to_string(), loc));
    } else {
        for r in related {
            leaves(r, text, out);
        }
    }
}

fn issue(
    severity: LintSeverity,
    stage: &'static str,
    policy_id: Option<String>,
    message: String,
    loc: Loc,
) -> LintIssue {
    LintIssue {
        severity,
        stage,
        policy_id,
        message,
        line: loc.map(|l| l.0),
        column: loc.map(|l| l.1),
    }
}

/// Options for [`lint_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LintOptions {
    /// The policies are for an engine with `[policy] legacy_bare_actions = true`: bare actions
    /// are warnings (deprecated) instead of errors. The schema text must match (generated with
    /// the same switch).
    pub legacy_bare_actions: bool,
    /// The schema was built without a real catalog, so it declares no `context.input` or
    /// `originating_user.attributes` attributes. Validator warnings that a policy is
    /// impossible are then dropped for policies that read either, because the cause is the
    /// missing declaration, not the policy. Other impossible policies still warn.
    pub undeclared_catalog: bool,
    /// The policies are a tenant's with tenancy on (ADR-0039 section 5): every id a reload
    /// would refuse there is an error, stage `ids` ([`crate::tenant_policy_id_problem`]: an id
    /// only the platform guard may use, or one that is not printable ASCII or has a space at
    /// either end). Off, ids are checked as an engine without tenancy checks them.
    pub platform_ids_reserved: bool,
    /// The server trusts more than one issuer of originating users (`[[idps]]` and
    /// `[[wag_issuers]]` entries with different `issuer`s). A Cedar `User` id is the user's
    /// `sub` alone, so `User::"alice"` names the user with that `sub` at every one of them:
    /// each `User::"<sub>"` reference is then a warning, stage `users`, except in a policy
    /// statement that reads the issuer.
    pub many_user_issuers: bool,
}

/// Whether the policy reads `context.input` or `...attributes`, whose attributes come from the
/// catalog and the server config.
fn reads_catalog_attributes(policies: &PolicySet, id: &cedar_policy::PolicyId) -> bool {
    policies.policy(id).is_some_and(|p| {
        let t = p.to_string();
        t.contains("context.input") || t.contains("attributes")
    })
}

/// An `<Type>::"<id>"` entity reference in policy text, outside comments and string literals,
/// with the policy it is in (its `@id`, else Cedar's default `policy<N>`) and its location.
struct EntityRef {
    id: String,
    policy_id: String,
    loc: (usize, usize),
}

/// Read a string literal whose opening quote is at `start`; returns its raw contents and the
/// index just past the closing quote.
fn read_string(text: &str, start: usize) -> (String, usize) {
    let bytes = text.as_bytes();
    let mut j = start + 1;
    while j < bytes.len() && bytes[j] != b'"' {
        j += if bytes[j] == b'\\' { 2 } else { 1 };
    }
    let end = j.min(bytes.len());
    (text[start + 1..end].to_string(), (j + 1).min(bytes.len()))
}

fn skip_ws(bytes: &[u8], mut j: usize) -> usize {
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    j
}

/// Skip whitespace and `//` comments, which Cedar allows between any two tokens.
fn skip_trivia(bytes: &[u8], mut j: usize) -> usize {
    loop {
        j = skip_ws(bytes, j);
        if bytes.get(j) == Some(&b'/') && bytes.get(j + 1) == Some(&b'/') {
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
        } else {
            return j;
        }
    }
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Find every `<ty>::"..."` in `text`, where `ty` is a bare entity type name (`Action`, `User`).
/// A small scanner, not a Cedar parser: it skips `//` comments and string literals, tracks
/// `@id("...")` annotations and counts `;` to know which policy it is in. Whitespace and
/// comments may sit between the parts (`User // c` then `:: "alice"`), as Cedar allows. A name
/// that is part of a longer identifier (`AdminUser`) or of a namespaced path (`NS::User`, also
/// with a comment before `User`) is not a match. The id is the string's value, with Cedar's
/// escapes decoded. Only run on text that already parsed.
fn entity_refs(text: &str, ty: &str) -> Vec<EntityRef> {
    let bytes = text.as_bytes();
    let name = ty.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut index = 0usize;
    let mut current_id: Option<String> = None;
    // The last two bytes of code read, outside comments and whitespace: `::` means the next
    // name is the tail of a namespaced path.
    let mut last = [0u8; 2];
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i = read_string(text, i).1;
                last = [last[1], b'"'];
            }
            b';' => {
                index += 1;
                current_id = None;
                last = [last[1], b';'];
                i += 1;
            }
            b'@' if text[i + 1..].starts_with("id")
                && bytes.get(i + 3).is_some_and(|b| !is_ident(*b)) =>
            {
                let j = skip_ws(bytes, i + 3);
                if bytes.get(j) == Some(&b'(') {
                    let k = skip_ws(bytes, j + 1);
                    if bytes.get(k) == Some(&b'"') {
                        let (id, next) = read_string(text, k);
                        current_id = Some(id);
                        last = [last[1], b'"'];
                        i = next;
                        continue;
                    }
                }
                i += 1;
            }
            _ if bytes[i..].starts_with(name)
                && (i == 0 || !is_ident(bytes[i - 1]))
                && bytes.get(i + name.len()).is_none_or(|b| !is_ident(*b))
                && last != *b"::" =>
            {
                let start = i;
                let j = skip_trivia(bytes, i + name.len());
                if text[j..].starts_with("::") {
                    let k = skip_trivia(bytes, j + 2);
                    if bytes.get(k) == Some(&b'"') {
                        let (raw, next) = read_string(text, k);
                        out.push(EntityRef {
                            id: unescape_id(&raw),
                            policy_id: current_id
                                .clone()
                                .unwrap_or_else(|| format!("policy{index}")),
                            loc: line_col(text, start),
                        });
                        last = [last[1], b'"'];
                        i = next;
                        continue;
                    }
                }
                last = [last[1], name[name.len() - 1]];
                i += name.len();
            }
            b => {
                if !b.is_ascii_whitespace() {
                    last = [last[1], b];
                }
                i += 1;
            }
        }
    }
    out
}

/// The value of the id string `raw` (as written between the quotes of `<ty>::"..."`), with
/// Cedar's escapes decoded by Cedar itself (`EntityUid::from_str` refuses an escape it would
/// decode to a plain character, such as `\u{2f}`, so the string is read as an expression).
/// Falls back to `raw` if Cedar does not read it, which cannot happen for text that parsed.
fn unescape_id(raw: &str) -> String {
    cedar_policy::Policy::parse(
        None,
        format!("permit(principal, action, resource) when {{ \"{raw}\" }};"),
    )
    .ok()
    .and_then(|p| p.to_json().ok())
    .and_then(|v| {
        v.pointer("/conditions/0/body/Value")
            .and_then(Value::as_str)
            .map(str::to_string)
    })
    .unwrap_or_else(|| raw.to_string())
}

/// `id` as it would be written inside a Cedar string literal: a quote, a backslash or a
/// character that does not print is escaped (`\"`, `\\`, `\n`, `\u{200b}`), so a message
/// shows the reference as it can be written.
fn escape_id(id: &str) -> String {
    id.escape_debug().to_string()
}

/// Every `Action::"..."` in `text` ([`entity_refs`]).
fn action_refs(text: &str) -> Vec<EntityRef> {
    entity_refs(text, "Action")
}

/// The 1-based line each policy statement of `text` starts on, in file order, so entry `n` is
/// the statement Cedar names `policy<n>`. A small scanner like [`entity_refs`]: it skips `//`
/// comments and string literals and splits statements at `;`. Only run on text that already
/// parsed.
pub(crate) fn statement_lines(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_statement = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b';' {
            in_statement = false;
            i += 1;
            continue;
        }
        if !in_statement {
            in_statement = true;
            out.push(line_col(text, i).0);
        }
        i = if b == b'"' {
            read_string(text, i).1
        } else {
            i + 1
        };
    }
    out
}

/// Distinct action ids named as `Action::"<id>"` in `policy_text`, sorted. Used by the CLI to
/// declare the policy's own server-scoped tools when no catalog is available.
pub fn policy_action_names(policy_text: &str) -> Vec<String> {
    let mut ids: Vec<String> = action_refs(policy_text).into_iter().map(|r| r.id).collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Issues for bare (not server-scoped) actions, SR-13.
fn bare_action_issues(text: &str, options: LintOptions) -> Vec<LintIssue> {
    action_refs(text)
        .into_iter()
        .filter(|r| r.id != crate::GENERIC_ACTION && !r.id.contains('/'))
        .map(|r| {
            let (severity, message) = if options.legacy_bare_actions {
                (
                    LintSeverity::Warning,
                    format!(
                        "bare action `Action::\"{id}\"` matches `{id}` on every server; \
                         [policy] legacy_bare_actions is deprecated: write \
                         `Action::\"<server>/{id}\"` and turn it off",
                        id = escape_id(&r.id)
                    ),
                )
            } else {
                (
                    LintSeverity::Error,
                    format!(
                        "bare action `Action::\"{id}\"`: actions are server-scoped, write \
                         `Action::\"<server>/{id}\"` (SR-13); bare actions load only with the \
                         deprecated [policy] legacy_bare_actions = true",
                        id = escape_id(&r.id)
                    ),
                )
            };
            issue(severity, "actions", Some(r.policy_id), message, Some(r.loc))
        })
        .collect()
}

/// Warnings for `User::"<sub>"` references when more than one issuer is trusted
/// ([`LintOptions::many_user_issuers`]), except in a policy statement that reads the issuer
/// ([`reads_user_issuer`]).
fn user_id_issues(text: &str, policies: &PolicySet, options: LintOptions) -> Vec<LintIssue> {
    if !options.many_user_issuers {
        return Vec::new();
    }
    entity_refs(text, "User")
        .into_iter()
        .filter(|r| !statement_reads_user_issuer(policies, &r.policy_id))
        .map(|r| {
            let message = format!(
                "`User::\"{id}\"` is the user whose `sub` is `{id}` at any trusted issuer, and \
                 this server trusts more than one; to mean one issuer's user, also check \
                 `context.originating_user.issuer`",
                id = escape_id(&r.id)
            );
            issue(
                LintSeverity::Warning,
                "users",
                Some(r.policy_id),
                message,
                Some(r.loc),
            )
        })
        .collect()
}

/// Whether the policy or template `id` in `policies` reads the originating user's issuer
/// ([`reads_user_issuer`]). An id not in the set reads nothing.
fn statement_reads_user_issuer(policies: &PolicySet, id: &str) -> bool {
    let id = cedar_policy::PolicyId::new(id);
    let json = match (policies.policy(&id), policies.template(&id)) {
        (Some(p), _) => p.to_json().ok(),
        (None, Some(t)) => t.to_json().ok(),
        (None, None) => None,
    };
    json.is_some_and(|v| reads_user_issuer(&v))
}

/// Walk Cedar's JSON (EST) form of one policy: whether it reads the attribute `issuer` of
/// `context.originating_user` (also written `context["originating_user"]["issuer"]`) or of a
/// `User` entity (`User::"alice".issuer`). Only the read is looked for, not what is done with
/// it: `context.originating_user.issuer != ""` counts too. A `has` test is not a read.
fn reads_user_issuer(v: &Value) -> bool {
    match v {
        Value::Object(map) => {
            if let Some(inner) = map.get(".").filter(|_| map.len() == 1) {
                if inner.get("attr").and_then(Value::as_str) == Some("issuer") {
                    if let Some(left) = inner.get("left") {
                        let user_record = crate::usage::context_path(left)
                            .is_some_and(|p| p == [Some("originating_user".to_string())]);
                        let user_entity =
                            left.pointer("/Value/__entity/type").and_then(Value::as_str)
                                == Some("User");
                        if user_record || user_entity {
                            return true;
                        }
                    }
                }
            }
            map.values().any(reads_user_issuer)
        }
        Value::Array(items) => items.iter().any(reads_user_issuer),
        _ => false,
    }
}

/// Lint `policy_text` against `schema_text` (see
/// [`PolicyEngineBuilder::schema_text`](crate::PolicyEngineBuilder::schema_text)), in Cedar
/// strict validation mode, the mode the engine itself uses, with default [`LintOptions`] (bare
/// actions are errors).
pub fn lint(policy_text: &str, schema_text: &str) -> LintReport {
    lint_with_options(policy_text, schema_text, LintOptions::default())
}

/// [`lint`] with options.
pub fn lint_with_options(policy_text: &str, schema_text: &str, options: LintOptions) -> LintReport {
    nesting::on_a_large_stack(|| lint_on_this_stack(policy_text, schema_text, options))
}

fn lint_on_this_stack(policy_text: &str, schema_text: &str, options: LintOptions) -> LintReport {
    let mut report = LintReport::default();

    let schema = match nesting::parse_schema(schema_text) {
        Ok(s) => s,
        Err(e) => {
            report
                .issues
                .push(issue(LintSeverity::Error, "schema", None, e, None));
            return report;
        }
    };

    let parsed = match nesting::parse(policy_text) {
        Ok(p) => p,
        Err(e) => {
            let mut found = Vec::new();
            leaves(&e, policy_text, &mut found);
            for (message, loc) in found {
                let message = nesting::parse_message(&message);
                report
                    .issues
                    .push(issue(LintSeverity::Error, "parse", None, message, loc));
            }
            return report;
        }
    };

    // Apply @id annotations the way the engine does, so ids in messages match audit records
    // and duplicate ids are caught here too.
    let policies = match crate::apply_id_annotations(&parsed) {
        Ok(p) => p,
        Err(e) => {
            report.issues.push(issue(
                LintSeverity::Error,
                "parse",
                None,
                e.to_string(),
                None,
            ));
            return report;
        }
    };
    report.policy_ids = policies.policies().map(|p| p.id().to_string()).collect();
    report.policy_ids.sort();
    if options.platform_ids_reserved {
        for (id, message) in crate::tenant_id_problems(&policies) {
            report
                .issues
                .push(issue(LintSeverity::Error, "ids", Some(id), message, None));
        }
    }
    report
        .issues
        .extend(bare_action_issues(policy_text, options));
    report
        .issues
        .extend(user_id_issues(policy_text, &policies, options));
    if let Err(errors) = crate::approval_obligations(&policies) {
        for (id, message) in errors {
            report.issues.push(issue(
                LintSeverity::Error,
                "obligations",
                Some(id),
                message,
                None,
            ));
        }
    }

    let result = Validator::new(schema).validate(&policies, ValidationMode::Strict);
    for e in result.validation_errors() {
        let mut found = Vec::new();
        leaves(e, policy_text, &mut found);
        for (message, loc) in found {
            report.issues.push(issue(
                LintSeverity::Error,
                "validate",
                Some(e.policy_id().to_string()),
                message,
                loc,
            ));
        }
    }
    for w in result.validation_warnings() {
        if options.undeclared_catalog && reads_catalog_attributes(&policies, w.policy_id()) {
            continue;
        }
        let mut found = Vec::new();
        leaves(w, policy_text, &mut found);
        for (message, loc) in found {
            report.issues.push(issue(
                LintSeverity::Warning,
                "validate",
                Some(w.policy_id().to_string()),
                message,
                loc,
            ));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArgType, PolicyEngineBuilder, ToolAttrs, ToolCatalog};

    fn schema() -> String {
        PolicyEngineBuilder::new()
            .with_catalog(ToolCatalog::new().with(
                "github",
                "read_file",
                ToolAttrs::new().with_input("repo", ArgType::String),
            ))
            .schema_text()
    }

    #[test]
    fn clean_policy_has_no_issues() {
        let r = lint(
            "@id(\"p\")\npermit(principal, action == Action::\"github/read_file\", resource);\n",
            &schema(),
        );
        assert!(r.issues.is_empty(), "{:?}", r.issues);
        assert_eq!(r.policy_ids, vec!["p"]);
    }

    #[test]
    fn parse_error_has_line_and_column() {
        let r = lint(
            "permit(principal, action, resource);\n\nforbid(principal action, resource);\n",
            &schema(),
        );
        assert!(r.has_errors());
        let i = &r.issues[0];
        assert_eq!(i.stage, "parse");
        assert_eq!(i.line, Some(3), "{i:?}");
        assert!(i.column.is_some());
    }

    #[test]
    fn validation_error_points_at_the_policy() {
        let text = "permit(principal, action, resource);\n\n@id(\"bad\")\npermit(principal, action == Action::\"nope\", resource);\n";
        let r = lint(text, &schema());
        let i = r
            .issues
            .iter()
            .find(|i| i.stage == "validate")
            .expect("validation issue");
        assert_eq!(i.policy_id.as_deref(), Some("bad"));
        assert!(i.line.is_some(), "{i:?}");
    }

    #[test]
    fn duplicate_ids_are_reported() {
        let text = "@id(\"x\")\npermit(principal, action, resource);\n@id(\"x\")\nforbid(principal, action, resource);\n";
        let r = lint(text, &schema());
        assert!(r.has_errors());
        assert!(r.issues[0].message.contains("duplicate"), "{:?}", r.issues);
    }

    #[test]
    fn bare_actions_are_flagged_sr13() {
        let text = concat!(
            "// Action::\"in_comment\" is ignored\n",
            "@id(\"bare\")\n",
            "permit(principal, action in [Action::\"invoke\", Action :: \"read_file\"], resource);\n",
            "permit(principal, action == Action::\"github/read_file\", resource)\n",
            "when { \"Action::\\\"x\\\"\" == \"y\" };\n",
        );
        let r = lint(text, &schema());
        let bare: Vec<&LintIssue> = r.issues.iter().filter(|i| i.stage == "actions").collect();
        assert_eq!(bare.len(), 1, "{:?}", r.issues);
        assert_eq!(bare[0].severity, LintSeverity::Error);
        assert_eq!(bare[0].policy_id.as_deref(), Some("bare"));
        assert_eq!((bare[0].line, bare[0].column), (Some(3), Some(48)));
        assert!(bare[0].message.contains("<server>/read_file"));

        // Under the legacy switch the same reference is a warning, and it validates.
        let legacy_schema = PolicyEngineBuilder::new()
            .with_legacy_bare_actions(true)
            .with_catalog(ToolCatalog::new().with("github", "read_file", ToolAttrs::new()))
            .schema_text();
        let r = lint_with_options(
            "@id(\"bare\")\npermit(principal, action == Action::\"read_file\", resource);\n",
            &legacy_schema,
            LintOptions {
                legacy_bare_actions: true,
                ..Default::default()
            },
        );
        assert!(!r.has_errors(), "{:?}", r.issues);
        assert_eq!(r.warning_count(), 1, "{:?}", r.issues);
    }

    #[test]
    fn user_ids_warn_only_when_several_issuers_are_trusted() {
        let text = concat!(
            "// User::\"in_comment\" is ignored\n",
            "@id(\"p\")\n",
            "permit(principal in User::\"alice\", action == Action::\"github/read_file\", resource)\n",
            "when { principal in User :: \"bob\" && context.originating_user.subject != \"User::\\\"s\\\"\"\n",
            "  && context.originating_user.subject != \"User::\" };\n",
            "permit(principal, action == Action::\"github/read_file\", resource);\n",
        );
        let off = lint(text, &schema());
        assert!(off.issues.is_empty(), "{:?}", off.issues);

        let on = lint_with_options(
            text,
            &schema(),
            LintOptions {
                many_user_issuers: true,
                ..Default::default()
            },
        );
        assert!(!on.has_errors(), "{:?}", on.issues);
        let users: Vec<&LintIssue> = on.issues.iter().filter(|i| i.stage == "users").collect();
        assert_eq!(users.len(), 2, "{:?}", on.issues);
        assert_eq!(on.warning_count(), 2, "{:?}", on.issues);
        assert!(users.iter().all(|i| i.severity == LintSeverity::Warning));
        assert!(users.iter().all(|i| i.policy_id.as_deref() == Some("p")));
        assert_eq!((users[0].line, users[0].column), (Some(3), Some(21)));
        assert_eq!((users[1].line, users[1].column), (Some(4), Some(21)));
        assert!(
            users[0].message.contains("`User::\"alice\"`"),
            "{}",
            users[0].message
        );
        assert!(users[0].message.contains("context.originating_user.issuer"));
        assert!(
            users[1].message.contains("`User::\"bob\"`"),
            "{}",
            users[1].message
        );
    }

    fn many_issuers() -> LintOptions {
        LintOptions {
            many_user_issuers: true,
            ..Default::default()
        }
    }

    fn stage<'a>(r: &'a LintReport, stage: &str) -> Vec<&'a LintIssue> {
        r.issues.iter().filter(|i| i.stage == stage).collect()
    }

    /// Cedar allows a comment between the type name, `::` and the id; the reference is still
    /// found, for `User` and for a bare `Action`.
    #[test]
    fn comments_inside_an_entity_reference_do_not_hide_it() {
        let text = concat!(
            "@id(\"p\")\n",
            "permit(principal in User // the user\n",
            "  :: // the id\n",
            "  \"alice\", action == Action::\"github/read_file\", resource);\n",
        );
        let r = lint_with_options(text, &schema(), many_issuers());
        assert!(!r.has_errors(), "{:?}", r.issues);
        let users = stage(&r, "users");
        assert_eq!(users.len(), 1, "{:?}", r.issues);
        assert_eq!((users[0].line, users[0].column), (Some(2), Some(21)));
        assert!(users[0].message.contains("`User::\"alice\"`"));

        let text = "@id(\"bare\")\npermit(principal, action == Action // c\n :: \"read_file\", resource);\n";
        let r = lint(text, &schema());
        let bare = stage(&r, "actions");
        assert_eq!(bare.len(), 1, "{:?}", r.issues);
        assert_eq!(bare[0].severity, LintSeverity::Error);
        assert_eq!(bare[0].policy_id.as_deref(), Some("bare"));
        assert_eq!(policy_action_names(text), ["read_file"]);

        // A comment before the name does not hide a namespace: `NS :: // c` then `User::"x"`
        // is `NS::User`, not `User`.
        let refs = entity_refs(
            "permit(principal, action, resource) when { NS :: // c\n User::\"x\" == User::\"y\" };",
            "User",
        );
        let ids: Vec<&str> = refs.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["y"]);
    }

    /// A statement that reads the issuer is not warned; another statement in the same file
    /// that does not is.
    #[test]
    fn user_ids_are_not_warned_where_the_statement_reads_the_issuer() {
        let text = concat!(
            "@id(\"pinned\")\n",
            "permit(principal in User::\"alice\", action == Action::\"github/read_file\", resource)\n",
            "when { context.originating_user.issuer == \"https://idp.example.com\" };\n",
            "@id(\"open\")\n",
            "permit(principal in User::\"bob\", action == Action::\"github/read_file\", resource);\n",
        );
        let r = lint_with_options(text, &schema(), many_issuers());
        assert!(!r.has_errors(), "{:?}", r.issues);
        let users = stage(&r, "users");
        assert_eq!(users.len(), 1, "{:?}", r.issues);
        assert_eq!(users[0].policy_id.as_deref(), Some("open"));
        assert!(users[0].message.contains("`User::\"bob\"`"));

        // Each of these reads the issuer, so no warning.
        for when in [
            "context.originating_user.issuer == \"https://idp.example.com\"",
            "context [\"originating_user\"] // c\n [\"issuer\"] == \"https://idp.example.com\"",
            "User::\"alice\".issuer == \"https://idp.example.com\"",
            // Only the read is checked, not that it restricts anything.
            "context.originating_user.issuer != \"\"",
        ] {
            let text = format!(
                "permit(principal in User::\"alice\", action == Action::\"github/read_file\", resource) when {{ {when} }};\n"
            );
            let r = lint_with_options(&text, &schema(), many_issuers());
            assert!(!r.has_errors(), "{when}: {:?}", r.issues);
            assert!(stage(&r, "users").is_empty(), "{when}: {:?}", r.issues);
        }

        // These do not read it, so the warning stays.
        for when in [
            "true // context.originating_user.issuer == \"x\"\n",
            "context.originating_user.subject == \"context.originating_user.issuer\"",
            "context.originating_user has issuer",
            "context.originating_user.authenticated_at_unix > 0",
        ] {
            let text = format!(
                "permit(principal in User::\"alice\", action == Action::\"github/read_file\", resource) when {{ {when} }};\n"
            );
            let r = lint_with_options(&text, &schema(), many_issuers());
            assert!(!r.has_errors(), "{when}: {:?}", r.issues);
            assert_eq!(stage(&r, "users").len(), 1, "{when}: {:?}", r.issues);
        }
    }

    /// An id with a quote, a backslash or a character that does not print is shown as it is
    /// written in Cedar, in both messages; an escape that spells `/` is a server-scoped action.
    #[test]
    fn ids_in_messages_are_escaped() {
        let text = concat!(
            "@id(\"p\")\n",
            "permit(principal in User::\"a\\\"b\\\\c\\u{200b}\", ",
            "action in [Action::\"x\\\"y\", Action::\"github\\u{2f}read_file\"], resource);\n",
        );
        let r = lint_with_options(text, &schema(), many_issuers());
        let users = stage(&r, "users");
        assert_eq!(users.len(), 1, "{:?}", r.issues);
        assert!(
            users[0]
                .message
                .contains("`User::\"a\\\"b\\\\c\\u{200b}\"` is the user whose `sub` is `a\\\"b\\\\c\\u{200b}`"),
            "{}",
            users[0].message
        );
        let bare = stage(&r, "actions");
        assert_eq!(bare.len(), 1, "{:?}", r.issues);
        assert!(
            bare[0]
                .message
                .starts_with("bare action `Action::\"x\\\"y\"`")
                && bare[0].message.contains("`Action::\"<server>/x\\\"y\"`"),
            "{}",
            bare[0].message
        );
        assert_eq!(policy_action_names(text), ["github/read_file", "x\"y"]);
        // What the message shows reads back as the same id.
        for id in ["a\"b\\c\u{200b}", "it's", "tab\tnew\nline\0", "\u{7f}é"] {
            assert_eq!(unescape_id(&escape_id(id)), id);
        }
    }

    #[test]
    fn entity_refs_match_the_bare_type_name_only() {
        let text = concat!(
            "permit(principal in XUser::\"a\", action, resource) when { ",
            "AdminUser::\"b\" == AdminUser::\"b\" && NS::User::\"c\" == NS :: User::\"d\" ",
            "&& User::\"e\" == UserX::\"f\" };\n",
            "permit(principal, action, resource) when { User::\"g\".subject == \"x\" };",
        );
        let refs = entity_refs(text, "User");
        let found: Vec<(&str, &str)> = refs
            .iter()
            .map(|r| (r.id.as_str(), r.policy_id.as_str()))
            .collect();
        assert_eq!(found, [("e", "policy0"), ("g", "policy1")]);
    }

    /// With tenancy on the lint refuses the ids a reload refuses there, and only then.
    #[test]
    fn reserved_ids_are_errors_only_for_a_tenant() {
        let text = "@id(\"platform:x\")\npermit(principal, action == Action::\"github/read_file\", resource);\n\
                    @id(\"\u{200b}platform:y\")\npermit(principal, action == Action::\"github/read_file\", resource);\n";
        let open = lint(text, &schema());
        assert!(!open.has_errors(), "{:?}", open.issues);
        let tenant = lint_with_options(
            text,
            &schema(),
            LintOptions {
                platform_ids_reserved: true,
                ..Default::default()
            },
        );
        let ids: Vec<_> = tenant
            .issues
            .iter()
            .filter(|i| i.stage == "ids")
            .map(|i| i.policy_id.clone().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["platform:x", "\u{200b}platform:y"],
            "{:?}",
            tenant.issues
        );
        assert_eq!(tenant.error_count(), 2, "{:?}", tenant.issues);
    }

    #[test]
    fn obligations_must_be_approval_on_a_forbid() {
        let good = concat!(
            "@id(\"ask\")\n@obligation(\"approval\")\n",
            "forbid(principal, action, resource) when { resource.destructive && ",
            "context.session.tainted && !context.approval.present };\n",
            "permit(principal, action, resource);\n",
        );
        let r = lint(good, &schema());
        assert!(r.issues.is_empty(), "{:?}", r.issues);

        let bad = concat!(
            "@id(\"typo\")\n@obligation(\"aproval\")\nforbid(principal, action, resource);\n",
            "@id(\"on_permit\")\n@obligation(\"approval\")\npermit(principal, action, resource);\n",
        );
        let r = lint(bad, &schema());
        let found: Vec<_> = r
            .issues
            .iter()
            .filter(|i| i.stage == "obligations")
            .map(|i| i.policy_id.clone().unwrap())
            .collect();
        assert_eq!(found, vec!["typo", "on_permit"], "{:?}", r.issues);
        assert!(r.has_errors());
    }

    #[test]
    fn output_labelling_attributes_validate_without_has() {
        let text = concat!(
            "@id(\"p\")\npermit(principal, action, resource) when { ",
            "!resource.destructive || (context.session.tainted_by.contains(\"web/fetch\") && ",
            "!context.args_contain_untrusted && context.untrusted_args.isEmpty() && ",
            "context.approval.present && context.approval.by == \"user\") };\n",
        );
        let r = lint(text, &schema());
        assert!(!r.has_errors(), "{:?}", r.issues);
    }

    #[test]
    fn unannotated_policies_get_cedar_default_ids() {
        let text = "permit(principal, action, resource);\nforbid(principal, action == Action::\"read_file\", resource);\n";
        let refs = action_refs(text);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].policy_id, "policy1");
    }

    #[test]
    fn statement_lines_skip_comments_and_strings() {
        let text = "// header; with a semicolon\n@id(\"a;b\")\npermit(principal, action, resource);\n\n  forbid(principal, action, resource)\n  when { context.input.x == \";\" }; // trailing; comment\npermit(principal, action, resource);";
        assert_eq!(statement_lines(text), vec![2, 5, 7]);
        assert!(statement_lines("// only a comment\n").is_empty());
    }

    #[test]
    fn line_col_counts_chars() {
        assert_eq!(line_col("ab\ncd", 4), (2, 2));
        assert_eq!(line_col("é\nx", 3), (2, 1));
        assert_eq!(line_col("abc", 99), (1, 4));
    }
}
