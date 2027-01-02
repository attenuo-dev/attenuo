//! Minimal JSON-RPC 2.0 helpers. The proxy works on `serde_json::Value` so that messages it
//! does not understand are forwarded byte-for-byte rather than re-encoded through a schema.

use serde_json::{json, Value};
use uuid::Uuid;

// The error codes live in `attenuo-core` so the CLI reads the same values (debt item 6).
pub use attenuo_core::jsonrpc::{
    CODE_APPROVAL_REQUIRED, CODE_DENIED, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST,
    CODE_PARSE_ERROR, CODE_TOO_MANY, CODE_UNAUTHORIZED, CODE_UNAVAILABLE, CODE_UNKNOWN_SERVER,
    CODE_UPSTREAM, CODE_URL_ELICITATION_REQUIRED,
};

// MCP method names the proxy understands.

/// `tools/call`: run a tool (decided per call).
pub const METHOD_TOOLS_CALL: &str = "tools/call";
/// `tools/list`: list the tools (filtered).
pub const METHOD_TOOLS_LIST: &str = "tools/list";
/// `resources/list`: list the resources (filtered).
pub const METHOD_RESOURCES_LIST: &str = "resources/list";
/// `resources/templates/list`: list the resource templates (filtered).
pub const METHOD_RESOURCES_TEMPLATES_LIST: &str = "resources/templates/list";
/// `prompts/list`: list the prompts (filtered).
pub const METHOD_PROMPTS_LIST: &str = "prompts/list";
/// `resources/read`: read a resource (decided per call).
pub const METHOD_RESOURCES_READ: &str = "resources/read";
/// `resources/subscribe`: subscribe to a resource's updates (decided per call).
pub const METHOD_RESOURCES_SUBSCRIBE: &str = "resources/subscribe";
/// `resources/unsubscribe`: drop a subscription (forwarded after a lease check).
pub const METHOD_RESOURCES_UNSUBSCRIBE: &str = "resources/unsubscribe";
/// `prompts/get`: fetch a prompt (decided per call).
pub const METHOD_PROMPTS_GET: &str = "prompts/get";
/// `completion/complete`: argument completion (decided per call).
pub const METHOD_COMPLETION_COMPLETE: &str = "completion/complete";

/// Methods forwarded without a per-call authorization decision. They are still authenticated
/// and lease-checked (`Authorizer::check_active`), and a failed check is recorded under the
/// method's name. Everything else that is not a notification is authorized with
/// `tool = method name`. `resources/unsubscribe` is here because giving up a subscription never
/// widens what the agent can do; `resources/subscribe` is decided.
pub const PASSTHROUGH_METHODS: &[&str] = &[
    "initialize",
    "ping",
    METHOD_TOOLS_LIST,
    METHOD_RESOURCES_LIST,
    METHOD_RESOURCES_TEMPLATES_LIST,
    METHOD_PROMPTS_LIST,
    METHOD_RESOURCES_UNSUBSCRIBE,
    "logging/setLevel",
];

/// Is `method` forwarded without a per-call decision? True for [`PASSTHROUGH_METHODS`] and
/// every `notifications/*`.
pub fn is_passthrough_method(method: &str) -> bool {
    PASSTHROUGH_METHODS.contains(&method) || method.starts_with("notifications/")
}

/// Build one of the proxy's own JSON-RPC errors: `data.code` is `code`, the stable code of
/// the answer (an entry of [`attenuo_core::error_codes::ERROR_CODES`] with this `number`,
/// checked in debug builds), next to the members of `data`. Where `data` has a `reason`, it is
/// the same string as `code`. An upstream's own errors are relayed without a `data.code` of the
/// proxy's.
pub fn attenuo_error(
    id: Value,
    number: i64,
    code: &str,
    message: impl Into<String>,
    data: Option<Value>,
) -> Value {
    debug_assert!(
        attenuo_core::error_codes::is_jsonrpc(code, number),
        "code `{code}` with JSON-RPC number {number} is not in ERROR_CODES"
    );
    let mut data = match data {
        Some(Value::Object(m)) => Value::Object(m),
        _ => json!({}),
    };
    debug_assert!(
        data.get("reason").is_none_or(|r| r == code),
        "data.reason {:?} differs from code `{code}`",
        data.get("reason")
    );
    data["code"] = Value::String(code.to_string());
    error_response(id, number, message, Some(data))
}

/// Build a JSON-RPC error response as it is, without a `data.code` (for an upstream's or a
/// test upstream's error). The proxy's own errors use [`attenuo_error`].
pub fn error_response(
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Value {
    let mut error = json!({ "code": code, "message": message.into() });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// The error response the proxy returns for a denied `tools/call`.
pub fn denied_response(id: Value, reason: &str, decision_id: Uuid) -> Value {
    denied_response_with(id, reason, decision_id, None, None)
}

/// [`denied_response`] with the run limit a `budget_exhausted` decision hit (ADR-0010) as
/// `data.limit`: `{hop, kind, arg, max, used}`, the hop named by its position in the chain;
/// and the arguments that matched an untrusted result (ADR-0009 phase 2) as
/// `data.untrusted_args`: `[{arg, seq, kind}]`. Each is left out when `None`.
pub fn denied_response_with(
    id: Value,
    reason: &str,
    decision_id: Uuid,
    limit: Option<&Value>,
    untrusted_args: Option<&Value>,
) -> Value {
    let mut data = json!({ "reason": reason, "decision_id": decision_id });
    if let Some(l) = limit {
        data["limit"] = l.clone();
    }
    if let Some(u) = untrusted_args {
        data["untrusted_args"] = u.clone();
    }
    attenuo_error(
        id,
        CODE_DENIED,
        reason,
        format!("attenuo: denied: {reason}"),
        Some(data),
    )
}

/// The error response for a call whose decision is `approval_required`. `call_hash` is
/// [`attenuo_core::ToolCall::call_hash`], the value an approval is bound to; `approval` is the
/// pending approval the authorizer stored, if it could store one; `untrusted_args` the
/// arguments that matched an untrusted result (`[{arg, seq, kind}]`), left out when `None`.
pub fn approval_required_response(
    id: Value,
    decision_id: Uuid,
    call_hash: &str,
    approval: Option<&crate::auth::ApprovalTicket>,
    untrusted_args: Option<&Value>,
) -> Value {
    let mut data = json!({
        "reason": crate::auth::REASON_APPROVAL_REQUIRED,
        "decision_id": decision_id,
        "call_hash": call_hash,
    });
    if let Some(u) = untrusted_args {
        data["untrusted_args"] = u.clone();
    }
    if let Some(a) = approval {
        data["approval_id"] = json!(a.approval_id);
        data["expires_at"] = json!(a
            .expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default());
    }
    let message = match approval {
        Some(a) => format!(
            "attenuo: approval required: ask the user to approve {} (POST /approvals/{})",
            a.approval_id, a.approval_id
        ),
        None => "attenuo: approval required".to_string(),
    };
    attenuo_error(
        id,
        CODE_APPROVAL_REQUIRED,
        crate::auth::REASON_APPROVAL_REQUIRED,
        message,
        Some(data),
    )
}

/// Add to the `data` of a `-32003` or `-32008` error response what its `untrusted_args` does not
/// say: `untrusted_args_left_out`, how many more arguments count as untrusted, when there are any,
/// and `index_incomplete`, when the run has read more than the server indexed.
pub fn with_unnamed(mut response: Value, left_out: u64, index_incomplete: bool) -> Value {
    if let Some(data) = response
        .get_mut("error")
        .and_then(|e| e.get_mut("data"))
        .and_then(Value::as_object_mut)
    {
        if left_out > 0 {
            data.insert("untrusted_args_left_out".into(), json!(left_out));
        }
        if index_incomplete {
            data.insert("index_incomplete".into(), json!(true));
        }
    }
    response
}

/// Add the run's usage of a destructive tool (run-limits design section 3.5) to the `data` of
/// a `-32003` or `-32008` error response as `usage: {calls, amount, destination_seen}`.
/// Unchanged when `usage` is `None` or the response has no error data.
pub fn with_usage(mut response: Value, usage: Option<&Value>) -> Value {
    if let (Some(u), Some(data)) = (
        usage,
        response
            .get_mut("error")
            .and_then(|e| e.get_mut("data"))
            .and_then(Value::as_object_mut),
    ) {
        data.insert("usage".into(), u.clone());
    }
    response
}

/// Add the declined approval of an `approval_declined` denial (ADR-0029) to the `data` of a
/// `-32003` error response as `approval_id` and `blocked_until` (RFC 3339): the client may not
/// ask for this call again before `blocked_until`. Unchanged when `declined` is `None` or the
/// response has no error data.
pub fn with_declined(mut response: Value, declined: Option<&crate::DeclinedApproval>) -> Value {
    if let (Some(d), Some(data)) = (
        declined,
        response
            .get_mut("error")
            .and_then(|e| e.get_mut("data"))
            .and_then(Value::as_object_mut),
    ) {
        data.insert("approval_id".into(), json!(d.approval_id));
        let until = d
            .blocked_until
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        data.insert("blocked_until".into(), Value::String(until));
    }
    response
}

/// The `method` of a request or notification, if it has one.
pub fn method_of(msg: &Value) -> Option<&str> {
    msg.get("method").and_then(Value::as_str)
}

/// The `id` of a message, or `null` when it has none (a notification).
pub fn id_of(msg: &Value) -> Value {
    msg.get("id").cloned().unwrap_or(Value::Null)
}

/// Is this message a request (has an id), as opposed to a notification?
pub fn is_request(msg: &Value) -> bool {
    matches!(msg.get("id"), Some(v) if !v.is_null())
}

/// Member names of a JSON-RPC message that the proxy reads.
const ENVELOPE_MEMBERS: &[&str] = &["jsonrpc", "id", "method", "params", "result", "error"];
/// Member names of `params` that the proxy reads.
const PARAMS_MEMBERS: &[&str] = &["name", "arguments", "uri", "_meta"];

/// A member name with case folded: two names with one key are one member to a decoder that
/// matches names without regard to case. Go's `encoding/json` joins two names that are equal
/// rune by rune under Unicode simple case folding (`ſ` with `s`, the Kelvin sign with `k`,
/// `ẞ` with `ß`); lower, upper, then lower case gives each such pair one key (SR-137: upper
/// then lower case alone gave `ẞ` and `ß` two keys). `ß` and `ss` also give one key, which
/// can only refuse more.
pub(crate) fn fold_name(name: &str) -> String {
    name.to_lowercase().to_uppercase().to_lowercase()
}

/// Why `msg` can be read as another message by a decoder that matches member names without
/// regard to case (Go's `encoding/json`, which takes the last of the names that match a field
/// and also matches a name that differs from the field's only in case) (SR-133): an object
/// anywhere in it with two member names that differ only in case, or, in the message or its
/// `params`, a member name that is one the proxy reads ([`ENVELOPE_MEMBERS`],
/// [`PARAMS_MEMBERS`]) in another case, such as `Method`. `None` when there is none.
pub(crate) fn member_case_conflict(msg: &Value) -> Option<&'static str> {
    fn variant_of(obj: &serde_json::Map<String, Value>, names: &[&str]) -> bool {
        obj.keys()
            .any(|k| !names.contains(&k.as_str()) && names.iter().any(|n| fold_name(k) == *n))
    }
    fn folded_twice(v: &Value) -> bool {
        match v {
            Value::Object(obj) => {
                let mut seen = std::collections::HashSet::with_capacity(obj.len());
                obj.keys().any(|k| !seen.insert(fold_name(k))) || obj.values().any(folded_twice)
            }
            Value::Array(items) => items.iter().any(folded_twice),
            _ => false,
        }
    }
    if let Some(obj) = msg.as_object() {
        if variant_of(obj, ENVELOPE_MEMBERS) {
            return Some("a member name of the message differs from a JSON-RPC name only in case");
        }
        if let Some(params) = obj.get("params").and_then(Value::as_object) {
            if variant_of(params, PARAMS_MEMBERS) {
                return Some("a member name of params differs from an MCP name only in case");
            }
        }
    }
    folded_twice(msg).then_some("two member names of an object differ only in case")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_names_that_differ_only_in_case_are_found_sr133() {
        for ok in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "read_file", "arguments": {"path": "/a", "mode": "r"}}}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}, {"name": "b"}]}}),
            // An argument named like a member the proxy reads is only an argument.
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"Method": "a", "NAME": "b"}}}),
        ] {
            assert_eq!(member_case_conflict(&ok), None, "{ok}");
        }
        for bad in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "Method": "tools/call"}),
            json!({"jsonrpc": "2.0", "id": 1, "METHOD": "tools/call", "params": {"name": "x"}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "read_file", "Name": "delete_repo"}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"Name": "delete_repo", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"path": "/a", "Path": "/b"}}}),
            // Go folds the long s to `s` and the Kelvin sign to `k`.
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"ask": "a", "a\u{17f}k": "b"}}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"key": "a", "\u{212a}ey": "b"}}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"l": [{"a": 1, "A": 2}]}}}),
            // A JSON-RPC or MCP name with a rune Go folds onto an ASCII letter (pass 20).
            json!({"j\u{17f}onrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "argument\u{17f}": {"path": "/etc/passwd"}}}),
            // Go joins `ß` and the capital sharp s (SR-137).
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "x", "arguments": {"stra\u{df}e": "a", "stra\u{1e9e}e": "b"}}}),
        ] {
            assert!(member_case_conflict(&bad).is_some(), "{bad}");
        }
    }

    /// K-8: the proxy's own errors carry `data.code`, equal to `data.reason` where that is
    /// present; one without data gets `data: {"code": ...}`.
    #[test]
    fn attenuo_errors_carry_the_stable_code() {
        let v = denied_response(json!(7), "policy_deny", Uuid::nil());
        assert_eq!(v["error"]["data"]["code"], "policy_deny");
        assert_eq!(v["error"]["data"]["reason"], "policy_deny");
        let v = attenuo_error(
            Value::Null,
            CODE_UNKNOWN_SERVER,
            "unknown_server",
            "attenuo: unknown server `x`",
            None,
        );
        assert_eq!(
            v,
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": CODE_UNKNOWN_SERVER,
                   "message": "attenuo: unknown server `x`", "data": {"code": "unknown_server"}}})
        );
        let v = approval_required_response(json!(1), Uuid::nil(), "h", None, None);
        assert_eq!(v["error"]["data"]["code"], "approval_required");
        // An upstream's error built as it is gets no code.
        let v = error_response(json!(1), -32000, "upstream", None);
        assert!(v["error"].get("data").is_none());
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "is not in ERROR_CODES")]
    fn an_unlisted_code_panics_in_debug_builds() {
        attenuo_error(Value::Null, CODE_DENIED, "no_such_code", "x", None);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "differs from code")]
    fn a_reason_other_than_the_code_panics_in_debug_builds() {
        attenuo_error(
            Value::Null,
            CODE_DENIED,
            "policy_deny",
            "x",
            Some(json!({"reason": "capability_denied"})),
        );
    }

    #[test]
    fn denied_response_shape() {
        let id = Uuid::nil();
        let v = denied_response(json!(7), "capability_denied", id);
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 7);
        assert_eq!(v["error"]["code"], CODE_DENIED);
        assert_eq!(v["error"]["message"], "attenuo: denied: capability_denied");
        assert_eq!(v["error"]["data"]["reason"], "capability_denied");
        assert_eq!(v["error"]["data"]["decision_id"], id.to_string());
        assert!(v["error"]["data"].get("limit").is_none());
        // ADR-0010: a `budget_exhausted` denial names the limit.
        let limit = json!({"hop": 0, "kind": "calls", "max": 1, "used": 1});
        let v = denied_response_with(json!(8), "budget_exhausted", id, Some(&limit), None);
        assert_eq!(v["error"]["code"], CODE_DENIED);
        assert_eq!(v["error"]["data"]["reason"], "budget_exhausted");
        assert_eq!(v["error"]["data"]["limit"], limit);
        assert!(v["error"]["data"].get("untrusted_args").is_none());
        // ADR-0009 phase 2: a denial names the arguments that matched an untrusted result.
        let args = json!([{"arg": "body", "seq": 4, "kind": "kgram"}]);
        let v = denied_response_with(json!(9), "policy_deny", id, None, Some(&args));
        assert_eq!(v["error"]["data"]["untrusted_args"], args);
        assert!(v["error"]["data"].get("limit").is_none());
    }

    /// What `untrusted_args` does not say stands beside it in the error data of both refusals, and
    /// is left out when there is nothing to say.
    #[test]
    fn a_refusal_says_what_its_arguments_leave_unsaid() {
        let id = Uuid::nil();
        for v in [
            denied_response_with(json!(1), "policy_deny", id, None, None),
            approval_required_response(json!(1), id, "ab12", None, None),
        ] {
            assert_eq!(with_unnamed(v.clone(), 0, false), v);
            let data = with_unnamed(v.clone(), 3, false)["error"]["data"].clone();
            assert_eq!(data["untrusted_args_left_out"], 3);
            assert!(data.get("index_incomplete").is_none());
            let data = with_unnamed(v, 0, true)["error"]["data"].clone();
            assert_eq!(data["index_incomplete"], true);
            assert!(data.get("untrusted_args_left_out").is_none());
        }
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        assert_eq!(with_unnamed(answer.clone(), 3, true), answer);
    }

    #[test]
    fn approval_required_response_shape() {
        let id = Uuid::nil();
        let v = approval_required_response(json!("a"), id, "ab12", None, None);
        assert_eq!(v["id"], "a");
        assert!(v["error"]["data"].get("untrusted_args").is_none());
        assert_eq!(v["error"]["code"], -32008);
        assert_eq!(v["error"]["data"]["reason"], "approval_required");
        assert_eq!(v["error"]["data"]["decision_id"], id.to_string());
        assert_eq!(v["error"]["data"]["call_hash"], "ab12");
        assert!(v["error"]["data"].get("approval_id").is_none());

        let ticket = crate::auth::ApprovalTicket {
            approval_id: Uuid::from_u128(7),
            expires_at: time::macros::datetime!(2026-10-24 12:00 UTC),
        };
        let args = json!([{"arg": "to", "seq": 2, "kind": "entity"}]);
        let v = approval_required_response(json!("a"), id, "ab12", Some(&ticket), Some(&args));
        let data = &v["error"]["data"];
        assert_eq!(data["untrusted_args"], args);
        assert_eq!(data["approval_id"], ticket.approval_id.to_string());
        assert_eq!(data["expires_at"], "2026-10-24T12:00:00Z");
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&ticket.approval_id.to_string()));
    }

    #[test]
    fn passthrough_allowlist() {
        for m in PASSTHROUGH_METHODS {
            assert!(is_passthrough_method(m), "{m}");
        }
        assert!(is_passthrough_method("notifications/cancelled"));
        for m in [
            "tools/call",
            "resources/read",
            "resources/subscribe",
            "prompts/get",
            "completion/complete",
            "sampling/createMessage",
            "resources/Unsubscribe",
            "notification/typo",
            "",
        ] {
            assert!(!is_passthrough_method(m), "{m}");
        }
    }

    #[test]
    fn notification_has_null_id() {
        let n = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert_eq!(id_of(&n), Value::Null);
        assert!(!is_request(&n));
        assert_eq!(method_of(&n), Some("notifications/initialized"));
        assert!(is_request(&json!({"id": 0, "method": "x"})));
    }
}
