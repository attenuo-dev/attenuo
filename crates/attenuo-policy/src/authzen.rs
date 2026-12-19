//! OpenID AuthZEN 1.0 Authorization API types, so any policy enforcement point that speaks
//! AuthZEN can use attenuo as its policy decision point.
//!
//! Wire shape (`POST /access/v1/evaluation`):
//!
//! ```json
//! {
//!   "subject":  { "type": "agent", "id": "coder", "properties": { "chain": { ... } } },
//!   "action":   { "name": "create_issue", "properties": { "server": "github" } },
//!   "resource": { "type": "tool", "id": "github/create_issue",
//!                 "properties": { "server": "github", "tool": "create_issue" } },
//!   "context":  { "input": { "repo": "acme/api" }, "session_id": "s1" }
//! }
//! ```
//!
//! `subject.properties.chain` carries the whole serialized [`DelegationChain`], so the request
//! is self-contained and [`to_chain_and_call`] can rebuild the attenuo inputs exactly. The
//! response is `{ "decision": bool, "context": { "reason", "policy_ids", "diagnostics" } }`.

use attenuo_core::{Decision, DelegationChain, ToolCall};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{Outcome, PolicyError};

/// `subject.type` used for attenuo agents.
pub const SUBJECT_TYPE: &str = "agent";
/// `resource.type` used for tools.
pub const RESOURCE_TYPE: &str = "tool";

/// AuthZEN `subject`: who is asking. For attenuo, the current agent of the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// `type` on the wire; [`SUBJECT_TYPE`] (`agent`) for attenuo.
    #[serde(rename = "type")]
    pub r#type: String,
    /// The current agent's id: the last hop of the chain.
    pub id: String,
    /// Extra data. attenuo puts the serialized chain under `chain` (required to rebuild the
    /// call) and the originating user under `originating_user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Value>,
}

/// AuthZEN `action`: what is being done. For attenuo, the tool (or MCP method) being called.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    /// The tool name, as in [`ToolCall::tool`].
    pub name: String,
    /// Extra data. attenuo puts the upstream server's name under `server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Value>,
}

/// AuthZEN `resource`: what the action is done to. For attenuo, the tool on its server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// `type` on the wire; [`RESOURCE_TYPE`] (`tool`) for attenuo.
    #[serde(rename = "type")]
    pub r#type: String,
    /// `"<server>/<tool>"`, the same id the Cedar `Tool` entity has.
    pub id: String,
    /// Extra data. attenuo puts `server` and `tool` here separately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Value>,
}

/// AuthZEN evaluation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationRequest {
    /// The agent asking.
    pub subject: Subject,
    /// The tool being called.
    pub action: Action,
    /// The tool, on its server.
    pub resource: Resource,
    /// The call's context: its arguments under `input`, and `session_id` when the call has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
}

/// AuthZEN evaluation response. `context` carries the reason code, the determining policy ids
/// and any diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationResponse {
    /// `true` for allow, `false` for deny.
    pub decision: bool,
    /// `reason`, `policy_ids` and `diagnostics` of the [`Outcome`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
}

/// Map an attenuo `(chain, call)` pair to an AuthZEN request.
pub fn to_request(chain: &DelegationChain, call: &ToolCall) -> EvaluationRequest {
    let agent = chain
        .current_agent()
        .map(|a| a.0.clone())
        .unwrap_or_default();
    let mut context =
        json!({ "input": Value::Object(call.arguments.clone().into_iter().collect()) });
    if let Some(sid) = &call.session_id {
        context["session_id"] = Value::String(sid.clone());
    }
    EvaluationRequest {
        subject: Subject {
            r#type: SUBJECT_TYPE.to_string(),
            id: agent,
            properties: Some(json!({
                "chain": chain,
                "originating_user": chain.originating_user,
            })),
        },
        action: Action {
            name: call.tool.clone(),
            properties: Some(json!({ "server": call.server })),
        },
        resource: Resource {
            r#type: RESOURCE_TYPE.to_string(),
            id: format!("{}/{}", call.server, call.tool),
            properties: Some(json!({ "server": call.server, "tool": call.tool })),
        },
        context: Some(context),
    }
}

/// A `server` or `tool` member of `properties`: `Ok(None)` when it is absent or `null`, and
/// `Err(())` when it is there and not a string. Every reader of these members (the evaluation
/// rule [`call_names`] and the server's action search) reads them through this, so `null`
/// means the same everywhere.
///
/// # Errors
///
/// `Err(())` when the member is there and is neither `null` nor a string.
#[allow(clippy::result_unit_err)]
pub fn name_member<'a>(properties: Option<&'a Value>, key: &str) -> Result<Option<&'a str>, ()> {
    match properties.and_then(|p| p.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(()),
    }
}

/// The server and the tool an evaluation request names ([`call_names`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallNames<'a> {
    /// The server: `action.properties.server`, else `resource.properties.server`, else the
    /// part of `resource.id` before `/<action.name>`. `None` when no member names one.
    pub server: Option<&'a str>,
    /// The tool: `action.name`.
    pub tool: &'a str,
}

/// Why the members of `req` that name the call's server or tool disagree, or `None` when they
/// agree ([`call_names`]).
pub fn name_mismatch(req: &EvaluationRequest) -> Option<&'static str> {
    call_names(req).err()
}

/// The server and the tool `req` names, once its members that name them are checked to agree.
/// The call is decided on one server and one tool ([`to_chain_and_call`] takes them from
/// here), so a request that names two of either must not be decided on one of them while an
/// enforcement point acts on another, and what is checked is what is decided.
///
/// The server is named by `action.properties.server`, `resource.properties.server` and
/// `resource.id`; the tool by `action.name`, `resource.properties.tool` and `resource.id`.
/// Each member that is there must agree with the others:
///
/// - `action.properties.server`, `resource.properties.server` and `resource.properties.tool`
///   are strings when present (`null` reads as absent);
/// - the two `server` members are equal;
/// - `resource.properties.tool` equals `action.name`;
/// - a non-empty `resource.id` is `<server>/<action.name>`, or the server alone (the
///   `resource.id` of an action search), where a `server` member names one; without one, a
///   `resource.id` that holds a `/` ends in `/<action.name>`.
///
/// Members that are absent, and an empty `resource.id`, name nothing and agree with anything.
/// Names are compared byte for byte.
///
/// # Errors
///
/// The rule the request breaks, as fixed text.
pub fn call_names(req: &EvaluationRequest) -> Result<CallNames<'_>, &'static str> {
    let Ok(action_server) = name_member(req.action.properties.as_ref(), "server") else {
        return Err("action.properties.server is not a string");
    };
    let resource = req.resource.properties.as_ref();
    let Ok(resource_server) = name_member(resource, "server") else {
        return Err("resource.properties.server is not a string");
    };
    let Ok(resource_tool) = name_member(resource, "tool") else {
        return Err("resource.properties.tool is not a string");
    };
    let tool = req.action.name.as_str();
    if let (Some(a), Some(r)) = (action_server, resource_server) {
        if a != r {
            return Err(
                "action.properties.server and resource.properties.server name different servers",
            );
        }
    }
    if resource_tool.is_some_and(|t| t != tool) {
        return Err("resource.properties.tool is not action.name");
    }
    let id = req.resource.id.as_str();
    let named = action_server.or(resource_server);
    if !id.is_empty() {
        match named {
            Some(server) => {
                let whole = id
                    .strip_prefix(server)
                    .is_some_and(|rest| rest.is_empty() || rest.strip_prefix('/') == Some(tool));
                if !whole {
                    return Err(
                        "resource.id is neither <server>/<tool> nor <server> for the names the \
                         request gives",
                    );
                }
            }
            None => {
                if id.contains('/') && !id.ends_with(&format!("/{tool}")) {
                    return Err("resource.id names another tool than action.name");
                }
            }
        }
    }
    let server = named.or_else(|| {
        id.strip_suffix(tool)
            .and_then(|rest| rest.strip_suffix('/'))
    });
    Ok(CallNames { server, tool })
}

/// Rebuild the attenuo inputs from an AuthZEN request produced by [`to_request`] (or by any
/// PEP that follows the same conventions: `subject.properties.chain` holds the chain, the
/// server and the tool are those [`call_names`] reads, and `context.input` holds the
/// arguments).
///
/// # Errors
///
/// [`PolicyError::Parse`] when `subject.type` is not [`SUBJECT_TYPE`],
/// `subject.properties.chain` is missing or does not deserialize as a chain, `subject.id` is
/// not the chain's current agent, the members that name the server or the tool disagree
/// ([`name_mismatch`]), or no server is given and `resource.id` does not end in
/// `/<action.name>`. The chain is not validated here; [`crate::PolicyEngine::authorize`]
/// does not validate it either, so a caller verifies it first.
pub fn to_chain_and_call(
    req: &EvaluationRequest,
) -> Result<(DelegationChain, ToolCall), PolicyError> {
    let names = call_names(req).map_err(|why| PolicyError::Parse(format!("authzen: {why}")))?;
    if req.subject.r#type != SUBJECT_TYPE {
        return Err(PolicyError::Parse(format!(
            "authzen: subject.type must be `{SUBJECT_TYPE}`, got `{}`",
            req.subject.r#type
        )));
    }
    let chain_value = req
        .subject
        .properties
        .as_ref()
        .and_then(|p| p.get("chain"))
        .ok_or_else(|| {
            PolicyError::Parse("authzen: subject.properties.chain is required".into())
        })?;
    let chain: DelegationChain = serde_json::from_value(chain_value.clone())
        .map_err(|e| PolicyError::Parse(format!("authzen: subject.properties.chain: {e}")))?;
    if chain.current_agent().map(|a| a.0.as_str()) != Some(req.subject.id.as_str()) {
        return Err(PolicyError::Parse(
            "authzen: subject.id does not match the chain's current agent".into(),
        ));
    }
    let server = names
        .server
        .ok_or_else(|| PolicyError::Parse("authzen: cannot determine the server".into()))?;
    // `ToolCall::new` reads anything but an object as no arguments, so an array or a string
    // would be decided as a call without the arguments the enforcement point then forwards.
    let input = match req.context.as_ref().and_then(|c| c.get("input")) {
        None | Some(Value::Null) => json!({}),
        Some(input @ Value::Object(_)) => input.clone(),
        Some(_) => {
            return Err(PolicyError::Parse(
                "authzen: context.input must be an object".into(),
            ))
        }
    };
    let mut call = ToolCall::new(server, names.tool, input);
    if let Some(sid) = req
        .context
        .as_ref()
        .and_then(|c| c.get("session_id"))
        .and_then(Value::as_str)
    {
        call = call.with_session(sid);
    }
    Ok((chain, call))
}

/// Map an [`Outcome`] to an AuthZEN response.
///
/// `context.policy_source` is there only when the outcome has one (`"platform"`: the platform
/// guard denied, [`Outcome::policy_source`]); without it the context is as before.
pub fn from_outcome(o: &Outcome) -> EvaluationResponse {
    let mut context = json!({
        "reason": o.reason,
        "policy_ids": o.policy_ids,
        "diagnostics": o.diagnostics,
    });
    if let Some(source) = &o.policy_source {
        context["policy_source"] = json!(source);
    }
    EvaluationResponse {
        decision: o.decision.is_allow(),
        context: Some(context),
    }
}

/// Map an AuthZEN response back to an [`Outcome`]. Missing context fields default to an empty
/// reason, no policy ids, no diagnostics and no `policy_source`.
pub fn to_outcome(r: &EvaluationResponse) -> Outcome {
    let get_strings = |key: &str| -> Vec<String> {
        r.context
            .as_ref()
            .and_then(|c| c.get(key))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    Outcome {
        decision: if r.decision {
            Decision::Allow
        } else {
            Decision::Deny
        },
        reason: r
            .context
            .as_ref()
            .and_then(|c| c.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        policy_ids: get_strings("policy_ids"),
        diagnostics: get_strings("diagnostics"),
        policy_source: r
            .context
            .as_ref()
            .and_then(|c| c.get("policy_source"))
            .and_then(Value::as_str)
            .map(str::to_string),
    }
}
