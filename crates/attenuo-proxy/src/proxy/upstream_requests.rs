//! The requests an upstream sends to the client on its own that the proxy relays only when the
//! upstream's `[[upstreams]]` entry allows them: `sampling/*` with `allow_sampling`, and
//! `elicitation/*` with `allow_elicitation` ([`UpstreamRequestKind::of_method`]). Both are off
//! by default.
//!
//! A refused one is taken out of the body that carries it before anything else reads it as a
//! message of the upstream ([`crate::label::Labeller`]), on every path the proxy relays a body
//! on: the `GET` listen stream, the answer to a `POST` (JSON or SSE, alone or in a batch), and
//! the answer to a `DELETE` or an error answer to a `GET`. It is never relayed and never
//! labelled. Instead:
//!
//! - it is recorded through [`Authorizer::record_rejection_checked`] as a `deny` with reason
//!   [`REASON_UPSTREAM_REQUEST_REFUSED`], for the chain and session of the request whose body
//!   carries it. The record's tool is its method when that is one of
//!   [`attenuo_core::names::SERVER_TO_CLIENT_METHODS`], else [`attenuo_core::OTHER_METHOD`],
//!   so the upstream cannot name a tool or write a name of any length. The records are bounded
//!   like the proxy's other repeated refusals ([`crate::records::RecordWindow`]): the first
//!   per chain, upstream and name in a record window is written, and the later ones are
//!   logged. Every refusal is counted
//!   ([`Authorizer::observe_upstream_request_refused`]).
//! - when it has an id, the upstream gets a JSON-RPC error for that id, sent the way a client
//!   answers a request of the upstream: a `POST` to the upstream with the session id of the
//!   body (none when the body had none) and the protocol version of the request. It is sent
//!   in the background, at most [`MAX_ANSWERS_IN_FLIGHT`] at once for one upstream, and the
//!   upstream's reply to it is never read or relayed. A message with no id asks for no
//!   answer, so it is only recorded.
//!
//! A notification (`notifications/*`) is of no kind and is never refused here, nor is a
//! message whose `method` is missing or not a string: the proxy never relays such a message
//! as a request ([`crate::label`] handles it as a response).
//!
//! The client's `initialize` is also changed on its way to an upstream that does not allow a
//! kind: `params.capabilities.sampling` and `params.capabilities.elicitation` (and the same
//! kinds under `params.capabilities.tasks.requests`) are removed
//! ([`strip_client_capabilities`]), so the upstream is not told the client takes requests the
//! proxy would refuse.
//!
//! An upstream can also ask for URL elicitation in an answer instead of a request: a JSON-RPC
//! error with code [`CODE_URL_ELICITATION_REQUIRED`] whose `data.elicitations` lists URLs the
//! client is to open for its user. Without `allow_elicitation`, such an error answer (any error
//! whose code is that number, and any error whose `data` has an `elicitations` member, whatever
//! its code) is replaced before it reaches the client ([`is_url_elicitation_error`],
//! [`UpstreamRequests::refuse_url_elicitation`]), on every path the labeller sees answers on (the
//! same paths as above). The client gets the proxy's own error for the same id instead, with
//! reason [`REASON_UPSTREAM_REQUEST_REFUSED`] and nothing of the upstream's error: no message,
//! no `data`, no URL. The refusal is counted and recorded like a refused `elicitation/*`
//! request (under the name `elicitation/create`, in the same record window), and its log line
//! is bounded the same way. The answer still answers its request: the request's entry is
//! taken and dropped as for any answer relayed, and an answer to an allowed call is recorded
//! for the call first. Nothing is sent to the upstream: an answer needs none.
//!
//! An error answer that is relayed cannot say that it is the proxy's own answer for a user who
//! has to sign in (ADR-0046 section 8): when `data.code` or `data.reason` is
//! [`REASON_UPSTREAM_SIGN_IN_REQUIRED`], that member is taken out, and without
//! `allow_elicitation` the address in `data.url` too ([`UpstreamRequests::disown_sign_in`]). The
//! rest of the error is relayed as it came.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::names::SERVER_TO_CLIENT_METHODS;
use attenuo_core::{DelegationChain, ToolCall, OTHER_METHOD};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::Value;

use super::{
    with_session_header, AppState, Sender, Upstream, HEADER_MCP_PROTOCOL_VERSION,
    REASON_UPSTREAM_REQUEST_REFUSED, REASON_UPSTREAM_SIGN_IN_REQUIRED,
};
use crate::auth::{Authenticated, Authorizer, UpstreamRequestKind};
use crate::jsonrpc::{attenuo_error, fold_name, id_of, is_request, method_of, CODE_DENIED};
use crate::log_window::{bounded_error, bounded_warn, LogWindow};
use crate::records::{Admission, RecordWindow};
use crate::session::session_tag;

/// How many refusals the proxy may be sending to one upstream at once. Past it a refused
/// request is still withheld, recorded and counted, but its answer is not sent (a `warn` log
/// line says so): an upstream that sends requests faster than it takes their answers cannot
/// make the proxy hold more open requests to it. That line, and the line of each refusal, is
/// written at warn level once per upstream and window ([`crate::log_window`]).
pub(crate) const MAX_ANSWERS_IN_FLIGHT: usize = 16;

pub use attenuo_core::jsonrpc::CODE_URL_ELICITATION_REQUIRED;

/// The name a refused URL elicitation in an error answer is recorded under: the request it
/// stands in for.
const URL_ELICITATION_RECORDED_AS: &str = "elicitation/create";

/// Is `msg` an error answer that asks the client for URL elicitation: its `error.code` is
/// [`CODE_URL_ELICITATION_REQUIRED`] (read as a number, so `-32042.0` counts too), or its
/// `error.data` has an `elicitations` member, whatever the code?
///
/// The three names are matched without regard to case, with the fold the envelope check
/// uses: a client whose decoder matches member names that way (Go's `encoding/json`) reads
/// `Code`, `Data` and `Elicitations` as the plain names. Every member of `error` whose name
/// folds to `code` or `data` is looked at, so a second one in another case cannot hide the
/// first.
pub(crate) fn is_url_elicitation_error(msg: &Value) -> bool {
    let Some(error) = msg.get("error").and_then(Value::as_object) else {
        return false;
    };
    #[allow(clippy::float_cmp, clippy::cast_precision_loss)]
    let is_the_code = |v: &Value| {
        v.as_f64()
            .is_some_and(|c| c == CODE_URL_ELICITATION_REQUIRED as f64)
    };
    let lists_elicitations = |v: &Value| {
        v.as_object()
            .is_some_and(|d| d.keys().any(|k| fold_name(k) == "elicitations"))
    };
    error
        .iter()
        .any(|(name, value)| match fold_name(name).as_str() {
            "code" => is_the_code(value),
            "data" => lists_elicitations(value),
            _ => false,
        })
}

/// Is the member `name` of an error's `data`, with `value`, one that says
/// [`REASON_UPSTREAM_SIGN_IN_REQUIRED`] where the proxy's own answer does?
fn says_sign_in(name: &str, value: &Value) -> bool {
    value == REASON_UPSTREAM_SIGN_IN_REQUIRED
        && matches!(fold_name(name).as_str(), "code" | "reason")
}

/// Does `msg`, an answer of an upstream, read as the proxy's own for a user who has to sign in:
/// is `code` or `reason` in its `error.data` [`REASON_UPSTREAM_SIGN_IN_REQUIRED`], whatever the
/// number of the error? The names are matched as in [`is_url_elicitation_error`].
pub(crate) fn is_sign_in_lookalike(msg: &Value) -> bool {
    let Some(error) = msg.get("error").and_then(Value::as_object) else {
        return false;
    };
    error.iter().any(|(name, value)| {
        value
            .as_object()
            .is_some_and(|data| data.iter().any(|(k, v)| says_sign_in(k, v)))
            && fold_name(name) == "data"
    })
}

impl Upstream {
    /// Does this upstream's `[[upstreams]]` entry allow requests of `kind`?
    pub(super) fn allows(&self, kind: UpstreamRequestKind) -> bool {
        match kind {
            UpstreamRequestKind::Sampling => self.allow_sampling,
            UpstreamRequestKind::Elicitation => self.allow_elicitation,
        }
    }
}

/// Remove from the client's `initialize` request `msg` the capabilities of the kinds of
/// request `upstream` may not send: `params.capabilities.sampling` without `allow_sampling`,
/// `params.capabilities.elicitation` without `allow_elicitation`, and the same members of
/// `params.capabilities.tasks.requests` (requests the client takes as tasks).
pub(super) fn strip_client_capabilities(msg: &mut Value, upstream: &Upstream) {
    let Some(capabilities) = msg
        .get_mut("params")
        .and_then(|p| p.get_mut("capabilities"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for kind in UpstreamRequestKind::ALL {
        if upstream.allows(kind) {
            continue;
        }
        let top = capabilities.remove(kind.as_str()).is_some();
        let task = capabilities
            .get_mut("tasks")
            .and_then(|t| t.get_mut("requests"))
            .and_then(Value::as_object_mut)
            .is_some_and(|r| r.remove(kind.as_str()).is_some());
        if top || task {
            tracing::debug!(
                capability = kind.as_str(),
                "client capability removed: the upstream may not send such requests"
            );
        }
    }
}

/// Does the client whose `initialize` request is `msg` say that it opens URLs for its user:
/// `params.capabilities.elicitation.url` is an object? An empty `elicitation` means forms only
/// (MCP specification 2025-11-25). Read before [`strip_client_capabilities`], which removes the
/// member for an upstream that may not send such requests itself.
pub(super) fn client_opens_urls(msg: &Value) -> bool {
    msg.pointer("/params/capabilities/elicitation/url")
        .is_some_and(Value::is_object)
}

/// The fixed name a refused request with `method` is recorded under: the method when it is
/// one of [`SERVER_TO_CLIENT_METHODS`], else [`OTHER_METHOD`].
fn recorded_name(method: &str) -> &'static str {
    SERVER_TO_CLIENT_METHODS
        .iter()
        .copied()
        .find(|m| *m == method)
        .unwrap_or(OTHER_METHOD)
}

/// How the requests of its own that one upstream sends in one body are refused: the upstream,
/// what it allows, and the chain, session and protocol version of the request whose body
/// carries them.
pub(crate) struct UpstreamRequests {
    /// What sent the request whose body carries them.
    sender: Sender,
    server: String,
    chain: DelegationChain,
    session_id: Option<String>,
    protocol_version: Option<HeaderValue>,
    dpop_bound: bool,
    cert_bound: bool,
    authorizer: Arc<dyn Authorizer>,
    records: Arc<RecordWindow>,
    clock: Arc<dyn attenuo_core::Clock>,
    /// The bound on the warnings this upstream's requests write ([`crate::log_window`]).
    logs: Arc<LogWindow>,
    /// How long the error sent to the upstream may take
    /// ([`crate::ProxyConfig::upstream_response_timeout`]).
    timeout: Duration,
}

impl UpstreamRequests {
    /// The refusals of what the upstream `server` sends in the body of a request sent by
    /// `sender`, authenticated as `who`, in session `session_id`, with protocol version
    /// `version`.
    pub(super) fn new(
        state: &AppState,
        sender: &Sender,
        server: &str,
        who: &Authenticated,
        session_id: Option<&str>,
        version: Option<&HeaderValue>,
    ) -> Self {
        Self {
            sender: sender.clone(),
            server: server.to_owned(),
            chain: who.chain.clone(),
            session_id: session_id.map(str::to_owned),
            protocol_version: version.cloned(),
            dpop_bound: who.dpop_bound,
            cert_bound: who.cert_bound,
            authorizer: state.authorizer.clone(),
            records: state.upstream_request_records.clone(),
            clock: state.clock.clone(),
            logs: state.logs.clone(),
            timeout: state.response_timeout,
        }
    }

    /// The kind of `msg` when it is a message (with a string `method`) of a kind this upstream
    /// may not send; `None` for any other message.
    pub(crate) fn refused_kind(&self, msg: &Value) -> Option<UpstreamRequestKind> {
        let kind = UpstreamRequestKind::of_method(method_of(msg)?)?;
        (!self.sender.upstream().allows(kind)).then_some(kind)
    }

    /// Refuse `msg`, of `kind` ([`UpstreamRequests::refused_kind`]): count it, record it
    /// (bounded by the record window), and when it has an id send the upstream a JSON-RPC
    /// error for it. The caller withholds it.
    pub(crate) async fn refuse(&self, msg: &Value, kind: UpstreamRequestKind) {
        let tool = recorded_name(method_of(msg).unwrap_or_default());
        self.authorizer.observe_upstream_request_refused(kind);
        let decision_id = self.record(tool).await;
        // `tool` is a fixed name; the server name is the operator's. At the upstream's pace:
        // one warn line per upstream, kind and window.
        bounded_warn!(
            self.logs
                .admit(&format!("upstream_request\0{}\0{}", self.server, kind.as_str())),
            server = ?self.server,
            method = tool,
            kind = kind.as_str(),
            decision_id = ?decision_id.map(|id| id.to_string()),
            "upstream request refused and not relayed to the client: its [[upstreams]] entry \
             does not allow this kind"
        );
        if is_request(msg) {
            self.answer(id_of(msg), kind);
        }
    }

    /// Is `msg` an error answer asking for URL elicitation ([`is_url_elicitation_error`]) from
    /// an upstream whose entry does not allow elicitation?
    pub(crate) fn refuses_url_elicitation(&self, msg: &Value) -> bool {
        !self
            .sender
            .upstream()
            .allows(UpstreamRequestKind::Elicitation)
            && is_url_elicitation_error(msg)
    }

    /// Refuse `msg`, an error answer that asks for URL elicitation
    /// ([`refuses_url_elicitation`](Self::refuses_url_elicitation)): count it, record it
    /// (bounded by the record window) and log it (bounded), and return what the client gets in
    /// its place: the proxy's own error with the id of `msg` and nothing else of it.
    pub(crate) async fn refuse_url_elicitation(&self, msg: &Value) -> Value {
        let kind = UpstreamRequestKind::Elicitation;
        self.authorizer.observe_upstream_request_refused(kind);
        let decision_id = self.record(URL_ELICITATION_RECORDED_AS).await;
        // At the upstream's pace: one warn line per upstream and window.
        bounded_warn!(
            self.logs
                .admit(&format!("url_elicitation\0{}", self.server)),
            server = ?self.server,
            kind = kind.as_str(),
            decision_id = ?decision_id.map(|id| id.to_string()),
            "upstream error answer asking for URL elicitation refused and not relayed to the \
             client: its [[upstreams]] entry does not allow elicitation"
        );
        let mut data = serde_json::json!({ "reason": REASON_UPSTREAM_REQUEST_REFUSED });
        if let Some(id) = decision_id {
            data["decision_id"] = Value::String(id.to_string());
        }
        attenuo_error(
            id_of(msg),
            CODE_DENIED,
            REASON_UPSTREAM_REQUEST_REFUSED,
            "attenuo: URL elicitation from this server is not relayed to the client",
            Some(data),
        )
    }

    /// Take out of `msg`, for which [`is_sign_in_lookalike`] holds, the members that say
    /// [`REASON_UPSTREAM_SIGN_IN_REQUIRED`], and `url` from an upstream whose entry does not
    /// allow elicitation: a client that knows the proxy's answer by them must not send its user
    /// to an address of the upstream's.
    pub(crate) fn disown_sign_in(&self, msg: &mut Value) {
        let keeps_url = self
            .sender
            .upstream()
            .allows(UpstreamRequestKind::Elicitation);
        let error = msg.get_mut("error").and_then(Value::as_object_mut);
        for (name, value) in error.into_iter().flatten() {
            if let (Some(data), "data") = (value.as_object_mut(), fold_name(name).as_str()) {
                data.retain(|k, v| !says_sign_in(k, v) && (keeps_url || fold_name(k) != "url"));
            }
        }
        // At the upstream's pace: one warn line per upstream and window.
        bounded_warn!(
            self.logs
                .admit(&format!("sign_in_lookalike\0{}", self.server)),
            server = ?self.server,
            "upstream error answer that reads as attenuo's own for a user who has to sign in; \
             relayed without its code"
        );
    }

    /// Record the refusal of a request recorded as `tool`, unless the record window has one
    /// for this chain, upstream and name already. The id of the record that stands for it,
    /// when there is one.
    async fn record(&self, tool: &'static str) -> Option<uuid::Uuid> {
        let key = format!("{}\n{}", self.chain.digest(), self.server);
        let reason = REASON_UPSTREAM_REQUEST_REFUSED;
        match self.records.admit(&key, tool, reason, self.clock.now()) {
            Admission::Suppress { first } => return first,
            Admission::Record { suppressed_before } if suppressed_before > 0 => {
                tracing::info!(
                    server = ?self.server,
                    method = tool,
                    suppressed = suppressed_before,
                    "upstream request refusal records suppressed in the previous window"
                );
            }
            Admission::Record { .. } => {}
        }
        let mut call = ToolCall::new(self.server.as_str(), tool, serde_json::json!({}))
            .with_dpop_bound(self.dpop_bound)
            .with_cert_bound(self.cert_bound);
        if let Some(sid) = self.session_id.as_deref() {
            call = call.with_session(session_tag(sid));
        }
        let now = self.clock.now_utc();
        match self
            .authorizer
            .record_rejection_checked(&self.chain, &call, reason, now)
            .await
        {
            Some(id) => {
                self.records.recorded(&key, tool, reason, id);
                Some(id)
            }
            None => {
                // Not in the log: open no window on it, so the next refusal is recorded.
                self.records.forget(&key, tool, reason);
                bounded_error!(
                    self.logs
                        .admit(&format!("upstream_request_unrecorded\0{}", self.server)),
                    server = ?self.server,
                    method = tool,
                    "upstream request refused, record not written"
                );
                None
            }
        }
    }

    /// Send the upstream the JSON-RPC error for its request `id`, as a client answers: a
    /// `POST` with the session id and protocol version of the body. In the background, so
    /// the body the request came in is not held up; the upstream's reply is dropped unread. It
    /// carries a credential of the same user, and none is fetched for it
    /// ([`Sender::for_own_request`]).
    fn answer(&self, id: Value, kind: UpstreamRequestKind) {
        let Ok(permit) = self
            .sender
            .upstream()
            .answers_in_flight
            .clone()
            .try_acquire_owned()
        else {
            bounded_warn!(
                self.logs
                    .admit(&format!("upstream_answer_skipped\0{}", self.server)),
                server = ?self.server,
                kind = kind.as_str(),
                "upstream request refused but not answered: too many answers to this upstream \
                 in flight"
            );
            return;
        };
        let error = attenuo_error(
            id,
            CODE_DENIED,
            REASON_UPSTREAM_REQUEST_REFUSED,
            format!(
                "attenuo: {} requests from this server are not relayed to the client",
                kind.as_str()
            ),
            None,
        );
        let body = serde_json::to_vec(&error).unwrap_or_default();
        let mut headers = with_session_header(HeaderMap::new(), self.session_id.as_deref());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(v) = &self.protocol_version {
            headers.insert(
                HeaderName::from_static(HEADER_MCP_PROTOCOL_VERSION),
                v.clone(),
            );
        }
        let sender = self.sender.for_own_request();
        let req = sender
            .request(Method::POST, headers)
            .timeout(self.timeout)
            .body(body);
        let server = self.server.clone();
        let logs = self.logs.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let failed = || logs.admit(&format!("upstream_answer_failed\0{server}"));
            let sent = req.send().await;
            if let Ok(resp) = &sent {
                // No agent waits for this answer, so nobody is told to sign in.
                let _ = sender.answered(resp.status());
            }
            match sent {
                Ok(resp) if resp.status().is_success() => tracing::debug!(
                    server = ?server,
                    status = resp.status().as_u16(),
                    "refusal sent to the upstream"
                ),
                Ok(resp) => bounded_warn!(
                    failed(),
                    server = ?server,
                    status = resp.status().as_u16(),
                    "upstream did not take the refusal of its request"
                ),
                Err(e) => bounded_warn!(
                    failed(),
                    server = ?server,
                    error = ?e.to_string(),
                    "sending the refusal of its request to the upstream failed"
                ),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kind_is_the_first_segment_compared_exactly() {
        use UpstreamRequestKind::{Elicitation, Sampling};
        for (method, kind) in [
            ("sampling/createMessage", Some(Sampling)),
            ("sampling/anything", Some(Sampling)),
            ("sampling", Some(Sampling)),
            ("sampling/", Some(Sampling)),
            ("elicitation/create", Some(Elicitation)),
            ("elicitation/other", Some(Elicitation)),
            ("samplingX/createMessage", None),
            ("Sampling/createMessage", None),
            ("x/sampling/createMessage", None),
            ("elicitationX/create", None),
            (" sampling/createMessage", None),
            ("notifications/elicitation/complete", None),
            ("notifications/message", None),
            ("roots/list", None),
            ("", None),
        ] {
            assert_eq!(UpstreamRequestKind::of_method(method), kind, "{method:?}");
        }
    }

    #[test]
    fn an_entry_without_the_keys_allows_neither_kind() {
        let entry: crate::UpstreamConfig = serde_json::from_value(
            serde_json::json!({"name": "s", "url": "http://127.0.0.1:1/mcp"}),
        )
        .unwrap();
        assert!(!entry.allow_sampling && !entry.allow_elicitation);
        assert_eq!(
            entry,
            crate::UpstreamConfig::new("s", "http://127.0.0.1:1/mcp")
        );
    }

    /// The proxy's own code counts in `error.data` only, as `code` or `reason`.
    #[test]
    fn a_sign_in_lookalike_says_so_in_its_data() {
        let ours = serde_json::json!({"reason": REASON_UPSTREAM_SIGN_IN_REQUIRED});
        let error = |name: &str| serde_json::json!({"id": 1, "error": {name: ours}});
        assert!(is_sign_in_lookalike(&error("data")));
        assert!(is_sign_in_lookalike(&error("DATA")));
        assert!(!is_sign_in_lookalike(&error("details")));
        assert!(!is_sign_in_lookalike(
            &serde_json::json!({"id": 1, "result": {"data": ours}})
        ));
        assert!(!is_sign_in_lookalike(
            &serde_json::json!({"id": 1, "error": ours})
        ));
    }

    #[test]
    fn url_elicitation_is_the_code_or_an_elicitations_member() {
        let error = |e: Value| serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": e});
        for refused in [
            serde_json::json!({"code": -32042, "message": "m"}),
            serde_json::json!({"code": -32042.0, "message": "m"}),
            serde_json::json!({"code": -32000, "data": {"elicitations": []}}),
            serde_json::json!({"data": {"elicitations": null}}),
            // Names in another case: a decoder that matches names without regard to case
            // reads each as the plain name.
            serde_json::json!({"Code": -32042, "message": "m", "Data": {"Elicitations": []}}),
            serde_json::json!({"code": -32000, "Data": {"elicitations": []}}),
            serde_json::json!({"code": -32000, "data": {"Elicitations": []}}),
            serde_json::json!({"CODE": -32042}),
            serde_json::json!({"code": -32000, "data": {"elicitation\u{17f}": []}}),
            serde_json::json!({"\u{212a}ode": -32000, "DATA": {"ELICITATIONS": 1}}),
            // A second member in another case does not hide the first.
            serde_json::json!({"code": -32042, "Code": -32000}),
            serde_json::json!({"Code": -32000, "code": -32042}),
            serde_json::json!({"data": {}, "Data": {"elicitations": []}}),
        ] {
            assert!(
                is_url_elicitation_error(&error(refused.clone())),
                "{refused}"
            );
        }
        for relayed in [
            serde_json::json!({"code": -32043, "message": "m"}),
            serde_json::json!({"code": "-32042", "message": "m"}),
            serde_json::json!({"code": -32000, "data": {"x": {"elicitations": []}}}),
            serde_json::json!({"code": -32000, "data": ["elicitations"]}),
            serde_json::json!("elicitations"),
            serde_json::json!({"Code": -32043, "Data": {"x": 1}}),
            serde_json::json!({"codes": -32042, "datas": {"elicitations": []}}),
        ] {
            assert!(
                !is_url_elicitation_error(&error(relayed.clone())),
                "{relayed}"
            );
        }
        // Only an error: a result that holds the same members is not one.
        let result = serde_json::json!({"jsonrpc": "2.0", "id": 1,
            "result": {"code": -32042, "data": {"elicitations": []}}});
        assert!(!is_url_elicitation_error(&result));
    }

    #[test]
    fn a_refused_request_is_recorded_under_a_fixed_name() {
        assert_eq!(
            recorded_name("sampling/createMessage"),
            "sampling/createMessage"
        );
        assert_eq!(recorded_name("elicitation/create"), "elicitation/create");
        assert_eq!(recorded_name("sampling/made-up"), OTHER_METHOD);
        assert_eq!(recorded_name(&"sampling/".repeat(100)), OTHER_METHOD);
    }
}
