//! Human-readable rendering of chains, capabilities and times.

use attenuo_core::{ArgConstraint, Capability, CapabilitySet, DelegationChain};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub(crate) fn fmt_time(t: OffsetDateTime) -> String {
    let t = t.replace_nanosecond(0).unwrap_or(t);
    t.format(&Rfc3339).unwrap_or_else(|_| t.to_string())
}

/// "in 14m 30s" or "expired 2m 5s ago".
pub(crate) fn fmt_relative(t: OffsetDateTime, now: OffsetDateTime) -> String {
    let secs = (t - now).whole_seconds();
    let span = fmt_span(secs.unsigned_abs());
    if secs >= 0 {
        format!("in {span}")
    } else {
        format!("expired {span} ago")
    }
}

fn fmt_span(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m {s}s"),
        _ => format!("{h}h {m}m"),
    }
}

/// `s` with its control characters escaped (`\u{1b}`), its backslashes doubled so that text
/// spelling an escape does not read as one, and everything else as it is, for text
/// that a child or a caller chose and a terminal would otherwise act on (SR-59, SR-72), and for
/// what the server, or an upstream MCP server through the proxy, sends to be printed (SR-118).
/// The C0 and C1 controls and `DEL` are escaped, and so are the bidirectional formatting
/// characters, the Unicode line and paragraph separators and the other invisible characters
/// of [`is_hidden_format`]: they reorder or break a line, or hide text, without being seen.
pub(crate) fn escape_controls(s: &str) -> String {
    escape_controls_but(s, &[], true)
}

/// As [`escape_controls`], with backslashes left as they are: for text already in a quoted
/// form whose own escapes tell a backslash from an escape (Rust's `Debug` of a string), for a
/// line whose parts were escaped as it was built, and for the offline commands' error texts,
/// which go into their `--json` answer as well, unchanged from before.
pub(crate) fn escape_quoted(s: &str) -> String {
    escape_controls_but(s, &[], false)
}

/// As [`escape_controls`], but line feeds and tabs are kept, for text that may run over several
/// lines, such as a tool's output or description (SR-118). A carriage return is escaped: it
/// would let a line overwrite itself. Backslashes are kept as they are, so that code and paths
/// in such text read as sent.
pub(crate) fn escape_controls_keep_lines(s: &str) -> String {
    escape_controls_but(s, &['\n', '\t'], false)
}

/// The characters that change how a line reads without showing themselves: the bidirectional
/// marks, embeddings, overrides and isolates (U+061C, U+200E, U+200F, U+202A to U+202E,
/// U+2066 to U+2069), the line and paragraph separators (U+2028, U+2029), the invisible
/// format characters (U+00AD, U+180E, U+2060 to U+2064, U+206A to U+206F, U+FEFF), the
/// interlinear annotation marks (U+FFF9 to U+FFFB) and the tag characters (U+E0000 to
/// U+E007F), which can carry hidden text.
pub(crate) fn is_hidden_format(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// JSON text with the characters a terminal would act on written as `\uXXXX`. The encoder
/// escapes the C0 controls already; this adds `DEL`, the C1 controls and the characters of
/// [`is_hidden_format`]. Outside its strings the encoder writes ASCII only, and of the controls
/// only the line feeds between members, which stay; inside a string a line feed is already
/// `\n`. So each character escaped here is inside a string, where its escape reads back as the
/// same character: the output stays valid JSON with the same values. A character outside the
/// Basic Multilingual Plane (the tag characters) is written as its UTF-16 surrogate pair,
/// `\uXXXX\uXXXX`, as JSON requires.
pub(crate) fn escape_json_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '\n' && (c.is_control() || is_hidden_format(c)) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_controls_but(s: &str, keep: &[char], double_backslash: bool) -> String {
    s.chars()
        .map(|c| {
            if (c.is_control() || is_hidden_format(c)) && !keep.contains(&c) {
                c.escape_default().collect()
            } else if c == '\\' && double_backslash {
                // So that text which spells an escape (`\u{1b}`) does not read as one.
                "\\\\".to_owned()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn fmt_constraint(arg: &str, c: &ArgConstraint) -> String {
    // A child names the arguments of the constraints it adds (SR-72).
    let arg = escape_controls(arg);
    match c {
        // The values are JSON, which escapes only C0 controls, and Rust's `Debug`: both go
        // through an escape too, one that leaves their own backslash escapes alone.
        ArgConstraint::Equals(v) => format!("{arg} == {}", json_text(v)),
        ArgConstraint::OneOf(vs) => {
            let items: Vec<String> = vs.iter().map(json_text).collect();
            format!("{arg} in [{}]", items.join(", "))
        }
        ArgConstraint::Prefix(p) => {
            format!("{arg} starts with {}", escape_quoted(&format!("{p:?}")))
        }
        ArgConstraint::PathPrefix(p) => {
            format!("{arg} is a path under {}", escape_quoted(&format!("{p:?}")))
        }
        ArgConstraint::Range { min, max } => match (min, max) {
            (Some(lo), Some(hi)) => format!("{lo} <= {arg} <= {hi}"),
            (Some(lo), None) => format!("{arg} >= {lo}"),
            (None, Some(hi)) => format!("{arg} <= {hi}"),
            (None, None) => format!("{arg} is an integer"),
        },
    }
}

/// `github:read_file`, or `github:create_issue {repo starts with "acme/"}`, with run limits
/// (ADR-0010) after them: `banking:send_money [calls <= 1, sum(amount) <= 10]`. Every name in
/// it comes from a token or the server, so each is printed with its control characters escaped.
pub(crate) fn fmt_capability(c: &Capability) -> String {
    let mut out = format!(
        "{}:{}",
        escape_controls(&c.server),
        escape_controls(&c.tool)
    );
    if !c.constraints.is_empty() {
        let cs: Vec<String> = c
            .constraints
            .iter()
            .map(|(arg, con)| fmt_constraint(arg, con))
            .collect();
        out.push_str(&format!(" {{{}}}", cs.join(", ")));
    }
    let l = &c.limits;
    let mut ls = Vec::new();
    if let Some(n) = l.calls {
        ls.push(format!("calls <= {n}"));
    }
    if let Some(s) = &l.sum {
        ls.push(format!("sum({}) <= {}", escape_controls(&s.arg), s.max));
    }
    if let Some(p) = &l.calls_per {
        ls.push(format!(
            "calls per {} <= {}",
            escape_controls(&p.counted()),
            p.max
        ));
    }
    if let Some(d) = &l.distinct {
        ls.push(format!(
            "distinct {} <= {}",
            escape_controls(&d.counted()),
            d.max
        ));
    }
    if !ls.is_empty() {
        out.push_str(&format!(" [{}]", ls.join(", ")));
    }
    out
}

pub(crate) fn fmt_capabilities(set: &CapabilitySet) -> String {
    if set.is_empty() {
        return "(none)".to_string();
    }
    set.0
        .iter()
        .map(fmt_capability)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Draw the chain as a tree: the user at the root, then one level per agent, each with its
/// capabilities, expiry and lease. The last hop is the agent that holds the token.
pub(crate) fn render_chain_tree(chain: &DelegationChain, now: OffsetDateTime) -> String {
    let user = &chain.originating_user;
    let mut out = format!(
        "user {}  (issuer {})\n",
        escape_controls(&user.subject.to_string()),
        escape_controls(&user.issuer.to_string())
    );
    out.push_str(&format!(
        "  authenticated {}\n",
        fmt_time(user.authenticated_at)
    ));
    if !user.attributes.is_empty() {
        let attrs: Vec<String> = user
            .attributes
            .iter()
            .map(|(k, v)| escape_controls(&format!("{k}={v}")))
            .collect();
        out.push_str(&format!("  attributes {}\n", attrs.join(", ")));
    }
    let last = chain.hops.len().saturating_sub(1);
    for (i, hop) in chain.hops.iter().enumerate() {
        let pad = "   ".repeat(i);
        let acting = if i == last {
            "  <- holds this token"
        } else {
            ""
        };
        out.push_str(&format!(
            "{pad}└─ agent {}{acting}\n",
            escape_controls(&hop.agent.to_string())
        ));
        out.push_str(&format!(
            "{pad}     can   {}\n",
            fmt_capabilities(&hop.capabilities)
        ));
        out.push_str(&format!(
            "{pad}     until {} ({})\n",
            fmt_time(hop.expires_at),
            fmt_relative(hop.expires_at, now)
        ));
        out.push_str(&format!(
            "{pad}     lease {}\n",
            escape_controls(&hop.lease.0)
        ));
    }
    out
}

/// The `may_act` line of `token inspect`: who may exchange the token next (RFC 8693 §4.4).
/// Absent means any authenticated agent may; an empty list, none. Agent ids are printed with
/// control characters escaped, since they come from the token.
pub(crate) fn fmt_may_act(may_act: Option<&attenuo_token::MayAct>) -> String {
    match may_act {
        None => "may_act (absent): any authenticated agent may exchange this token".into(),
        Some(m) if m.sub.is_empty() => "may_act []: no agent may exchange this token".into(),
        Some(m) => {
            let agents: Vec<String> = m.sub.iter().map(|a| a.escape_debug().to_string()).collect();
            format!(
                "may_act {}: only {} may exchange this token",
                agents.join(", "),
                if agents.len() == 1 {
                    "this agent"
                } else {
                    "these agents"
                }
            )
        }
    }
}

/// `token inspect`'s key line: the header `kid` (the key that signed the token) and `ou_kid`
/// (the key that made the originating-user signature `ou_sig` at the root, which differs after
/// a key rotation), each only when present and with control characters escaped. `None` when
/// neither is there.
pub(crate) fn fmt_kids(kid: Option<&str>, ou_kid: Option<&str>) -> Option<String> {
    let parts: Vec<String> = [("kid", kid), ("ou_kid", ou_kid)]
        .into_iter()
        .filter_map(|(name, v)| {
            v.filter(|v| !v.is_empty())
                .map(|v| format!("{name} {}", escape_quoted(&v.escape_debug().to_string())))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join("   "))
}

// -- admin API answers --
//
// These read the server's JSON as `Value` rather than typed structs: a field the server adds
// later should not break an older CLI, and a missing one prints as `-`.

/// `v[key]` as text, `-` when absent or not a string, with its control characters escaped:
/// every string of an answer can come from a token, an agent or an upstream (SR-118).
fn s(v: &Value, key: &str) -> String {
    escape_controls(v[key].as_str().unwrap_or("-"))
}

/// `v[key]` as it was sent, `-` when absent or not a string: for comparing, never for printing
/// (print [`s`]).
fn raw<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("-")
}

/// The strings of a JSON array, each escaped as [`s`] escapes.
fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(escape_controls)
        .collect()
}

/// A JSON value as compact JSON text for a reader, escaped as [`s`] escapes but for its
/// backslashes: JSON escapes only the C0 controls, and its own escapes already tell a
/// backslash from an escape.
pub(crate) fn json_text(v: &Value) -> String {
    escape_quoted(&v.to_string())
}

/// One line per audit entry.
///
/// Decisions, token issuance, lease and admin records print `ALLOW`/`DENY` and the reason as
/// they always did (the latter three name themselves in `server/tool`, e.g.
/// `attenuo/token.exchange`). The records that are not decisions but would read like one,
/// `tool_result`, `approval_request`, `approval_grant` and `search`, print their kind in place
/// of `ALLOW`/`DENY` and the details that matter for that kind.
///
/// Control characters are escaped: `server`, `tool` and the names in a record are the
/// caller's, and a terminal would act on them (SR-59).
pub(crate) fn fmt_audit_entry(e: &Value) -> String {
    // The fields are escaped as the line is built; this catches anything that was not, and
    // leaves the backslashes of those escapes alone.
    escape_quoted(&audit_entry_line(e))
}

/// Why the answer does not have the record of the entry `e`, when it does not: the entry is
/// stored sealed and the server did not open it. `record` is then its clear header, with tags for
/// the names and without most members. `None` for an entry in the clear and for an opened one.
fn unopened(e: &Value) -> Option<&'static str> {
    match e["content"].as_str() {
        Some("opened") => None,
        Some("key_unavailable") => Some("its key cannot be had now"),
        Some("key_withdrawn") => Some("its key was withdrawn"),
        Some("not_asked") => Some("the server did not ask for its key in this answer"),
        Some("not_opened") => {
            Some("it does not open under the log's keys, or the key service refuses its key alone")
        }
        None if e["record"]["sealed"].is_null() => None,
        _ => Some("the server did not open it"),
    }
}

fn audit_entry_line(e: &Value) -> String {
    let r = &e["record"];
    if let Some(why) = unopened(e) {
        let kind = r["kind"].as_str().unwrap_or("decision");
        let what = match kind {
            "tool_result" | "approval_request" | "approval_grant" | "search" => kind.to_string(),
            _ => format!("{:<5} {kind}", s(r, "decision").to_uppercase()),
        };
        return format!(
            "#{:<4} {}  {what}  (sealed: {why})  reason={}  id={}",
            e["seq"].as_u64().unwrap_or(0),
            s(r, "at"),
            s(r, "reason"),
            s(r, "id"),
        );
    }
    let agents = strs(&r["agents"]);
    // Admin actions have no delegation chain, so no agents.
    let who = if agents.is_empty() {
        "by".to_string()
    } else {
        format!("{} for", agents.join(" > "))
    };
    let seq = e["seq"].as_u64().unwrap_or(0);
    let kind = r["kind"].as_str().unwrap_or("decision");
    let detail = match kind {
        "tool_result" => {
            let res = &r["result"];
            let mut d = format!(
                "decision={}  label={} size={}",
                s(r, "decision_id"),
                s(res, "label"),
                res["size"]
                    .as_u64()
                    .map_or("-".to_string(), |n| n.to_string()),
            );
            if res["error"] == true {
                d.push_str(" error");
            }
            d
        }
        "approval_request" => {
            let a = &r["approval"];
            format!(
                "decision={}  approval={} expires={}",
                s(r, "decision_id"),
                s(a, "id"),
                s(a, "expires_at")
            )
        }
        "approval_grant" => {
            let a = &r["approval"];
            format!(
                "decision={}  approval={} outcome={} by={}",
                s(r, "decision_id"),
                s(a, "id"),
                s(a, "outcome"),
                s(a, "by")
            )
        }
        "search" => {
            let n = |key: &str| {
                r["search"][key]
                    .as_u64()
                    .map_or("-".to_string(), |n| n.to_string())
            };
            format!("evaluated={} permitted={}", n("evaluated"), n("permitted"))
        }
        _ => String::new(),
    };
    if detail.is_empty() {
        // The follow-up `deny` of a call stopped after its allow was recorded (ADR-0037
        // section 11) names that allow: the only `decision` record with a `decision_id`.
        let stops = match r["decision_id"].as_str() {
            Some(allow) if kind == "decision" => {
                format!("  stops allow {}", escape_controls(allow))
            }
            _ => String::new(),
        };
        return format!(
            "#{:<4} {}  {:<5} {}/{}  {} {}  reason={}{}  id={}",
            seq,
            s(r, "at"),
            s(r, "decision").to_uppercase(),
            s(r, "server"),
            s(r, "tool"),
            who,
            s(r, "originating_subject"),
            s(r, "reason"),
            stops,
            s(r, "id"),
        );
    }
    format!(
        "#{:<4} {}  {}  {}/{}  {} {}  {}  id={}",
        seq,
        s(r, "at"),
        kind,
        s(r, "server"),
        s(r, "tool"),
        who,
        s(r, "originating_subject"),
        detail,
        s(r, "id"),
    )
}

/// A lease's state as the registry sees it now: `active, expires ...`, `REVOKED ...`,
/// `expired ...`, or `unknown` for a lease the registry does not hold.
fn fmt_lease_state(l: &Value) -> String {
    if l["known"] == false {
        return "unknown to the lease registry".to_string();
    }
    if !l["revoked_at"].is_null() {
        return format!(
            "REVOKED {} ({})",
            s(l, "revoked_at"),
            escape_controls(l["revoke_reason"].as_str().unwrap_or("no reason"))
        );
    }
    if l["active"] == true {
        format!("active, expires {}", s(l, "expires_at"))
    } else {
        format!("expired {}", s(l, "expires_at"))
    }
}

/// A decision record's `budget` (ADR-0010) for `audit show`: the limits an allowed call was
/// charged against, with what each counter held afterwards, and for a `budget_exhausted` denial
/// the limit that refused it and what the call asked for. Empty when the record has neither.
/// Argument names come from tokens, so control characters are escaped.
fn fmt_record_budget(b: &Value) -> String {
    let n = |v: &Value, key: &str| v[key].as_u64().map_or("-".to_string(), |n| n.to_string());
    let limit = |v: &Value| {
        let arg = v["arg"]
            .as_str()
            .map_or(String::new(), |a| format!(" {}", escape_controls(a)));
        format!(
            "hop {} cap {}  {}{}",
            n(v, "hop"),
            n(v, "cap"),
            s(v, "kind"),
            arg
        )
    };
    let mut out = String::new();
    let charged = b["charged"].as_array().cloned().unwrap_or_default();
    if !charged.is_empty() {
        out.push_str("charged     (every limit the call drew on, and what it held afterwards)\n");
        for c in &charged {
            out.push_str(&format!(
                "  {}: {} of {}\n",
                limit(c),
                n(c, "used_after"),
                n(c, "max")
            ));
        }
    }
    let refused = &b["refused"];
    if refused.is_object() {
        out.push_str(&format!(
            "refused by  {}: {} of {} used, the call asked for {}\n",
            limit(refused),
            n(refused, "used"),
            n(refused, "max"),
            n(refused, "requested")
        ));
    }
    out
}

/// `audit show`: the entry line, then the record's details and its context
/// (`{entry, lease_states, covered_by_checkpoint, policy_reloaded_after}`). Of a sealed entry that
/// the server did not open, only what its clear header says.
pub(crate) fn render_entry_view(v: &Value) -> String {
    let e = &v["entry"];
    let r = &e["record"];
    let mut out = format!("{}\n", fmt_audit_entry(e));
    if let Some(why) = unopened(e) {
        out.push_str(&format!(
            "record      sealed and not opened: {why}. Only what the log keeps in the clear is \
             shown, and what is not shown is not known\n"
        ));
    } else if e["content"] == "opened" {
        out.push_str("record      stored sealed, opened by the server with the log's key\n");
    }
    out.push_str(&format!("kind        {}\n", s(r, "kind")));
    if let Some(chain) = r["chain_id"].as_str() {
        out.push_str(&format!("chain       {}\n", escape_controls(chain)));
    }
    let policies = strs(&r["policy_ids"]);
    if !policies.is_empty() {
        out.push_str(&format!("policies    {}\n", policies.join(", ")));
    }
    if r["dpop_bound"] == true {
        out.push_str("dpop        bound\n");
    }
    if r["cert_bound"] == true {
        out.push_str("certificate bound\n");
    }
    out.push_str(&fmt_record_budget(&r["budget"]));
    if let Some(until) = r["approval"]["blocked_until"].as_str() {
        // ADR-0029: an `approval_declined` decision names the declined approval.
        out.push_str(&format!(
            "declined    approval {}: asking again for this call is blocked until {}\n",
            s(&r["approval"], "id"),
            escape_controls(until)
        ));
    }
    out.push_str(&format!("hash        {}\n", s(e, "entry_hash")));
    out.push_str(&format!("prev hash   {}\n", s(e, "prev_hash")));
    let leases = v["lease_states"].as_array().cloned().unwrap_or_default();
    if leases.is_empty() {
        out.push_str("leases      (none)\n");
    } else {
        out.push_str("leases      (root first, as the registry sees them now)\n");
        for l in &leases {
            out.push_str(&format!("  {}  {}\n", s(l, "lease_id"), fmt_lease_state(l)));
        }
    }
    let cp = &v["covered_by_checkpoint"];
    if cp.is_null() {
        out.push_str(
            "checkpoint  none yet: the entry is newer than every checkpoint, only the hash chain covers it\n",
        );
    } else {
        out.push_str(&format!(
            "checkpoint  seq {} at {} (kid {}); `audit verify` checks its signature\n",
            json_text(&cp["seq"]),
            s(cp, "at"),
            s(cp, "kid")
        ));
    }
    match v["policy_reloaded_after"].as_u64() {
        Some(seq) => out.push_str(&format!(
            "policy      reloaded at seq {seq}, after this entry: the policy in force now may not be the one that decided\n"
        )),
        // The server leaves the member out when it cannot say.
        None if v.get("policy_reloaded_after").is_none() => out.push_str(
            "policy      not known whether it was reloaded since: the key to search the sealed records cannot be used\n",
        ),
        None => out.push_str("policy      not reloaded since this entry\n"),
    }
    out
}

/// The options a listing was given that its next page needs again (`--limit`, filters), as
/// ` --name value` each, values quoted for a POSIX shell when they need it, for the hint that
/// names the next page's command. Options without a value are left out.
pub(crate) fn repeat_flags(flags: &[(&str, Option<String>)]) -> String {
    let mut out = String::new();
    for (name, value) in flags {
        if let Some(v) = value {
            out.push_str(&format!(" {name} {}", shell_word(v)));
        }
    }
    out
}

/// `s` as one POSIX shell word: as it is when it has only safe characters, else in single
/// quotes.
fn shell_word(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "-_.:/@%+=,".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// `audit checkpoints`: one line per stored checkpoint, newest first, and how to page on.
/// `flags` are the options to repeat on the next page ([`repeat_flags`]).
pub(crate) fn render_checkpoints(v: &Value, flags: &str) -> String {
    let cps = v["checkpoints"].as_array().cloned().unwrap_or_default();
    if cps.is_empty() {
        return "no checkpoints stored\n".to_string();
    }
    let mut out = String::new();
    for c in &cps {
        out.push_str(&format!(
            "seq {:<6} {}  kid {}  head {}\n",
            json_text(&c["seq"]),
            s(c, "at"),
            s(c, "kid"),
            s(c, "head_hash")
        ));
    }
    if let Some(next) = v["next_cursor"].as_str() {
        out.push_str(&format!(
            "older: audit checkpoints{flags} --cursor {}\n",
            escape_controls(next)
        ));
    }
    out
}

/// The leases of `tree` whose issuance record does not open, and why (`agents_unopened`).
fn agents_unopened(tree: &Value) -> impl Iterator<Item = (&str, &str)> {
    let listed = tree["agents_unopened"].as_array().into_iter().flatten();
    listed.map(|e| (raw(e, "lease_id"), raw(e, "unopened")))
}

/// One lease of `tree`: id, agent, state and the audit seq that issued it.
fn fmt_tree_node(n: &Value, tree: &Value) -> String {
    // The record that issued the lease is there, and is sealed.
    let unopened = tree["keys_unavailable"] == true
        || agents_unopened(tree).any(|(lease, _)| lease == raw(n, "lease_id"));
    let unknown = match unopened && !n["issued_seq"].is_null() {
        true => "(agent sealed)",
        false => "(agent unknown)",
    };
    let issued = n["issued_seq"]
        .as_u64()
        .map(|seq| format!("  issued #{seq}"))
        .unwrap_or_default();
    format!(
        "{}  {}  {}{issued}",
        s(n, "lease_id"),
        escape_controls(n["agent"].as_str().unwrap_or(unknown)),
        fmt_lease_state(n)
    )
}

/// A JSON number as text, `-` when absent or null.
fn num(v: &Value) -> String {
    if v.is_null() {
        "-".to_string()
    } else {
        json_text(v)
    }
}

/// The lines a lease tree node's `budget` adds under it: `limits not recorded` for a lease
/// issued by a server that did not keep its limits, then one `limit` line per limit
/// (`<server>/<tool> <kind> [<arg>] <used>/<max> (<remaining> left)`, with the number of
/// values seen for `calls_per`), then one `usage` line per destructive tool on a run's root
/// lease. Nothing for a `null` budget.
pub(crate) fn fmt_budget(b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if b.is_null() {
        return out;
    }
    if b["recorded"] == false {
        out.push("limits not recorded".to_string());
    }
    for l in b["limits"].as_array().into_iter().flatten() {
        let target = match (l["server"].as_str(), l["tool"].as_str()) {
            (Some(server), Some(tool)) => format!("{server}/{tool}"),
            _ => format!("cap {}", num(&l["cap"])),
        };
        let mut line = format!("limit {target} {}", s(l, "kind"));
        if let Some(arg) = l["arg"].as_str() {
            // A child chooses the names of the limits it adds: escape control characters so
            // a name cannot drive the terminal (SR-59; tokens with one are refused since).
            line.push_str(&format!(" {}", arg.escape_debug()));
        }
        let values = (l["kind"] == "calls_per").then(|| format!("{} values", num(&l["values"])));
        if l["max"].is_null() {
            line.push_str(&format!(" {} used", num(&l["used"])));
            if let Some(v) = values {
                line.push_str(&format!(" ({v})"));
            }
        } else {
            let mut paren = format!("{} left", num(&l["remaining"]));
            if let Some(v) = values {
                paren.push_str(&format!(", {v}"));
            }
            line.push_str(&format!(
                " {}/{} ({paren})",
                num(&l["used"]),
                num(&l["max"])
            ));
        }
        out.push(line);
    }
    for u in b["usage"].as_array().into_iter().flatten() {
        out.push(format!(
            "usage {}: {} calls, amount {}, {} destinations",
            s(u, "tool"),
            num(&u["calls"]),
            num(&u["amount"]),
            num(&u["destinations"])
        ));
    }
    out
}

/// The lines of a lease tree's `user_windows` (run limits phase 3): one per tool and window
/// kind, `window <kind> <start> <tool>: <calls> calls, amount <amount>`, then a note when the
/// list was cut short. `null` (a run issued before the server kept issuers) is one line saying
/// so; an empty list is no line.
fn fmt_user_windows(w: &Value) -> Vec<String> {
    if w.is_null() {
        return vec!["user windows not recorded (lease issued before schema version 4)".into()];
    }
    let mut out: Vec<String> = w["windows"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            format!(
                "window {} {} {}: {} calls, amount {}",
                s(e, "kind"),
                s(e, "start"),
                s(e, "tool").escape_debug(),
                num(&e["calls"]),
                num(&e["amount"])
            )
        })
        .collect();
    if w["truncated"] == true {
        out.push(format!("user windows truncated: only {} listed", out.len()));
    }
    out
}

type Children<'a> = std::collections::BTreeMap<&'a str, Vec<&'a Value>>;

/// The budget lines of tree node `n`, whose children are drawn below it at `deeper`; a `│`
/// keeps the line down to its first child unbroken. The run's root node also gets the
/// `user_windows` lines (`windows`, `None` for any other node).
fn tree_budget(
    out: &mut String,
    n: &Value,
    deeper: &str,
    children: &Children,
    windows: Option<&Value>,
) {
    let has_kids = children.contains_key(raw(n, "lease_id"));
    let mut lines = fmt_budget(&n["budget"]);
    lines.extend(windows.map(fmt_user_windows).unwrap_or_default());
    for line in lines {
        out.push_str(&format!(
            "{deeper}{}{line}\n",
            if has_kids { "│    " } else { "     " }
        ));
    }
}

/// `lease tree`: the ancestors nearest first, then the lease and its descendants drawn as a
/// tree, then what a revoke would change. Each lease with a `budget` has its limit and usage
/// lines under it, indented to stay inside its branch, and the run's root lease (the last
/// ancestor, or the first node when there is none) has the user's window lines after them. When
/// the server could not read what it keeps sealed (`keys_unavailable`, `agents_unopened`), a line
/// says so.
pub(crate) fn render_lease_tree(v: &Value) -> String {
    let root = raw(v, "root");
    // Some of what the server keeps sealed is missing here: nothing may be said of why.
    let keys_unavailable = v["keys_unavailable"] == true;
    // A server older than `user_windows` sends no member: no lines, not "not recorded".
    let windows = |n: &Value| {
        v.get("user_windows")
            .filter(|w| raw(n, "lease_id") == root && !(keys_unavailable && w.is_null()))
    };
    let nodes = v["nodes"].as_array().cloned().unwrap_or_default();
    let mut out = String::new();
    let ancestors = v["ancestors"].as_array().cloned().unwrap_or_default();
    if ancestors.is_empty() {
        out.push_str("root lease (no ancestors)\n");
    } else {
        out.push_str(&format!(
            "ancestors (nearest first, chain root {})\n",
            s(v, "root")
        ));
        for a in &ancestors {
            out.push_str(&format!("  {}\n", fmt_tree_node(a, v)));
            let mut lines = fmt_budget(&a["budget"]);
            lines.extend(windows(a).map(fmt_user_windows).unwrap_or_default());
            for line in lines {
                out.push_str(&format!("       {line}\n"));
            }
        }
    }
    // Breadth-first order puts every parent before its children, so a parent-to-children
    // map drawn from the first node reaches every listed lease.
    let mut children: Children = Default::default();
    for n in nodes.iter().skip(1) {
        children.entry(raw(n, "parent")).or_default().push(n);
    }
    fn draw(out: &mut String, n: &Value, prefix: &str, children: &Children, tree: &Value) {
        let kids = children
            .get(raw(n, "lease_id"))
            .cloned()
            .unwrap_or_default();
        for (i, k) in kids.iter().enumerate() {
            let last = i + 1 == kids.len();
            out.push_str(&format!(
                "{prefix}{}{}\n",
                if last { "└─ " } else { "├─ " },
                fmt_tree_node(k, tree)
            ));
            let deeper = format!("{prefix}{}", if last { "   " } else { "│  " });
            tree_budget(out, k, &deeper, children, None);
            draw(out, k, &deeper, children, tree);
        }
    }
    if let Some(first) = nodes.first() {
        out.push_str(&format!("{}\n", fmt_tree_node(first, v)));
        tree_budget(&mut out, first, "", &children, windows(first));
        draw(&mut out, first, "", &children, v);
    }
    if keys_unavailable {
        out.push_str(
            "sealed: a key cannot be used now, so an agent, a limit or a window that is not shown is not known\n",
        );
    }
    for (why, says) in [
        ("key_withdrawn", "their key was withdrawn"),
        (
            "not_opened",
            "they do not open under the log's keys, or the key service refuses their key alone",
        ),
    ] {
        let leases = agents_unopened(v).filter(|(_, w)| *w == why).count();
        if leases > 0 {
            out.push_str(&format!(
                "sealed: the agents of {leases} lease(s) are not known: the records that issued them were not opened: {says}\n"
            ));
        }
    }
    out.push_str(&format!(
        "would revoke {} lease(s) if revoked now\n",
        json_text(&v["would_revoke"])
    ));
    if v["truncated"] == true {
        out.push_str(&format!(
            "truncated: only {} leases listed (raise --max-nodes); `would revoke` counts the whole subtree\n",
            nodes.len()
        ));
    }
    out
}

/// `budget refund`: what was given back and the audit record that says so.
pub(crate) fn render_refund(v: &Value) -> String {
    let audit = match v["audit_id"].as_str() {
        Some(id) => escape_controls(id),
        None => "- (the refund stands, but its audit record was not written; see the server log)"
            .to_string(),
    };
    format!(
        "decision  {}\nrefunded  {} limit counter(s)\nreason    {}\naudit     {audit}\n",
        s(v, "decision_id"),
        num(&v["refunded"]),
        s(v, "reason"),
    )
}

/// A line for each connection that went, with what becomes of its login at the tool.
fn connections_gone(all: &Value) -> String {
    let line = |c: &Value| {
        let tool = match c["tool_is_asked"].as_bool() {
            Some(true) => "the tool is asked to end the login",
            Some(false) => "the tool is not asked to end the login",
            None => "the tool may be asked later to end the login",
        };
        format!("  {}  {}: {tool}\n", s(c, "id"), s(c, "provider"))
    };
    all.as_array().into_iter().flatten().map(line).collect()
}

/// `connection delete`, when the server cannot say that all have gone: the member `connections` of
/// its error.
pub(crate) fn render_connections_left(v: &Value) -> String {
    let left = match v["left"].as_u64() {
        Some(n) => format!("{n} connection(s) of which it is not known whose they are"),
        None => "not known".to_owned(),
    };
    let audit = match v["audit_id"].as_str() {
        Some(id) => escape_controls(id),
        None => "- (its audit record was not written; see the server log)".to_owned(),
    };
    format!(
        "deleted   {} connection(s)\n{}left      {left}\naudit     {audit}",
        num(&v["deleted"]),
        connections_gone(&v["gone"]),
    )
}

/// `connection delete`: what ended, each connection with what becomes of its login at the tool, and
/// the audit record.
pub(crate) fn render_connections_deleted(v: &Value) -> String {
    let audit = match v["audit_id"].as_str() {
        Some(id) => escape_controls(id),
        None => "- (the delete stands, but its audit record was not written; see the server log)"
            .to_string(),
    };
    let unknown = match v["issuer_in_force"].as_bool() {
        Some(false) => " (no [[connect.sign_in]] entry of the server has this issuer)",
        _ => "",
    };
    let mut out = format!(
        "user      {}\nissuer    {}{unknown}\nsessions  {} page session(s) ended\n\
         deleted   {} connection(s)\n",
        s(v, "user_key"),
        s(v, "issuer"),
        num(&v["page_sessions_ended"]),
        num(&v["deleted"]),
    );
    out.push_str(&connections_gone(&v["connections"]));
    out.push_str(&format!(
        "reason    {}\naudit     {audit}\n",
        s(v, "reason")
    ));
    out
}

/// `lease revoke --user/--chain-id/--session [--preview]`: the selector (for a session, its
/// audit tag and the chains it resolved to), the counts, then one line per revoked lease (the
/// matches first, then the cascade), and the audit record.
pub(crate) fn render_selector_revocation(v: &Value) -> String {
    let preview = v["preview"].as_bool().unwrap_or(false);
    let sel = &v["selector"];
    let session = sel["session_tag"].as_str();
    let selector = match (session, sel.as_object().and_then(|o| o.iter().next())) {
        (Some(tag), _) => format!("session {}", escape_controls(tag)),
        (None, Some((k, val))) => format!(
            "{} {}",
            escape_controls(k),
            escape_controls(val.as_str().unwrap_or("-"))
        ),
        (None, None) => "-".to_string(),
    };
    let mut out = String::new();
    if preview {
        out.push_str("preview: nothing was changed\n");
    }
    out.push_str(&format!("selector  {selector}\n"));
    if session.is_some() {
        let chains = strs(&sel["chain_ids"]);
        if chains.is_empty() {
            out.push_str("chains    none recorded for this session\n");
        } else {
            out.push_str(&format!("chains    {}\n", chains.join(", ")));
        }
    }
    out.push_str(&format!(
        "matched   {} lease(s)\n",
        num(&v["matched_count"])
    ));
    let verb = if preview { "would revoke" } else { "revoked" };
    out.push_str(&format!("{verb} {} lease(s)\n", num(&v["revoked_count"])));
    for id in v["revoked"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {}\n",
            escape_controls(id.as_str().unwrap_or("-"))
        ));
    }
    if v["truncated"].as_bool().unwrap_or(false) {
        out.push_str("  (list cut short; the counts are complete, see --json)\n");
    }
    if !preview {
        out.push_str(&format!("reason    {}\n", s(v, "reason")));
        let audit = match v["audit_id"].as_str() {
            Some(id) => escape_controls(id),
            None => "- (the revocation stands, but its audit record was not written; see the \
                     server log)"
                .to_string(),
        };
        out.push_str(&format!("audit     {audit}\n"));
    }
    out
}

/// `approval list`: one line per approval, newest first. `flags` are the filters and
/// `--limit` to repeat on the next page ([`repeat_flags`]).
pub(crate) fn render_approvals(v: &Value, flags: &str) -> String {
    let list = v["approvals"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return "no approvals\n".to_string();
    }
    let mut out = String::new();
    for a in &list {
        let state = if a["expired"] == true && matches!(raw(a, "state"), "pending" | "granted") {
            format!("{} (expired)", s(a, "state"))
        } else {
            s(a, "state")
        };
        out.push_str(&format!(
            "{}  {:<18} {}/{}  run {}  expires {}  holder {}\n",
            s(a, "approval_id"),
            state,
            s(&a["call"], "server"),
            s(&a["call"], "tool"),
            s(a, "chain_id"),
            s(a, "expires_at"),
            s(&a["binding"], "kind"),
        ));
        out.push_str(&same_call_waiting(a, "  "));
    }
    if let Some(next) = v["next_cursor"].as_str() {
        out.push_str(&format!(
            "more: approval list{flags} --cursor {}, or --all\n",
            escape_controls(next)
        ));
    }
    out
}

/// Who can consume an approval (`binding`, ADR-0027): the holder binding of the request that
/// asked for it.
fn holder_text(a: &Value) -> String {
    let b = &a["binding"];
    match b["kind"].as_str() {
        Some("none") => {
            "any request of the hop (asked for without a DPoP key or certificate)".into()
        }
        Some("dpop") => format!("DPoP key {}", s(b, "thumbprint")),
        Some("certificate") => format!("TLS client certificate {}", s(b, "thumbprint")),
        _ => "-".into(),
    }
}

/// The warning for `same_call_waiting`: other live approvals of the same hop and call, asked
/// for by a different holder. Granting the wrong one lets the other holder through.
fn same_call_waiting(a: &Value, indent: &str) -> String {
    let ids = strs(&a["same_call_waiting"]);
    if ids.is_empty() {
        return String::new();
    }
    format!(
        "{indent}! another approval for the same call is waiting, asked by a different holder: \
         {}\n{indent}  check `holder` before granting\n",
        ids.join(", ")
    )
}

/// `approval show` (and the answer to `grant` / `decline`): the exact call the approval is
/// for, the run's labels, and its state.
pub(crate) fn render_approval(a: &Value) -> String {
    let mut out = format!(
        "approval   {}\nstate      {}{}\ncall       {}/{}\narguments  {}\ncall hash  {}\n",
        s(a, "approval_id"),
        s(a, "state"),
        if a["expired"] == true {
            " (expired)"
        } else {
            ""
        },
        s(&a["call"], "server"),
        s(&a["call"], "tool"),
        json_text(&a["call"]["arguments"]),
        s(a, "call_hash"),
    );
    out.push_str(&format!(
        "user       {} ({})\nagents     {}\nrun        {}\nlease      {}\n",
        s(a, "subject"),
        s(a, "issuer"),
        strs(&a["agents"]).join(" > "),
        s(a, "chain_id"),
        s(a, "lease"),
    ));
    out.push_str(&format!("holder     {}\n", holder_text(a)));
    out.push_str(&same_call_waiting(a, ""));
    let labels = a["labels"].as_array().cloned().unwrap_or_default();
    if labels.is_empty() {
        out.push_str("labels     none\n");
    } else {
        for (i, l) in labels.iter().enumerate() {
            out.push_str(&format!(
                "{}{} (audit seq {})\n",
                if i == 0 { "labels     " } else { "           " },
                s(l, "source"),
                json_text(&l["seq"]),
            ));
        }
    }
    out.push_str(&untrusted_text(a));
    out.push_str(&format!(
        "created    {}\nexpires    {}\n",
        s(a, "created_at"),
        s(a, "expires_at")
    ));
    if a["approver"].is_object() {
        out.push_str(&format!(
            "decided    {} by {} ({}, {})\n",
            s(a, "decided_at"),
            s(&a["approver"], "subject"),
            s(&a["approver"], "by"),
            s(&a["approver"], "method"),
        ));
    }
    if a["consumed_by"].is_string() {
        out.push_str(&format!("used by    decision {}\n", s(a, "consumed_by")));
    }
    out
}

/// What the approval says of the arguments that count as untrusted, and whether the server
/// checked all that the run has read. Nothing when there is nothing to say.
fn untrusted_text(a: &Value) -> String {
    let mut named = Vec::new();
    for u in a["untrusted_args"].as_array().into_iter().flatten() {
        let arg = s(u, "arg");
        if !named.contains(&arg) {
            named.push(arg);
        }
    }
    let more = a["untrusted_args_left_out"].as_u64().unwrap_or(0);
    if more > 0 {
        named.push(format!("and {more} more, not named here"));
    }
    let mut out = String::new();
    if !named.is_empty() {
        out.push_str(&format!("untrusted  {}\n", named.join(", ")));
    }
    if a["index_incomplete"] == true {
        out.push_str(
            "unchecked  the server did not check all that this run has read: an argument may \
             carry untrusted text that is not named here\n",
        );
    }
    out
}

/// `policy show`: what the server has loaded, then each policy's text.
pub(crate) fn render_policies(v: &Value) -> String {
    let ids = strs(&v["policy_ids"]);
    let mut out = format!(
        "path       {}\nsha256     {}\nloaded at  {}\npolicies   {}: {}\n",
        escape_controls(v["path"].as_str().unwrap_or("(no policy file configured)")),
        s(v, "sha256"),
        s(v, "loaded_at"),
        ids.len(),
        ids.join(", ")
    );
    for w in strs(&v["warnings"]) {
        out.push_str(&format!("warning: {w}\n"));
    }
    for p in v["policies"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\n// {}\n{}\n",
            s(p, "id"),
            // The policy file runs over many lines: only its line breaks and tabs are kept.
            escape_controls_keep_lines(p["text"].as_str().unwrap_or("-")).trim_end()
        ));
    }
    out
}

/// The line of `policy lint` and `policy check` on the policy whose cost grows fastest with the
/// size of an argument.
pub(crate) fn heaviest_policy(path: &str, id: &str, units_per_byte: u64) -> String {
    format!(
        "{path}: heaviest policy {}: {units_per_byte} units for each byte of an argument (the \
         policies of a call may cost {})\n",
        escape_controls(id),
        attenuo_policy::MAX_POLICY_COST
    )
}

/// `policy check`: the lint issues as `path:line:col: severity[stage] (id): message`, as
/// `policy lint` prints them, then whether a reload would succeed.
pub(crate) fn render_policy_check(v: &Value) -> String {
    let path = s(v, "path");
    let mut out = String::new();
    for i in v["issues"].as_array().into_iter().flatten() {
        let loc = match (i["line"].as_u64(), i["column"].as_u64()) {
            (Some(l), Some(c)) => format!("{path}:{l}:{c}"),
            _ => path.to_string(),
        };
        let id = i["policy_id"]
            .as_str()
            .map(|p| format!(" ({})", escape_controls(p)))
            .unwrap_or_default();
        out.push_str(&format!(
            "{loc}: {}[{}]{id}: {}\n",
            s(i, "severity"),
            s(i, "stage"),
            s(i, "message")
        ));
    }
    let n = strs(&v["policy_ids"]).len();
    out.push_str(&format!(
        "{path}: {n} polic{}, {} error(s), {} warning(s)\n",
        if n == 1 { "y" } else { "ies" },
        json_text(&v["error_count"]),
        json_text(&v["warning_count"])
    ));
    let heaviest = &v["heaviest_policy"];
    let id = heaviest["policy_id"].as_str();
    if let (Some(id), Some(units)) = (id, heaviest["units_per_byte"].as_u64()) {
        out.push_str(&heaviest_policy(&path, id, units));
    }
    let differs = if v["differs_from_loaded"] == true {
        "differs from the loaded policy set"
    } else {
        "same as the loaded policy set"
    };
    out.push_str(&format!("on disk sha256 {} ({differs})\n", s(v, "sha256")));
    out.push_str(if v["ok"] == true {
        "a reload would succeed\n"
    } else {
        "a reload would FAIL: the server keeps the loaded set\n"
    });
    out
}

/// `policy evaluate`: the decision, its reason and policies, and what the dry run left out.
pub(crate) fn render_evaluation(v: &Value) -> String {
    let mut out = format!("{}  {}\n", s(v, "decision").to_uppercase(), s(v, "reason"));
    let pols = strs(&v["policy_ids"]);
    if !pols.is_empty() {
        out.push_str(&format!("policies     {}\n", pols.join(", ")));
    }
    let source = match raw(v, "chain_source") {
        "token" if v["token_expired"] == true => {
            "token (expired; verified as of its last valid second)"
        }
        "token" => "token",
        "admin_supplied" => "admin supplied (shape checked only, not shown to be issued here)",
        other => other,
    };
    out.push_str(&format!("chain from   {}\n", escape_controls(source)));
    out.push_str(&format!(
        "lease check  {} (dry run: nothing audited)\n",
        s(v, "lease_check")
    ));
    for d in v["diagnostics"].as_array().into_iter().flatten() {
        match d.as_str() {
            Some(text) => out.push_str(&format!("diagnostic: {}\n", escape_controls(text))),
            None => out.push_str(&format!("diagnostic: {}\n", json_text(d))),
        }
    }
    out
}

/// The answer of `POST /admin/agents/reload` (`attenuo admin agent reload`): a summary line
/// per list, each id added, removed or changed, and the sections that need a restart. The
/// warnings go to stderr ([`agents_reload_warnings`]).
pub(crate) fn render_agents_reload(v: &Value) -> String {
    let ids = |list: &Value, key: &str| -> Vec<String> {
        list[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(escape_controls))
            .collect()
    };
    let mut out = String::new();
    let mut lines = String::new();
    for (key, what) in [("agents", "agent"), ("peps", "pep")] {
        let list = &v[key];
        let (added, removed, changed) = (
            ids(list, "added"),
            ids(list, "removed"),
            ids(list, "changed"),
        );
        out.push_str(&format!(
            "{key}: {} in force, {} added, {} removed, {} changed\n",
            list["count"].as_u64().unwrap_or_default(),
            added.len(),
            removed.len(),
            changed.len()
        ));
        for (verb, list) in [
            ("added", &added),
            ("removed", &removed),
            ("changed", &changed),
        ] {
            for id in list {
                lines.push_str(&format!("  {verb:<8} {what:<5} {id}\n"));
            }
        }
    }
    out.push_str(&lines);
    let restart: Vec<String> = v["restart_needed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(escape_controls))
        .collect();
    if !restart.is_empty() {
        out.push_str(&format!(
            "not reloaded, differ from the running config (restart to apply): {}\n",
            restart.join(", ")
        ));
    }
    out
}

/// The answer of `POST /admin/keys/reload` (`attenuo admin key reload`): the signing key id
/// before and after, the verifying key ids, each id added or removed, and the sections that
/// need a restart. Key ids only: the answer holds no key. What stays keyed by the startup key
/// and the warnings go to stderr ([`keys_reload_warnings`]).
pub(crate) fn render_keys_reload(v: &Value) -> String {
    let strs = |key: &str| -> Vec<String> {
        v[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(escape_controls))
            .collect()
    };
    let one = |key: &str| escape_controls(v[key].as_str().unwrap_or("-"));
    let (signing, before) = (one("signing_kid"), one("previous_signing_kid"));
    let mut withdrawn = String::new();
    if let Some(withdrawal) = v.get("withdrawal") {
        let kids: Vec<&str> = withdrawal["withdrawn"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        withdrawn = format!("delegated token keys withdrawn: {}\n", kids.len());
        for kid in kids {
            withdrawn.push_str(&format!("  withdrawn {}\n", escape_controls(kid)));
        }
    }
    let mut out = if v["changed"].as_bool() == Some(false) {
        format!("signing key: {signing} (unchanged)\n")
    } else if signing == before {
        format!("signing key: {signing} (kept)\n")
    } else {
        format!("signing key: {before} -> {signing}\n")
    };
    let (kids, added, removed) = (strs("verifying_kids"), strs("added"), strs("removed"));
    out.push_str(&format!(
        "verifying keys: {} in force, {} added, {} removed\n",
        kids.len(),
        added.len(),
        removed.len()
    ));
    for (verb, list) in [("added", &added), ("removed", &removed)] {
        for kid in list {
            out.push_str(&format!("  {verb:<8} {kid}\n"));
        }
    }
    // Sent only when a key was or is for the audit log only. Those are among the keys counted
    // above and verify no token.
    if v.get("audit_only_kids").is_some() {
        let kids = strs("audit_only_kids");
        out.push_str(&format!(
            "for the audit log only, verifying no token: {}\n",
            kids.len()
        ));
        for kid in kids {
            out.push_str(&format!("  log only {kid}\n"));
        }
    }
    out.push_str(&format!(
        "audit checkpoints signed by: {}\n",
        one("audit_signing_kid")
    ));
    // Only where delegated keys sign the tokens; null while none does.
    if let Some(kid) = v.get("token_signing_kid") {
        let kid = kid.as_str().map_or_else(
            || "no key yet (requests for tokens are refused until there is one)".to_owned(),
            escape_controls,
        );
        out.push_str(&format!("tokens signed by: {kid}\n"));
    }
    // Named only when the reload changed it; null is no limit.
    if let Some(limit) = v.get("max_signatures_per_second") {
        let shown = |l: &Value| l.as_u64().map_or("no limit".to_owned(), |l| l.to_string());
        out.push_str(&format!(
            "signatures a second asked of the key service, at most: {} -> {}\n",
            shown(&v["previous_max_signatures_per_second"]),
            shown(limit)
        ));
    }
    let restart = strs("restart_needed");
    if !restart.is_empty() {
        out.push_str(&format!(
            "not reloaded, differ from the running config (restart to apply): {}\n",
            restart.join(", ")
        ));
    }
    withdrawn + &out
}

/// The answer of `POST /admin/tls/reload` (`attenuo admin tls reload`): the SHA-256 of the
/// certificate before and after, its validity dates and the length of its chain.
pub(crate) fn render_tls_reload(v: &Value) -> String {
    // The main listener's certificate (`[server.tls]`) at the top level, when the server has
    // one; the console's (`[admin_ui.tls]`) under `admin_ui`, and that of the identity provider's
    // listener (`[admin_ui.scim.tls]`) under `admin_ui_scim`, when it has them.
    let mut out = String::new();
    if v.get("certificate_sha256").is_some() {
        out.push_str(&render_one_certificate(v, ""));
    }
    for (member, prefix) in [("admin_ui", "console "), ("admin_ui_scim", "scim ")] {
        if let Some(cert) = v.get(member).filter(|c| c.is_object()) {
            out.push_str(&render_one_certificate(cert, prefix));
        }
    }
    out
}

/// The lines of one listener's reloaded certificate, each line starting with `prefix`.
fn render_one_certificate(v: &Value, prefix: &str) -> String {
    let one = |key: &str| escape_controls(v[key].as_str().unwrap_or("-"));
    let (now, before) = (
        one("certificate_sha256"),
        one("previous_certificate_sha256"),
    );
    let mut out = if v["changed"].as_bool() == Some(false) {
        format!("{prefix}certificate (sha256): {now} (unchanged)\n")
    } else {
        format!("{prefix}certificate (sha256): {before} -> {now}\n")
    };
    out.push_str(&format!(
        "{prefix}valid from {} until {}\n",
        one("not_before"),
        one("not_after")
    ));
    out.push_str(&format!(
        "{prefix}chain: {} certificate(s); new connections use it, open ones keep the old one\n",
        v["chain_length"].as_u64().unwrap_or_default()
    ));
    out
}

/// Why the reload that came after a withdrawal of the delegated token keys was refused; `None`
/// when it was made. The answer is a 200 then, since the withdrawal was made.
pub(crate) fn keys_reload_refused(v: &Value) -> Option<String> {
    let refused = v.get("refused")?;
    let part = |key: &str| escape_controls(refused[key].as_str().unwrap_or("-"));
    Some(format!(
        "the delegated token keys were withdrawn, and the keys reload after it was refused \
         ({}): {}",
        part("error"),
        part("detail")
    ))
}

/// The warnings of an agents or keys reload, one `warning:` line each, for stderr: those about
/// what is now in force (`warnings`), then those about the file's own settings, which a restart
/// would apply (`restart_warnings`). Empty when there are none.
/// The stderr lines of `attenuo admin key reload`, in both modes: one `warning:` line for
/// what stays keyed by the startup key (`kept_until_restart`), then the answer's `warnings`.
pub(crate) fn keys_reload_warnings(v: &Value) -> String {
    let kept: Vec<String> = v["kept_until_restart"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(escape_controls))
        .collect();
    let mut out = String::new();
    if let Some(withdrawal) = v.get("withdrawal") {
        if withdrawal["read_failed"] == true {
            out.push_str(
                "warning: a row of the delegated token keys could not be read; it was withdrawn \
                 too\n",
            );
        }
        if withdrawal["audit_id"].is_null() {
            out.push_str(
                "warning: the withdrawal has no audit record, which could not be written; the \
                 server's log has it\n",
            );
        }
    }
    if !kept.is_empty() {
        out.push_str(&format!(
            "warning: still keyed by the startup key (restart to re-key): {}\n",
            kept.join(", ")
        ));
    }
    out.push_str(&agents_reload_warnings(v));
    out
}

pub(crate) fn agents_reload_warnings(v: &Value) -> String {
    let mut out = String::new();
    for w in ["warnings", "restart_warnings"]
        .iter()
        .flat_map(|k| v[*k].as_array().into_iter().flatten())
    {
        out.push_str(&format!(
            "warning: {}\n",
            escape_controls(w.as_str().unwrap_or_default())
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    /// `policy check` names the heaviest policy when the answer has one.
    #[test]
    fn policy_check_names_the_heaviest_policy() {
        let mut answer = serde_json::json!({
            "path": "p.cedar", "sha256": "ab", "differs_from_loaded": false, "ok": true,
            "error_count": 0, "warning_count": 0, "issues": [], "policy_ids": ["scan"],
            "heaviest_policy": {"policy_id": "scan\u{1b}", "units_per_byte": 7},
        });
        let line = "p.cedar: heaviest policy scan\\u{1b}: 7 units for each byte of an argument \
                    (the policies of a call may cost 1000000000)\n";
        let text = render_policy_check(&answer);
        assert!(text.contains(line), "{text}");
        answer["heaviest_policy"] = Value::Null;
        assert!(!render_policy_check(&answer).contains("heaviest"));
    }

    /// An entry as `GET /admin/audit` returns it, with `extra` merged into the record.
    fn entry(seq: u64, kind: &str, extra: Value) -> Value {
        let mut record = json!({
            "id": "rec1", "at": "2026-10-24T10:00:00Z", "kind": kind, "decision": "allow",
            "reason": "r", "originating_subject": "alice", "agents": ["planner", "coder"],
            "server": "github", "tool": "read_file"});
        for (k, v) in extra.as_object().unwrap() {
            record[k] = v.clone();
        }
        json!({"seq": seq, "record": record})
    }

    /// Without `admin_ui` the reload renders as it always did; with it, the console's lines
    /// follow, each marked `console`; with the console alone, only its lines. Those of the
    /// identity provider's listener come last, each marked `scim`.
    #[test]
    fn tls_reload_renders_each_listener() {
        let cert = |sha: &str| {
            serde_json::json!({
                "changed": true,
                "certificate_sha256": sha,
                "previous_certificate_sha256": "old",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "chain_length": 2,
            })
        };
        let main = cert("new");
        let text = render_tls_reload(&main);
        assert_eq!(
            text,
            "certificate (sha256): old -> new\nvalid from 2026-01-01T00:00:00Z until \
             2027-01-01T00:00:00Z\nchain: 2 certificate(s); new connections use it, open ones \
             keep the old one\n"
        );
        let mut both = main.clone();
        both["admin_ui"] = cert("console-new");
        let text = render_tls_reload(&both);
        assert!(
            text.starts_with("certificate (sha256): old -> new\n"),
            "{text}"
        );
        assert!(
            text.contains("\nconsole certificate (sha256): old -> console-new\n"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 6, "{text}");
        let alone = serde_json::json!({"admin_ui": cert("c"), "audit_id": "x"});
        let text = render_tls_reload(&alone);
        assert!(
            text.starts_with("console certificate (sha256): old -> c\n"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 3, "{text}");
        both["admin_ui_scim"] = cert("scim-new");
        let text = render_tls_reload(&both);
        assert!(
            text.contains("\nscim certificate (sha256): old -> scim-new\n"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 9, "{text}");
    }
    #[test]
    fn decision_line_is_unchanged_with_or_without_a_kind() {
        let want = "#4    2026-10-24T10:00:00Z  ALLOW github/read_file  planner > coder for alice  reason=policy_allow  id=rec1";
        let with = entry(4, "decision", json!({"reason": "policy_allow"}));
        assert_eq!(fmt_audit_entry(&with), want);
        let mut without = with.clone();
        without["record"].as_object_mut().unwrap().remove("kind");
        assert_eq!(fmt_audit_entry(&without), want);
    }

    #[test]
    fn a_follow_up_line_names_the_allow_it_stops() {
        let e = entry(
            6,
            "decision",
            json!({"decision": "deny", "reason": "lease_revoked", "decision_id": "allow1"}),
        );
        assert_eq!(
            fmt_audit_entry(&e),
            "#6    2026-10-24T10:00:00Z  DENY  github/read_file  planner > coder for alice  reason=lease_revoked  stops allow allow1  id=rec1"
        );
        let view = render_entry_view(&json!({"entry": e}));
        assert!(view.starts_with(&fmt_audit_entry(&e)), "{view}");
    }

    #[test]
    fn tool_result_line_names_kind_decision_label_and_size() {
        let e = entry(
            5,
            "tool_result",
            json!({"reason": "tool_result", "decision_id": "dec1",
                   "result": {"digest": "ab", "size": 149, "label": "untrusted", "fingerprints": 0}}),
        );
        assert_eq!(
            fmt_audit_entry(&e),
            "#5    2026-10-24T10:00:00Z  tool_result  github/read_file  planner > coder for alice  decision=dec1  label=untrusted size=149  id=rec1"
        );
        let mut err = e.clone();
        err["record"]["result"]["error"] = json!(true);
        assert!(fmt_audit_entry(&err).contains("size=149 error  id="));
    }

    #[test]
    fn approval_request_line_names_approval_and_expiry() {
        let e = entry(
            6,
            "approval_request",
            json!({"decision": "deny", "reason": "approval_requested", "decision_id": "dec2",
                   "approval": {"id": "ap1", "expires_at": "2026-10-24T10:02:00Z"}}),
        );
        assert_eq!(
            fmt_audit_entry(&e),
            "#6    2026-10-24T10:00:00Z  approval_request  github/read_file  planner > coder for alice  decision=dec2  approval=ap1 expires=2026-10-24T10:02:00Z  id=rec1"
        );
    }

    #[test]
    fn approval_grant_line_names_outcome_and_approver() {
        let e = entry(
            7,
            "approval_grant",
            json!({"reason": "approval_granted", "decision_id": "dec2",
                   "approval": {"id": "ap1", "by": "operator", "outcome": "grant"}}),
        );
        assert_eq!(
            fmt_audit_entry(&e),
            "#7    2026-10-24T10:00:00Z  approval_grant  github/read_file  planner > coder for alice  decision=dec2  approval=ap1 outcome=grant by=operator  id=rec1"
        );
        let mut declined = e.clone();
        declined["record"]["approval"]["outcome"] = json!("decline");
        declined["record"]["approval"]["by"] = json!("user");
        assert!(fmt_audit_entry(&declined).contains("outcome=decline by=user"));
    }

    #[test]
    fn search_line_names_its_kind_and_counts() {
        let e = entry(
            8,
            "search",
            json!({"reason": "search_answered", "tool": "authzen.search",
                   "search": {"evaluated": 4, "permitted": 3}}),
        );
        assert_eq!(
            fmt_audit_entry(&e),
            "#8    2026-10-24T10:00:00Z  search  github/authzen.search  planner > coder for alice  evaluated=4 permitted=3  id=rec1"
        );
    }

    #[test]
    fn a_line_escapes_the_callers_control_characters() {
        let mut e = entry(
            9,
            "search",
            json!({"reason": "search_answered", "tool": "authzen.search",
                   "search": {"evaluated": 0, "permitted": 0}}),
        );
        e["record"]["server"] = json!("x\u{1b}[2J\ny");
        let line = fmt_audit_entry(&e);
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.contains("x\\u{1b}[2J\\ny/authzen.search"), "{line:?}");
    }

    /// C1 controls (U+009B is a one-character CSI), the bidirectional formatting characters
    /// and the Unicode line separators are escaped like the C0 controls; other text is not.
    #[test]
    fn escape_covers_c1_bidi_and_separators() {
        let hidden = [
            '\u{1b}',
            '\r',
            '\n',
            '\u{7}',
            '\u{7f}',
            '\u{9b}',
            '\u{61c}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{ad}',
            '\u{180e}',
            '\u{2060}',
            '\u{2064}',
            '\u{206a}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
        ];
        for c in hidden {
            let s = format!("a{c}b");
            let e = escape_controls(&s);
            assert!(!e.contains(c), "{e:?}");
            assert_eq!(e, format!("a{}b", c.escape_default()));
            assert_eq!(escape_controls_keep_lines(&s).contains(c), c == '\n');
        }
        for kept in ["résumé", "日本語", "a\u{200b}b", "→ ✓", "\u{1f600}"] {
            assert_eq!(escape_controls(kept), kept);
        }
        // A backslash is doubled, so text that spells an escape differs from an escape.
        assert_eq!(escape_controls("\\u{1b}"), "\\\\u{1b}");
        assert_ne!(escape_controls("\\u{1b}"), escape_controls("\u{1b}"));
        // Free text keeps its backslashes: a tool's output or a description is shown as sent.
        assert_eq!(escape_controls_keep_lines("a\\b\n"), "a\\b\n");
    }

    #[test]
    fn exchange_admin_and_lease_rows_keep_their_look() {
        for (kind, tool) in [
            ("exchange", "token.exchange"),
            ("root_token", "token.root"),
            ("lease_renew", "lease.renew"),
            ("lease_revoke", "admin.lease.revoke"),
            ("admin", "admin.policy.reload"),
        ] {
            let e = entry(
                1,
                kind,
                json!({"server": "attenuo", "tool": tool, "reason": "admin_action", "agents": []}),
            );
            assert_eq!(
                fmt_audit_entry(&e),
                format!("#1    2026-10-24T10:00:00Z  ALLOW attenuo/{tool}  by alice  reason=admin_action  id=rec1")
            );
        }
    }

    use super::*;

    /// The list the tenant import's and the enable command's errors are escaped with
    /// (`attenuo_core::display_text`) holds every character of this one, so no text of theirs
    /// shows what the CLI hides elsewhere.
    #[test]
    fn the_shared_list_of_invisible_characters_holds_this_one() {
        for c in ('\0'..=char::MAX).filter(|c| is_hidden_format(*c)) {
            assert!(attenuo_core::display_text::is_invisible(c), "{c:?}");
        }
    }
    use attenuo_core::{AgentId, LeaseId, OriginatingUser};
    use serde_json::json;
    use time::macros::datetime;
    use time::Duration;

    fn chain() -> DelegationChain {
        let t0 = datetime!(2026-10-22 09:00:00 UTC);
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("mfa".to_string(), json!(false));
        let user = OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: t0,
            attributes,
        };
        let root = DelegationChain::root(
            user,
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            t0,
            Duration::minutes(15),
            LeaseId::new("L-root"),
        )
        .unwrap();
        root.extend(
            AgentId::new("coder"),
            CapabilitySet::from_iter([Capability::new("github", "read_file")
                .with_constraint("repo", ArgConstraint::Prefix("alice/public-".into()))]),
            t0,
            Duration::minutes(5),
            LeaseId::new("L-child"),
            8,
        )
        .unwrap()
    }

    #[test]
    fn tree_shows_user_then_each_agent_nested() {
        let now = datetime!(2026-10-22 09:01:00 UTC);
        let text = render_chain_tree(&chain(), now);
        let expected = "\
user alice  (issuer https://idp.example)
  authenticated 2026-10-22T09:00:00Z
  attributes mfa=false
└─ agent planner
     can   github:*
     until 2026-10-22T09:15:00Z (in 14m 0s)
     lease L-root
   └─ agent coder  <- holds this token
        can   github:read_file {repo starts with \"alice/public-\"}
        until 2026-10-22T09:05:00Z (in 4m 0s)
        lease L-child
";
        assert_eq!(text, expected);
    }

    #[test]
    fn tree_marks_expired_hops() {
        let now = datetime!(2026-10-22 09:10:00 UTC);
        let text = render_chain_tree(&chain(), now);
        assert!(text.contains("(expired 5m 0s ago)"), "{text}");
        assert!(text.contains("(in 5m 0s)"), "{text}");
    }

    #[test]
    fn may_act_line_says_who_may_exchange() {
        use attenuo_token::MayAct;
        assert_eq!(
            fmt_may_act(None),
            "may_act (absent): any authenticated agent may exchange this token"
        );
        assert_eq!(
            fmt_may_act(Some(&MayAct::new(Vec::<String>::new()))),
            "may_act []: no agent may exchange this token"
        );
        assert_eq!(
            fmt_may_act(Some(&MayAct::new(["coder"]))),
            "may_act coder: only this agent may exchange this token"
        );
        assert_eq!(
            fmt_may_act(Some(&MayAct::new(["coder", "reviewer"]))),
            "may_act coder, reviewer: only these agents may exchange this token"
        );
        // An agent id with a terminal escape in it is printed escaped.
        let line = fmt_may_act(Some(&MayAct::new(["evil\u{1b}[2J"])));
        assert!(!line.chars().any(char::is_control), "{line}");
        assert!(line.contains("evil\\u{1b}[2J"), "{line}");
    }

    #[test]
    fn key_line_shows_the_kids_that_are_present() {
        assert_eq!(
            fmt_kids(Some("k1"), Some("k0")).as_deref(),
            Some("kid k1   ou_kid k0")
        );
        assert_eq!(fmt_kids(None, Some("k0")).as_deref(), Some("ou_kid k0"));
        assert_eq!(fmt_kids(Some("k1"), Some("")).as_deref(), Some("kid k1"));
        assert_eq!(fmt_kids(None, None), None);
        let line = fmt_kids(Some("evil\u{1b}[2J"), None).unwrap();
        assert!(!line.chars().any(char::is_control), "{line}");
    }

    #[test]
    fn relative_spans() {
        let now = datetime!(2026-10-22 09:00:00 UTC);
        assert_eq!(fmt_relative(now + Duration::seconds(7), now), "in 7s");
        assert_eq!(fmt_relative(now + Duration::hours(2), now), "in 2h 0m");
        assert_eq!(
            fmt_relative(now - Duration::seconds(90), now),
            "expired 1m 30s ago"
        );
    }

    #[test]
    fn capability_forms() {
        let c = Capability::new("github", "x")
            .with_constraint("n", ArgConstraint::Equals(json!(1)))
            .with_constraint("r", ArgConstraint::OneOf(vec![json!("a"), json!("b")]));
        assert_eq!(fmt_capability(&c), "github:x {n == 1, r in [\"a\", \"b\"]}");
        assert_eq!(fmt_capabilities(&CapabilitySet::new()), "(none)");
        let paths = Capability::new("fs", "read_file")
            .with_constraint("path", ArgConstraint::path_prefix("/workspace/").unwrap())
            .with_constraint("root", ArgConstraint::Prefix("/workspace/".into()));
        assert_eq!(
            fmt_capability(&paths),
            "fs:read_file {path is a path under \"/workspace/\", root starts with \"/workspace/\"}"
        );
        let range = |min, max| ArgConstraint::range(min, max).unwrap();
        let ranged = Capability::new("bank", "send_money")
            .with_constraint("amount", range(Some(0), Some(2000)))
            .with_constraint("fee", range(None, Some(5)))
            .with_constraint("n", range(Some(-1), None));
        assert_eq!(
            fmt_capability(&ranged),
            "bank:send_money {0 <= amount <= 2000, fee <= 5, n >= -1}"
        );
        let limited = Capability::new("banking", "send_money").with_limits(
            attenuo_core::Limits::default()
                .with_calls(1)
                .with_sum("amount", 10)
                .with_calls_per("recipient", 1),
        );
        assert_eq!(
            fmt_capability(&limited),
            "banking:send_money [calls <= 1, sum(amount) <= 10, calls per recipient <= 1]"
        );
        let mut hosts = attenuo_core::Limits::default().with_distinct("url", 2);
        hosts.distinct = hosts
            .distinct
            .map(|d| d.derived(attenuo_core::Derive::Host));
        assert_eq!(
            fmt_capability(&Capability::new("web", "get_webpage").with_limits(hosts)),
            "web:get_webpage [distinct url#host <= 2]"
        );
    }

    fn node(id: &str, parent: Option<&str>, agent: &str, revoked: bool) -> Value {
        json!({"lease_id": id, "parent": parent, "agent": agent, "active": !revoked,
               "expires_at": "2026-10-23T10:00:00Z",
               "revoked_at": if revoked { json!("2026-10-23T09:30:00Z") } else { json!(null) },
               "revoke_reason": if revoked { json!("rotated") } else { json!(null) },
               "issued_seq": 3})
    }

    #[test]
    fn lease_tree_draws_siblings_and_marks_state() {
        let v = json!({
            "root": "R",
            "ancestors": [node("R", None, "planner", false)],
            "nodes": [
                node("A", Some("R"), "coder", false),
                node("B", Some("A"), "reviewer", true),
                node("C", Some("A"), "tester", false),
                node("D", Some("B"), "linter", false),
            ],
            "would_revoke": 3,
            "truncated": true,
        });
        let expected = "\
ancestors (nearest first, chain root R)
  R  planner  active, expires 2026-10-23T10:00:00Z  issued #3
A  coder  active, expires 2026-10-23T10:00:00Z  issued #3
├─ B  reviewer  REVOKED 2026-10-23T09:30:00Z (rotated)  issued #3
│  └─ D  linter  active, expires 2026-10-23T10:00:00Z  issued #3
└─ C  tester  active, expires 2026-10-23T10:00:00Z  issued #3
would revoke 3 lease(s) if revoked now
truncated: only 4 leases listed (raise --max-nodes); `would revoke` counts the whole subtree
";
        assert_eq!(render_lease_tree(&v), expected);
    }

    fn limit(
        server: &str,
        tool: &str,
        kind: &str,
        arg: Option<&str>,
        max: u64,
        used: u64,
    ) -> Value {
        json!({"cap": 0, "server": server, "tool": tool, "kind": kind, "arg": arg,
               "max": max, "used": used, "remaining": max - used})
    }

    #[test]
    fn budget_lines_for_every_limit_kind_and_usage() {
        let mut per = limit("bank", "send_money", "calls_per", Some("to"), 3, 2);
        per["values"] = json!(4);
        let b = json!({"recorded": true, "limits": [
            limit("bank", "send_money", "calls", None, 5, 1),
            limit("bank", "send_money", "sum", Some("amount"), 100, 30),
            per,
            limit("web", "get_webpage", "distinct", Some("url#host"), 2, 2),
        ], "usage": [
            {"tool": "bank/send_money", "calls": 2, "amount": 30, "destinations": 1},
        ]});
        assert_eq!(
            fmt_budget(&b),
            [
                "limit bank/send_money calls 1/5 (4 left)",
                "limit bank/send_money sum amount 30/100 (70 left)",
                "limit bank/send_money calls_per to 2/3 (1 left, 4 values)",
                "limit web/get_webpage distinct url#host 2/2 (0 left)",
                "usage bank/send_money: 2 calls, amount 30, 1 destinations",
            ]
        );
        assert!(fmt_budget(&Value::Null).is_empty());
        // Usage alone (a root lease with no token limits) is still shown.
        let usage_only = json!({"recorded": true, "limits": [], "usage": [
            {"tool": "github/create_issue", "calls": 1, "amount": 0, "destinations": 0}]});
        assert_eq!(
            fmt_budget(&usage_only),
            ["usage github/create_issue: 1 calls, amount 0, 0 destinations"]
        );
    }

    /// SR-59: a limit name with a terminal escape in it is printed escaped.
    #[test]
    fn budget_lines_escape_control_characters_sr59() {
        let b = json!({"recorded": true, "limits": [
            limit("mail", "send", "calls_per", Some("to\u{1b}[2J\u{1b}]0;x\u{7}"), 3, 0),
        ], "usage": []});
        let lines = fmt_budget(&b);
        assert!(!lines[0].chars().any(char::is_control), "{lines:?}");
        assert!(lines[0].contains(r"to\u{1b}[2J"), "{lines:?}");
    }

    /// SR-72: a child chooses the argument names of the constraints it adds, and they reach
    /// `token inspect`, `lease tree` and the dry run's `capability_denied` diagnostic.
    #[test]
    fn constraint_names_and_diagnostics_escape_control_characters_sr72() {
        let evil = "amount\u{1b}[2J\u{1b}]0;x\u{7}";
        let c = Capability::new("bank", "send_money")
            .with_constraint(evil, ArgConstraint::range(None, Some(5)).unwrap());
        let text = fmt_capability(&c);
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.contains(r"amount\u{1b}[2J"), "{text}");
        let text = render_evaluation(&json!({
            "decision": "deny", "reason": "capability_denied", "policy_ids": [],
            "diagnostics": [format!("bank:send_money: argument `{evil}` is absent; \"acme/\"")],
            "lease_check": "skipped", "chain_source": "token"}));
        assert!(
            !text
                .trim_end()
                .lines()
                .any(|l| l.chars().any(char::is_control)),
            "{text:?}"
        );
        assert!(text.contains(r"argument `amount\u{1b}[2J"), "{text}");
        assert!(
            text.contains("; \"acme/\""),
            "quotes stay as they are: {text}"
        );
    }

    #[test]
    fn budget_lines_when_the_limits_were_not_recorded() {
        // An older server kept the counters but not the hop's limits: no server, tool or max.
        let b = json!({"recorded": false, "usage": [], "limits": [
            {"cap": 0, "server": null, "tool": null, "kind": "calls", "arg": null,
             "max": null, "used": 2, "remaining": null},
            {"cap": 1, "server": null, "tool": null, "kind": "calls_per", "arg": "to",
             "max": null, "used": 1, "remaining": null, "values": 3},
        ]});
        assert_eq!(
            fmt_budget(&b),
            [
                "limits not recorded",
                "limit cap 0 calls 2 used",
                "limit cap 1 calls_per to 1 used (3 values)",
            ]
        );
    }

    #[test]
    fn lease_tree_puts_budgets_under_their_lease() {
        let mut root = node("R", None, "planner", false);
        root["budget"] = json!({"recorded": true, "limits": [], "usage": [
            {"tool": "bank/send_money", "calls": 1, "amount": 10, "destinations": 1}]});
        let mut a = node("A", Some("R"), "coder", false);
        a["budget"] = json!({"recorded": true, "usage": [], "limits": [
            limit("bank", "send_money", "calls", None, 2, 1)]});
        let mut b = node("B", Some("A"), "reviewer", false);
        b["budget"] = json!({"recorded": false, "usage": [], "limits": []});
        let mut c = node("C", Some("A"), "tester", false);
        c["budget"] = json!({"recorded": true, "usage": [], "limits": [
            limit("web", "get_webpage", "distinct", Some("url#host"), 2, 1)]});
        let v = json!({
            "root": "R",
            "ancestors": [root],
            "nodes": [a, b, c, node("D", Some("B"), "linter", false)],
            "would_revoke": 4,
            "truncated": false,
        });
        let expected = "\
ancestors (nearest first, chain root R)
  R  planner  active, expires 2026-10-23T10:00:00Z  issued #3
       usage bank/send_money: 1 calls, amount 10, 1 destinations
A  coder  active, expires 2026-10-23T10:00:00Z  issued #3
│    limit bank/send_money calls 1/2 (1 left)
├─ B  reviewer  active, expires 2026-10-23T10:00:00Z  issued #3
│  │    limits not recorded
│  └─ D  linter  active, expires 2026-10-23T10:00:00Z  issued #3
└─ C  tester  active, expires 2026-10-23T10:00:00Z  issued #3
        limit web/get_webpage distinct url#host 1/2 (1 left)
would revoke 4 lease(s) if revoked now
";
        assert_eq!(render_lease_tree(&v), expected);
    }

    #[test]
    fn lease_tree_puts_user_windows_under_the_root() {
        let mut root = node("R", None, "planner", false);
        root["budget"] = json!({"recorded": true, "limits": [], "usage": [
            {"tool": "bank/send_money", "calls": 1, "amount": 10, "destinations": 1}]});
        let windows = json!({"truncated": false, "windows": [
            {"tool": "bank/send_money", "kind": "hour", "start": "2026-11-14T09:00:00Z",
             "calls": 2, "amount": 40},
            {"tool": "bank/send_money", "kind": "day", "start": "2026-11-14T00:00:00Z",
             "calls": 5, "amount": 130}]});
        // Asked at the root: the root is the first node, its children below the lines.
        let v = json!({
            "root": "R", "ancestors": [], "would_revoke": 2, "truncated": false,
            "nodes": [root.clone(), node("A", Some("R"), "coder", false)],
            "user_windows": windows,
        });
        let expected = "\
root lease (no ancestors)
R  planner  active, expires 2026-10-23T10:00:00Z  issued #3
│    usage bank/send_money: 1 calls, amount 10, 1 destinations
│    window hour 2026-11-14T09:00:00Z bank/send_money: 2 calls, amount 40
│    window day 2026-11-14T00:00:00Z bank/send_money: 5 calls, amount 130
└─ A  coder  active, expires 2026-10-23T10:00:00Z  issued #3
would revoke 2 lease(s) if revoked now
";
        assert_eq!(render_lease_tree(&v), expected);
        // Asked below the root: the lines are under the root among the ancestors, not under
        // the lease asked for.
        let mut truncated = windows.clone();
        truncated["truncated"] = json!(true);
        let v = json!({
            "root": "R", "ancestors": [root], "would_revoke": 1, "truncated": false,
            "nodes": [node("A", Some("R"), "coder", false)],
            "user_windows": truncated,
        });
        let expected = "\
ancestors (nearest first, chain root R)
  R  planner  active, expires 2026-10-23T10:00:00Z  issued #3
       usage bank/send_money: 1 calls, amount 10, 1 destinations
       window hour 2026-11-14T09:00:00Z bank/send_money: 2 calls, amount 40
       window day 2026-11-14T00:00:00Z bank/send_money: 5 calls, amount 130
       user windows truncated: only 2 listed
A  coder  active, expires 2026-10-23T10:00:00Z  issued #3
would revoke 1 lease(s) if revoked now
";
        assert_eq!(render_lease_tree(&v), expected);
        // A run from before the server kept issuers, and an older server (no member).
        let v = json!({"root": "R", "ancestors": [], "would_revoke": 1, "truncated": false,
                       "nodes": [node("R", None, "planner", false)], "user_windows": null});
        assert!(render_lease_tree(&v)
            .contains("\n     user windows not recorded (lease issued before schema version 4)\n"));
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("user_windows");
        assert!(!render_lease_tree(&old).contains("window"));
    }

    #[test]
    fn selector_revocation_lists_the_revoked_leases() {
        let v = json!({"selector": {"user": "alice"}, "preview": false,
                       "matched": ["L1"], "revoked": ["L1", "L2"], "matched_count": 1,
                       "revoked_count": 2, "truncated": false, "reason": "stolen",
                       "audit_id": "A9"});
        assert_eq!(
            render_selector_revocation(&v),
            "selector  user alice\nmatched   1 lease(s)\nrevoked 2 lease(s)\n  L1\n  L2\n\
             reason    stolen\naudit     A9\n"
        );
        let p = json!({"selector": {"chain_id": "L0"}, "preview": true, "matched": [],
                       "revoked": [], "matched_count": 0, "revoked_count": 0,
                       "truncated": true, "reason": null, "audit_id": null});
        let text = render_selector_revocation(&p);
        assert!(text.starts_with("preview: nothing was changed\n"), "{text}");
        assert!(text.contains("selector  chain_id L0\n"), "{text}");
        assert!(text.contains("would revoke 0 lease(s)\n"), "{text}");
        assert!(text.contains("list cut short"), "{text}");
        assert!(!text.contains("audit"), "{text}");

        let v = json!({"selector": {"session_tag": "0a1b2c3d4e5f", "chain_ids": ["L0"]},
                       "preview": true, "matched": ["L0", "L1"], "revoked": ["L0", "L1"],
                       "matched_count": 2, "revoked_count": 2, "truncated": false,
                       "reason": null, "audit_id": null});
        assert_eq!(
            render_selector_revocation(&v),
            "preview: nothing was changed\nselector  session 0a1b2c3d4e5f\nchains    L0\n\
             matched   2 lease(s)\nwould revoke 2 lease(s)\n  L0\n  L1\n"
        );
        let v = json!({"selector": {"session_tag": "0a1b2c3d4e5f", "chain_ids": []},
                       "preview": true, "matched": [], "revoked": [], "matched_count": 0,
                       "revoked_count": 0, "truncated": false});
        let text = render_selector_revocation(&v);
        assert!(
            text.contains("chains    none recorded for this session\n"),
            "{text}"
        );
    }

    /// A tree without its sealed values says that they are not known, not that there are none.
    #[test]
    fn a_lease_tree_without_its_keys_says_what_is_not_known() {
        let node = |lease: &str, parent: Value, agent: Value, seq: Value| {
            json!({"lease_id": lease, "parent": parent, "agent": agent, "issued_seq": seq,
                   "active": true, "expires_at": "2026-10-24T11:00:00Z", "budget": null})
        };
        let v = json!({"root": "L0", "ancestors": [], "would_revoke": 3, "truncated": false,
            "nodes": [node("L0", Value::Null, json!("planner"), json!(1)),
                      node("L1", json!("L0"), Value::Null, json!(2)),
                      node("L2", json!("L0"), Value::Null, Value::Null)],
            "user_windows": null, "keys_unavailable": true});
        let text = render_lease_tree(&v);
        assert!(text.contains("L0  planner  "), "{text}");
        assert!(text.contains("L1  (agent sealed)  "), "{text}");
        assert!(text.contains("L2  (agent unknown)  "), "{text}");
        assert!(
            text.contains("\nsealed: a key cannot be used now, "),
            "{text}"
        );
        assert!(!text.contains("not recorded"), "{text}");
        assert!(text.contains("\nwould revoke 3 lease(s)"), "{text}");
        let mut keyed = v.clone();
        keyed.as_object_mut().unwrap().remove("keys_unavailable");
        let text = render_lease_tree(&keyed);
        assert!(text.contains("L1  (agent unknown)  "), "{text}");
        assert!(text.contains("user windows not recorded"), "{text}");
        assert!(!text.contains("sealed"), "{text}");
        // One hop's record does not open: that is said of its lease only, and not of another
        // whose record names no agent.
        keyed["nodes"][2]["issued_seq"] = json!(3);
        keyed["agents_unopened"] = json!([{"lease_id": "L1", "unopened": "not_opened"}]);
        let text = render_lease_tree(&keyed);
        assert!(text.contains("L1  (agent sealed)  "), "{text}");
        assert!(text.contains("L2  (agent unknown)  "), "{text}");
        assert!(
            text.contains("\nsealed: the agents of 1 lease(s) are not known"),
            "{text}"
        );
        assert!(
            text.contains(
                "were not opened: they do not open under the log's keys, or the key service \
                 refuses their key alone\n"
            ),
            "{text}"
        );
        assert!(!text.contains("withdrawn"), "{text}");
    }

    #[test]
    fn refund_answer_names_decision_count_and_audit_record() {
        let v = json!({"decision_id": "D1", "refunded": 2, "reason": "upstream timed out",
                       "audit_id": "A9"});
        assert_eq!(
            render_refund(&v),
            "decision  D1\nrefunded  2 limit counter(s)\nreason    upstream timed out\naudit     A9\n"
        );
        let unaudited = json!({"decision_id": "D1", "refunded": 0, "reason": "r",
                               "audit_id": null});
        let text = render_refund(&unaudited);
        assert!(text.contains("refunded  0 limit counter(s)"), "{text}");
        assert!(text.contains("audit     - (the refund stands"), "{text}");
    }

    #[test]
    fn deleted_connections_say_what_becomes_of_each_login() {
        let one = |id: &str, provider: &str, asked: Value| json!({"id": id, "provider": provider, "tool_is_asked": asked});
        let v = json!({"issuer": "https://idp.example", "user_key": "u\u{1b}1",
                       "page_sessions_ended": 2, "deleted": 3, "reason": "left", "audit_id": "A9",
                       "connections": [one("c1", "github", json!(true)),
                                       one("c2", "slack", json!(false)),
                                       one("c3", "wiki", Value::Null)]});
        assert_eq!(
            render_connections_deleted(&v),
            "user      u\\u{1b}1\nissuer    https://idp.example\n\
             sessions  2 page session(s) ended\ndeleted   3 connection(s)\n\
             \x20 c1  github: the tool is asked to end the login\n\
             \x20 c2  slack: the tool is not asked to end the login\n\
             \x20 c3  wiki: the tool may be asked later to end the login\n\
             reason    left\naudit     A9\n"
        );
        let part = json!({"deleted": 1, "left": 2, "audit_id": "A10",
                          "gone": [one("c1", "github", json!(true))]});
        assert_eq!(
            render_connections_left(&part),
            "deleted   1 connection(s)\n\
             \x20 c1  github: the tool is asked to end the login\n\
             left      2 connection(s) of which it is not known whose they are\naudit     A10"
        );
        let unknown = json!({"deleted": 0, "left": null, "audit_id": null, "gone": []});
        let text = render_connections_left(&unknown);
        assert!(
            text.contains("left      not known\naudit     - ("),
            "{text}"
        );

        let none = json!({"issuer": "i", "user_key": "u", "page_sessions_ended": 0, "deleted": 0,
                          "connections": [], "reason": "r", "audit_id": null});
        let text = render_connections_deleted(&none);
        assert!(text.contains("deleted   0 connection(s)\nreason"), "{text}");
        assert!(text.contains("audit     - (the delete stands"), "{text}");
    }

    #[test]
    fn entry_view_names_unknown_leases_and_missing_checkpoint() {
        let v = json!({
            "entry": {"seq": 4, "entry_hash": "h4", "prev_hash": "h3",
                      "record": {"kind": "admin", "decision": "allow", "agents": []}},
            "lease_states": [{"lease_id": "L", "known": false, "active": false}],
            "covered_by_checkpoint": null,
            "policy_reloaded_after": 9,
        });
        let text = render_entry_view(&v);
        assert!(
            text.contains("  L  unknown to the lease registry\n"),
            "{text}"
        );
        assert!(text.contains("checkpoint  none yet"), "{text}");
        assert!(
            text.contains("reloaded at seq 9, after this entry"),
            "{text}"
        );
        assert!(
            !text.contains("\nchain "),
            "admin records have no chain: {text}"
        );
    }

    /// A sealed entry the server did not open, as it answers one: `record` is the clear header.
    fn header_of(content: Value) -> Value {
        let mut e = json!({"seq": 6, "entry_hash": "h6", "prev_hash": "h5",
            "record": {"sealed": 1, "dek": "d1", "ix": "x1", "id": "rec1",
                       "at": "2026-10-24T10:00:00Z", "kind": "decision", "decision": "deny",
                       "reason": "policy_deny", "chain_id": "L1", "leases": ["L1"],
                       "agents": ["tag-agent"], "subject": "tag-subject",
                       "server": "tag-server", "tool": "tag-tool"}});
        if !content.is_null() {
            e["content"] = content;
        }
        e
    }

    /// The line and the view of an entry that was not opened say that it is sealed and why. No
    /// tag of a name is printed as the name.
    #[test]
    fn an_entry_that_was_not_opened_says_so_and_shows_no_tag() {
        for (content, why) in [
            (json!("key_unavailable"), "its key cannot be had now"),
            (json!("key_withdrawn"), "its key was withdrawn"),
            (
                json!("not_asked"),
                "the server did not ask for its key in this answer",
            ),
            (
                json!("not_opened"),
                "it does not open under the log's keys, or the key service refuses its key alone",
            ),
            (json!("later"), "the server did not open it"),
            (Value::Null, "the server did not open it"),
        ] {
            let e = header_of(content);
            let line = fmt_audit_entry(&e);
            assert_eq!(
                line,
                format!(
                    "#6    2026-10-24T10:00:00Z  DENY  decision  (sealed: {why})  \
                     reason=policy_deny  id=rec1"
                )
            );
            let view = render_entry_view(&json!({"entry": e, "lease_states": [],
                "covered_by_checkpoint": null, "policy_reloaded_after": null}));
            assert!(view.starts_with(&format!("{line}\n")), "{view}");
            assert!(
                view.contains(&format!("\nrecord      sealed and not opened: {why}. ")),
                "{view}"
            );
            assert!(view.contains("\nchain       L1\n"), "{view}");
            assert!(!view.contains("tag-"), "{view}");
        }
        let mut result = header_of(json!("key_withdrawn"));
        result["record"]["kind"] = json!("tool_result");
        let line = fmt_audit_entry(&result);
        assert!(
            line.contains("Z  tool_result  (sealed: its key was withdrawn)"),
            "{line}"
        );
    }

    /// An entry the server opened reads as one in the clear, and the view says how it is stored.
    #[test]
    fn an_opened_entry_prints_its_record() {
        let clear = json!({"seq": 6, "entry_hash": "h6", "prev_hash": "h5",
            "record": {"id": "rec1", "at": "2026-10-24T10:00:00Z", "kind": "decision",
                       "decision": "allow", "agents": ["planner"], "server": "github",
                       "tool": "read_file", "originating_subject": "alice"}});
        let mut opened = clear.clone();
        opened["content"] = json!("opened");
        assert_eq!(fmt_audit_entry(&opened), fmt_audit_entry(&clear));
        let view = |e: &Value| {
            render_entry_view(&json!({"entry": e, "lease_states": [],
                "covered_by_checkpoint": null, "policy_reloaded_after": null}))
        };
        let how = "record      stored sealed, opened by the server with the log's key\n";
        assert!(!view(&clear).contains("record "), "{}", view(&clear));
        assert_eq!(view(&opened).replacen(how, "", 1), view(&clear));
        assert!(view(&opened).contains(how));
    }

    /// `null` is the server's word that no reload was recorded. A member that is not there is
    /// not.
    #[test]
    fn an_answer_without_the_reload_does_not_say_there_was_none() {
        let mut v = json!({"entry": header_of(json!("key_unavailable")), "lease_states": [],
                           "covered_by_checkpoint": null, "policy_reloaded_after": null});
        let none = "policy      not reloaded since this entry\n";
        assert!(render_entry_view(&v).contains(none));
        v.as_object_mut().unwrap().remove("policy_reloaded_after");
        let text = render_entry_view(&v);
        assert!(!text.contains(none), "{text}");
        assert!(
            text.contains("policy      not known whether it was reloaded since: "),
            "{text}"
        );
    }

    #[test]
    fn entry_view_names_the_declined_approval_and_the_end_of_the_block() {
        let text = render_entry_view(&json!({
            "entry": {"seq": 9, "entry_hash": "h9", "prev_hash": "h8",
                      "record": {"kind": "decision", "decision": "deny", "agents": ["a"],
                                 "reason": "approval_declined",
                                 "approval": {"id": "ap1",
                                              "blocked_until": "2026-10-24T10:05:00Z"}}},
            "lease_states": [], "covered_by_checkpoint": null,
        }));
        assert!(
            text.contains(
                "declined    approval ap1: asking again for this call is blocked until \
                 2026-10-24T10:05:00Z\n"
            ),
            "{text}"
        );
        let text = render_entry_view(&json!({
            "entry": {"seq": 9, "entry_hash": "h9", "prev_hash": "h8",
                      "record": {"kind": "decision", "decision": "allow", "agents": ["a"],
                                 "approval": {"id": "ap1", "by": "user"}}},
            "lease_states": [], "covered_by_checkpoint": null,
        }));
        assert!(!text.contains("declined"), "{text}");
    }

    #[test]
    fn entry_view_shows_charged_and_refused_limits() {
        let view = |budget: Value| {
            render_entry_view(&json!({
                "entry": {"seq": 7, "entry_hash": "h7", "prev_hash": "h6",
                          "record": {"kind": "decision", "decision": "allow", "agents": ["a"],
                                     "budget": budget}},
                "lease_states": [], "covered_by_checkpoint": null,
            }))
        };
        let text = view(json!({"charged": [
            {"hop": 0, "cap": 1, "kind": "calls", "used_after": 1, "max": 2},
            {"hop": 1, "cap": 0, "kind": "sum", "arg": "amount", "used_after": 30, "max": 100}]}));
        assert!(
            text.contains("  hop 0 cap 1  calls: 1 of 2\n  hop 1 cap 0  sum amount: 30 of 100\n"),
            "{text}"
        );
        assert!(!text.contains("refused"), "{text}");
        let text = view(json!({"refused": {"hop": 1, "cap": 0, "kind": "sum",
                                           "arg": "am\u{1b}ount", "max": 10, "used": 4,
                                           "requested": 20}}));
        assert!(
            text.contains(
                "refused by  hop 1 cap 0  sum am\\u{1b}ount: 4 of 10 used, the call asked for 20\n"
            ),
            "{text}"
        );
        assert!(!text.contains("charged"), "{text}");
        let text = view(Value::Null);
        assert!(
            !text.contains("charged") && !text.contains("refused"),
            "{text}"
        );
    }

    #[test]
    fn empty_checkpoints_and_expired_evaluation() {
        assert_eq!(
            render_checkpoints(&json!({"checkpoints": [], "prev": null}), ""),
            "no checkpoints stored\n"
        );
        let text = render_evaluation(&json!({
            "decision": "deny", "reason": "policy_deny", "policy_ids": [],
            "diagnostics": ["no policy matched"], "lease_check": "skipped",
            "chain_source": "token", "token_expired": true}));
        assert!(text.starts_with("DENY  policy_deny\n"), "{text}");
        assert!(text.contains("token (expired"), "{text}");
        assert!(text.contains("diagnostic: no policy matched"), "{text}");
    }

    fn approval() -> Value {
        json!({
            "approval_id": "a-1", "state": "granted", "expired": false, "chain_id": "l1",
            "lease": "l2", "call_hash": "ab12",
            "call": {"server": "github", "tool": "delete_repo", "arguments": {"repo": "a/b"}},
            "labels": [{"source": "github/read_web", "seq": 3}],
            "decision_id": "d-1", "subject": "alice", "issuer": "https://idp.example",
            "agents": ["planner", "coder"], "created_at": "2026-10-24T09:00:00Z",
            "expires_at": "2026-10-24T09:02:00Z", "decided_at": "2026-10-24T09:00:30Z",
            "approver": {"subject": "alice", "method": "id_token", "by": "user"},
        })
    }

    /// The arguments that count as untrusted are named once each, and what is not named or was
    /// not checked is said.
    #[test]
    fn an_approval_says_what_counts_as_untrusted() {
        let mut a = approval();
        let object = a.as_object_mut().unwrap();
        for member in [
            "untrusted_args",
            "untrusted_args_left_out",
            "index_incomplete",
        ] {
            object.remove(member);
        }
        let plain = render_approval(&a);
        assert!(
            !plain.contains("untrusted") && !plain.contains("unchecked"),
            "{plain}"
        );
        a["untrusted_args"] = json!([
            {"arg": "body", "seq": 4, "kind": "kgram"},
            {"arg": "body", "seq": 4, "kind": "leaf"},
            {"arg": "to\u{1b}[2J", "kind": "unreadable"},
        ]);
        let text = render_approval(&a);
        let line = text.lines().find(|l| l.starts_with("untrusted")).unwrap();
        assert!(line.starts_with("untrusted  body, to"), "{line}");
        assert!(
            !line.contains('\u{1b}') && !text.contains("unchecked"),
            "{line}"
        );
        a["untrusted_args_left_out"] = json!(3);
        a["index_incomplete"] = json!(true);
        let text = render_approval(&a);
        assert!(text.contains(", and 3 more, not named here\n"), "{text}");
        assert!(
            text.contains("unchecked  the server did not check all"),
            "{text}"
        );
    }

    #[test]
    fn approval_view_shows_the_exact_call_and_its_labels() {
        let text = render_approval(&approval());
        assert!(text.contains("call       github/delete_repo\n"), "{text}");
        assert!(text.contains(r#"arguments  {"repo":"a/b"}"#), "{text}");
        assert!(
            text.contains("labels     github/read_web (audit seq 3)\n"),
            "{text}"
        );
        assert!(text.contains("agents     planner > coder\n"), "{text}");
        assert!(text.contains("by alice (user, id_token)"), "{text}");
        assert!(!text.contains("used by"), "{text}");
        let mut a = approval();
        a["labels"] = json!([]);
        a["consumed_by"] = json!("d-2");
        a["expired"] = json!(true);
        let text = render_approval(&a);
        assert!(text.contains("labels     none\n"), "{text}");
        assert!(text.contains("used by    decision d-2\n"), "{text}");
        assert!(text.contains("state      granted (expired)\n"), "{text}");
    }

    /// Every string of an approval answer can come from a token, an agent or an upstream:
    /// `approval show` and `approval list` print each escaped, on the line it belongs to, so
    /// an operator deciding cannot be shown a forged line or text reordered by bidi controls.
    #[test]
    fn approval_views_escape_every_string_of_the_answer() {
        fn hostile(v: &mut Value) {
            match v {
                Value::String(t) => {
                    t.push_str("\u{1b}[2K\r\n\u{7}\u{9b}2K\u{202e}\u{2066}state      granted")
                }
                Value::Array(a) => a.iter_mut().for_each(hostile),
                Value::Object(m) => m.values_mut().for_each(hostile),
                _ => {}
            }
        }
        let mut a = approval();
        a["same_call_waiting"] = json!(["a-2"]);
        a["consumed_by"] = json!("d-2");
        a["seq"] = json!("7");
        let plain = render_approval(&a);
        let list = render_approvals(&json!({"approvals": [a.clone()]}), "");
        hostile(&mut a);
        let text = render_approval(&a);
        let listed = render_approvals(&json!({"approvals": [a]}), "");
        for (before, after) in [(plain, text), (list, listed)] {
            assert!(
                !after
                    .chars()
                    .any(|c| (c.is_control() && c != '\n') || is_hidden_format(c)),
                "{after:?}"
            );
            assert_eq!(before.lines().count(), after.lines().count(), "{after}");
            assert!(
                after.contains("\\u{9b}2K\\u{202e}\\u{2066}state"),
                "{after}"
            );
        }
    }

    /// The JSON the CLI prints stays JSON with the same values, with no character a terminal
    /// acts on written raw.
    #[test]
    fn json_text_is_escaped_and_reads_back_the_same() {
        let v = json!({"a\u{9b}": ["x\u{1b}[2K\r\n\u{7}\u{7f}\u{9b}\u{202e}\u{2066}\u{2028}y", 1],
                       "b": {"c": "plain é → ✓"}});
        for text in [
            serde_json::to_string_pretty(&v).unwrap(),
            serde_json::to_string(&v).unwrap(),
        ] {
            let out = escape_json_text(&text);
            assert!(
                !out.chars()
                    .any(|c| (c.is_control() && c != '\n') || is_hidden_format(c)),
                "{out:?}"
            );
            assert!(out.contains("\\u009b") && out.contains("\\u202e"), "{out}");
            assert!(out.contains("plain é → ✓"), "{out}");
            assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), v);
        }
    }

    /// The tag characters are outside the Basic Multilingual Plane: each is written as its
    /// surrogate pair, which reads back as the same character.
    #[test]
    fn json_text_writes_a_surrogate_pair_outside_the_bmp() {
        let v = json!({"k": "a\u{e0041}\u{e007f}\u{feff}\u{ad}b \u{1f600}"});
        for text in [
            serde_json::to_string_pretty(&v).unwrap(),
            serde_json::to_string(&v).unwrap(),
        ] {
            let out = escape_json_text(&text);
            assert!(
                out.contains("\\udb40\\udc41\\udb40\\udc7f\\ufeff\\u00adb"),
                "{out}"
            );
            assert!(out.contains('\u{1f600}'), "{out}");
            assert!(!out.chars().any(is_hidden_format), "{out:?}");
            assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), v);
        }
    }

    #[test]
    fn approval_list_has_one_line_each() {
        assert_eq!(
            render_approvals(&json!({"approvals": []}), ""),
            "no approvals\n"
        );
        let mut expired = approval();
        expired["state"] = json!("pending");
        expired["expired"] = json!(true);
        let text = render_approvals(&json!({"approvals": [approval(), expired]}), "");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].starts_with("a-1  granted"), "{text}");
        assert!(lines[0].contains("github/delete_repo  run l1"), "{text}");
        assert!(lines[1].contains("pending (expired)"), "{text}");
    }

    /// ADR-0027: the holder an approval is for, and a warning for a twin of another holder.
    #[test]
    fn approval_views_show_the_holder_and_flag_a_twin() {
        let mut a = approval();
        a["binding"] = json!({"kind": "dpop", "thumbprint": "T1"});
        let text = render_approval(&a);
        assert!(text.contains("holder     DPoP key T1\n"), "{text}");
        assert!(!text.contains("another approval"), "{text}");
        a["binding"] = json!({"kind": "certificate", "thumbprint": "C1"});
        assert!(render_approval(&a).contains("holder     TLS client certificate C1\n"));
        a["binding"] = json!({"kind": "none"});
        a["same_call_waiting"] = json!(["a-2"]);
        let text = render_approval(&a);
        assert!(text.contains("holder     any request of the hop"), "{text}");
        assert!(
            text.contains(
                "! another approval for the same call is waiting, asked by a different holder: a-2\n"
            ),
            "{text}"
        );
        let text = render_approvals(&json!({"approvals": [a]}), "");
        assert!(
            text.lines().next().unwrap().ends_with("holder none"),
            "{text}"
        );
        assert!(
            text.contains("  ! another approval for the same call"),
            "{text}"
        );
    }

    #[test]
    fn next_page_hints_repeat_the_limit_and_filters() {
        let flags = repeat_flags(&[
            ("--chain-id", Some("l1".into())),
            ("--state", None),
            ("--limit", Some("5".into())),
        ]);
        assert_eq!(flags, " --chain-id l1 --limit 5");
        let page = json!({"approvals": [approval()], "next_cursor": "AQID"});
        assert!(
            render_approvals(&page, &flags)
                .ends_with("more: approval list --chain-id l1 --limit 5 --cursor AQID, or --all\n"),
            "{}",
            render_approvals(&page, &flags)
        );
        let cps = json!({"checkpoints": [{"seq": 9, "at": "t", "kid": "k", "head_hash": "h"}],
                         "next_cursor": "AQIC"});
        let text = render_checkpoints(&cps, &repeat_flags(&[("--limit", Some("3".into()))]));
        assert!(
            text.ends_with("older: audit checkpoints --limit 3 --cursor AQIC\n"),
            "{text}"
        );
        assert_eq!(
            repeat_flags(&[("--x", Some("it's a b".into()))]),
            r" --x 'it'\''s a b'"
        );
        assert_eq!(repeat_flags(&[("--x", Some(String::new()))]), " --x ''");
    }

    #[test]
    fn a_withdrawal_is_told_from_the_reload_after_it() {
        let mut answer = json!({
            "signing_kid": "k", "previous_signing_kid": "k", "changed": false,
            "verifying_kids": ["k"], "added": [], "removed": [], "audit_signing_kid": "k",
            "kept_until_restart": [], "restart_needed": [], "warnings": [], "audit_id": "x",
            "token_signing_kid": "new",
            "withdrawal": {
                "withdrawn": ["one", "two\u{1b}"], "in_force": ["one"], "read_failed": false,
                "audit_id": "y",
            },
        });
        let reloaded = "signing key: k (unchanged)\n\
                        verifying keys: 1 in force, 0 added, 0 removed\n\
                        audit checkpoints signed by: k\n";
        let withdrawn = "delegated token keys withdrawn: 2\n  withdrawn one\n  \
                         withdrawn two\\u{1b}\n";
        assert_eq!(
            super::render_keys_reload(&answer),
            format!("{withdrawn}{reloaded}tokens signed by: new\n")
        );
        assert_eq!(super::keys_reload_refused(&answer), None);
        assert_eq!(super::keys_reload_warnings(&answer), "");

        answer["token_signing_kid"] = serde_json::Value::Null;
        answer["withdrawal"]["read_failed"] = json!(true);
        answer["withdrawal"]["audit_id"] = serde_json::Value::Null;
        answer["refused"] = json!({"error": "keys_signer_failed", "detail": "away\u{7}"});
        let out = super::render_keys_reload(&answer);
        assert!(out.contains("tokens signed by: no key yet"), "{out}");
        let refused = super::keys_reload_refused(&answer).unwrap();
        assert!(
            refused.contains("were withdrawn")
                && refused.contains("(keys_signer_failed): away\\u{7}"),
            "{refused}"
        );
        let warnings = super::keys_reload_warnings(&answer);
        assert_eq!(warnings.matches("warning: ").count(), 2, "{warnings}");
        assert!(warnings.contains("could not be read") && warnings.contains("no audit record"));
    }

    #[test]
    fn keys_reload_lists_the_kids_and_the_restart_notes() {
        let out = super::render_keys_reload(&json!({
            "signing_kid": "new", "previous_signing_kid": "old", "changed": true,
            "verifying_kids": ["new", "old"], "added": ["new"], "removed": ["older"],
            "audit_signing_kid": "new", "kept_until_restart": ["[token] dpop_nonce"],
            "restart_needed": ["[server]"], "warnings": [], "audit_id": "x",
        }));
        assert_eq!(
            out,
            "signing key: old -> new\n\
             verifying keys: 2 in force, 1 added, 1 removed\n\
             \x20 added    new\n\
             \x20 removed  older\n\
             audit checkpoints signed by: new\n\
             not reloaded, differ from the running config (restart to apply): [server]\n"
        );
        let same = super::render_keys_reload(&json!({
            "signing_kid": "k", "previous_signing_kid": "k", "changed": false,
            "verifying_kids": ["k"], "added": [], "removed": [], "audit_signing_kid": "k",
            "kept_until_restart": [], "restart_needed": [],
        }));
        assert_eq!(
            same,
            "signing key: k (unchanged)\n\
             verifying keys: 1 in force, 0 added, 0 removed\n\
             audit checkpoints signed by: k\n"
        );
        let kept = super::render_keys_reload(&json!({
            "signing_kid": "k", "previous_signing_kid": "k", "changed": true,
            "verifying_kids": ["k", "a"], "added": ["a"], "removed": [], "audit_signing_kid": "k",
        }));
        assert!(kept.starts_with("signing key: k (kept)\n"), "{kept}");
        assert!(!kept.contains("Vault"), "{kept}");
        for (before, now, line) in [
            (json!(null), json!(50), "at most: no limit -> 50\n"),
            (json!(50), json!(null), "at most: 50 -> no limit\n"),
        ] {
            let limited = super::render_keys_reload(&json!({
                "signing_kid": "k", "previous_signing_kid": "k", "changed": false,
                "verifying_kids": ["k"], "audit_signing_kid": "k",
                "max_signatures_per_second": now, "previous_max_signatures_per_second": before,
            }));
            assert!(limited.ends_with(line), "{limited}");
        }
        assert_eq!(
            super::keys_reload_warnings(&json!({
                "kept_until_restart": ["[token] dpop_nonce"], "warnings": ["w1"],
            })),
            "warning: still keyed by the startup key (restart to re-key): [token] dpop_nonce\n\
             warning: w1\n"
        );
        assert_eq!(
            super::keys_reload_warnings(&json!({"kept_until_restart": []})),
            ""
        );
    }

    #[test]
    fn keys_reload_names_the_keys_for_the_audit_log_only() {
        let mut answer = json!({
            "signing_kid": "new", "previous_signing_kid": "new", "changed": true,
            "verifying_kids": ["new", "old"], "added": [], "removed": [],
            "audit_only_kids": ["old\u{1b}"], "audit_signing_kid": "new",
            "warnings": ["tokens signed by kid `old` no longer verify\u{7}"],
        });
        assert_eq!(
            super::render_keys_reload(&answer),
            "signing key: new (kept)\n\
             verifying keys: 2 in force, 0 added, 0 removed\n\
             for the audit log only, verifying no token: 1\n\
             \x20 log only old\\u{1b}\n\
             audit checkpoints signed by: new\n"
        );
        assert_eq!(
            super::keys_reload_warnings(&answer),
            "warning: tokens signed by kid `old` no longer verify\\u{7}\n"
        );
        // A key that moved back: the member is there and empty.
        answer["audit_only_kids"] = json!([]);
        let out = super::render_keys_reload(&answer);
        assert!(
            out.contains("verifying no token: 0\naudit checkpoints"),
            "{out}"
        );
    }

    #[test]
    fn agents_reload_lists_the_ids_and_the_restart_note() {
        let out = super::render_agents_reload(&json!({
            "agents": {"count": 2, "added": ["coder"], "removed": ["old"], "changed": ["planner"]},
            "peps": {"count": 1, "added": [], "removed": [], "changed": ["gw"]},
            "restart_needed": ["[[root_grants]]", "[server]"],
            "warnings": ["w1"],
            "audit_id": "x",
        }));
        assert_eq!(
            out,
            "agents: 2 in force, 1 added, 1 removed, 1 changed\n\
             peps: 1 in force, 0 added, 0 removed, 1 changed\n\
             \x20 added    agent coder\n\
             \x20 removed  agent old\n\
             \x20 changed  agent planner\n\
             \x20 changed  pep   gw\n\
             not reloaded, differ from the running config (restart to apply): \
             [[root_grants]], [server]\n"
        );
        assert_eq!(
            super::agents_reload_warnings(&json!({
                "warnings": ["w1", "id `a\nb`"], "restart_warnings": ["r1"],
            })),
            "warning: w1\nwarning: id `a\\nb`\nwarning: r1\n"
        );
        assert_eq!(super::agents_reload_warnings(&json!({"warnings": []})), "");
        let quiet = super::render_agents_reload(&json!({
            "agents": {"count": 0, "added": [], "removed": [], "changed": []},
            "peps": {"count": 0, "added": [], "removed": [], "changed": []},
            "restart_needed": [], "warnings": [],
        }));
        assert_eq!(
            quiet,
            "agents: 0 in force, 0 added, 0 removed, 0 changed\n\
             peps: 0 in force, 0 added, 0 removed, 0 changed\n"
        );
    }
}
