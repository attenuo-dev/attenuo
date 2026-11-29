//! RFC 8707 resource indicators on the client side (ADR-0032): the `--resource` values of
//! `token exchange` and `connect`, the `ATTENUO_RESOURCE` variable that carries them from
//! `connect` to its token command, the hints printed for the server's refusals, and the
//! `--resource auto` lookup of `connect`.
//!
//! The server is the authority on what a resource may be: each value must be the canonical URL
//! of one of its MCP endpoints, byte for byte, and it refuses anything else with
//! `resource_unknown`. The checks here only catch what can never be such a URL (empty, too
//! long, a space or control character, no `http://` or `https://`, a fragment), before
//! anything is sent.

use anyhow::{anyhow, bail, Result};
use serde_json::Value;

use crate::render::escape_controls;

/// The environment variable that holds resources for `token exchange`, separated by spaces.
/// `attenuo connect --resource` sets it for its token command.
pub(crate) const RESOURCE_ENV: &str = "ATTENUO_RESOURCE";
/// Most resources in one token (the token format's bound, ADR-0032).
pub(crate) const MAX_RESOURCES: usize = 64;
/// Longest resource, in bytes (the token format's bound, ADR-0032).
pub(crate) const MAX_RESOURCE_BYTES: usize = 2048;
/// The `--resource` value of `connect` that asks for the endpoint's own URL, read from its
/// Protected Resource Metadata.
pub(crate) const AUTO: &str = "auto";
/// Most bytes read from a Protected Resource Metadata document.
const MAX_METADATA_BYTES: usize = 64 * 1024;
/// How long the metadata request may take, answer included.
const METADATA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The value of [`RESOURCE_ENV`]: `None` when it is unset, an error when it is not UTF-8
/// (it is not ignored: the caller asked for a binding).
pub(crate) fn env_value() -> Result<Option<String>> {
    match std::env::var(RESOURCE_ENV) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{RESOURCE_ENV} is not UTF-8; a resource is the ASCII URL of an MCP endpoint")
        }
    }
}

/// The resources to send: the `--resource` flags when there are any, else the words of
/// `env` (the value of [`RESOURCE_ENV`]; empty or unset means none). Checked with
/// [`check_resource`], repeats dropped, at most [`MAX_RESOURCES`].
pub(crate) fn resolve(flags: &[String], env: Option<&str>) -> Result<Vec<String>> {
    let (values, from): (Vec<&str>, &str) = if flags.is_empty() {
        (
            env.map(|e| e.split_whitespace().collect())
                .unwrap_or_default(),
            RESOURCE_ENV,
        )
    } else {
        (flags.iter().map(String::as_str).collect(), "--resource")
    };
    let mut out: Vec<String> = Vec::new();
    for v in values {
        check_resource(v).map_err(|why| anyhow!("{from}: {why}"))?;
        if !out.iter().any(|o| o == v) {
            out.push(v.to_owned());
        }
    }
    if out.len() > MAX_RESOURCES {
        bail!(
            "{from}: {} resources, at most {MAX_RESOURCES} fit in a token",
            out.len()
        );
    }
    Ok(out)
}

/// Can `v` be the URL of an MCP endpoint at all? The error quotes the value with its control
/// characters escaped, and cut short when it is long.
pub(crate) fn check_resource(v: &str) -> Result<(), String> {
    let shown = || {
        let cut: String = v.chars().take(80).collect();
        let more = if cut.len() < v.len() { "..." } else { "" };
        format!("{:?}{more}", escape_controls(&cut))
    };
    if v.is_empty() {
        return Err("a resource is empty".into());
    }
    if v.len() > MAX_RESOURCE_BYTES {
        return Err(format!(
            "{} is longer than {MAX_RESOURCE_BYTES} bytes",
            shown()
        ));
    }
    if !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "{} holds a space, a control character or a byte that is not ASCII",
            shown()
        ));
    }
    if !(v.starts_with("https://") || v.starts_with("http://")) {
        return Err(format!(
            "{} is not an http:// or https:// URL; a resource is the URL of an MCP endpoint, \
             <public_url>/mcp/<name>",
            shown()
        ));
    }
    if v.contains('#') {
        return Err(format!(
            "{} has a fragment, which a resource may not have (RFC 8707 §2)",
            shown()
        ));
    }
    Ok(())
}

/// A hint for a refusal of the server about resources, by its stable code, or `None` for any
/// other code. Each says what to change; none repeats anything from the answer.
pub(crate) fn hint(code: &str) -> Option<&'static str> {
    Some(match code {
        "resource_unavailable" => {
            "hint: this server binds no token to an MCP endpoint ([token] resource_indicators = \
             \"off\", or OAuth discovery is off, so its endpoints have no canonical URL). Leave \
             out --resource, and unset ATTENUO_RESOURCE"
        }
        "resource_unknown" => {
            "hint: each resource must be the URL of an MCP endpoint of this server, \
             <public_url>/mcp/<name>, byte for byte: no trailing /, the same letter case, no \
             query. It is the `resource` of GET <public_url>/.well-known/oauth-protected-resource/mcp/<name>"
        }
        "resource_without_capability" => {
            "hint: the new token would hold no capability (--cap) for the server of a resource. \
             Add a --cap for that server, or leave that resource out"
        }
        "resource_exceeds_parent" => {
            "hint: the subject token is bound to fewer MCP endpoints. An exchange can keep or \
             narrow them, never add one: `attenuo token inspect` shows the subject token's \
             resources"
        }
        "resource_mismatch" => {
            "hint: the token is bound to other MCP endpoints (`attenuo token inspect` shows its \
             resources). Get a token whose --resource is this endpoint's URL"
        }
        "resource_required" => {
            "hint: this server takes only tokens bound to the MCP endpoint ([token] \
             resource_indicators = \"required\"). Get a token with --resource <the endpoint's URL>"
        }
        _ => return None,
    })
}

/// `err` with the [`hint`] for its stable code on a line of its own, when it is a server
/// refusal with one.
pub(crate) fn with_hint(mut err: anyhow::Error) -> anyhow::Error {
    if let Some(api) = err.downcast_mut::<crate::client::ApiError>() {
        if let Some(h) = api.code.as_deref().and_then(hint) {
            api.push_line(h);
        }
    }
    err
}

/// The resources of `token`, read without checking its signature: `None` when it is not an
/// attenuo token, an empty list when it is bound to none.
pub(crate) fn of_token(token: &str) -> Option<Vec<String>> {
    crate::jwt::decode_unverified(token)
        .ok()
        .map(|d| d.claims.resources)
}

/// What `connect --resource` makes of a token it was given: `Ok(None)` when it is bound to
/// every one of `wanted`, and an error naming what is missing when it is bound to others. A
/// token bound to no resource, or that is not an attenuo token, is an error too: `--resource`
/// asked for a bound token, and the stderr of a stdio bridge is rarely read. With
/// `allow_unbound` (`--allow-unbound-token`) such a token is used with the warning
/// `Ok(Some(note))`. `token_resources` is [`of_token`]. Nothing here quotes the token.
pub(crate) fn judge(
    token_resources: Option<&[String]>,
    wanted: &[String],
    allow_unbound: bool,
) -> Result<Option<&'static str>, String> {
    if wanted.is_empty() {
        return Ok(None);
    }
    match token_resources {
        None if allow_unbound => Ok(Some(
            "attenuo connect: warning: --resource was given, but the token is not an attenuo \
             token, so its resources cannot be read; it is used (--allow-unbound-token)",
        )),
        None => Err(
            "gave a token that is not an attenuo token, so its resources cannot be \
                     read, and --resource asks for a bound one. Pass --allow-unbound-token if \
                     the token command gets its tokens another way"
                .to_owned(),
        ),
        Some([]) if allow_unbound => Ok(Some(
            "attenuo connect: warning: --resource was given, but the token is bound to no MCP \
             endpoint, so it is accepted at any of them; it is used (--allow-unbound-token)",
        )),
        Some([]) => Err(
            "gave a token bound to no MCP endpoint, and --resource asks for a \
                         bound one. Pass --resource to the command's `attenuo token exchange`, \
                         or have it read ATTENUO_RESOURCE; or pass --allow-unbound-token to \
                         use such tokens"
                .to_owned(),
        ),
        Some(has) => {
            let missing: Vec<&str> = wanted
                .iter()
                .filter(|w| !has.contains(w))
                .map(String::as_str)
                .collect();
            if missing.is_empty() {
                Ok(None)
            } else {
                Err(format!(
                    "gave a token bound to other MCP endpoints: it is not bound to {}",
                    missing
                        .iter()
                        .map(|m| escape_controls(m))
                        .collect::<Vec<_>>()
                        .join(" ")
                ))
            }
        }
    }
}

/// The resources of `connect`: each `--resource` value, with [`AUTO`] replaced by the
/// endpoint's own URL ([`discover`]). At least one must be the URL of the endpoint it connects
/// to, `.../mcp/<upstream>`, or every token would be refused there.
pub(crate) async fn for_connect(
    flags: &[String],
    base: &str,
    upstream: &str,
    http: &reqwest::Client,
) -> Result<Vec<String>> {
    let mut explicit = Vec::new();
    let mut auto = false;
    for v in flags {
        if v == AUTO {
            auto = true;
        } else {
            explicit.push(v.clone());
        }
    }
    let mut out = resolve(&explicit, None)?;
    if auto {
        let found = discover(http, base, upstream).await?;
        if !out.contains(&found) {
            out.insert(0, found);
        }
    }
    if out.len() > MAX_RESOURCES {
        bail!(
            "--resource: {} resources, at most {MAX_RESOURCES} fit in a token",
            out.len()
        );
    }
    let path = format!("/mcp/{upstream}");
    if !out.is_empty() && !out.iter().any(|r| r.ends_with(&path)) {
        bail!(
            "no --resource is the URL of the endpoint attenuo connect calls (one ending in \
             {path}), so the proxy would refuse every token with resource_mismatch. Pass \
             --resource auto, or the endpoint's URL as its metadata names it"
        );
    }
    Ok(out)
}

/// The `resource` of the endpoint's Protected Resource Metadata (RFC 9728, ADR-0031), fetched
/// from `GET <base>/.well-known/oauth-protected-resource/mcp/<upstream>` with no redirect
/// followed, at most [`MAX_METADATA_BYTES`] read, within [`METADATA_TIMEOUT`]. It must be the
/// URL attenuo connect calls, `<base>/mcp/<upstream>`, byte for byte (RFC 9728 §3.3): a
/// document that names another resource is not used. The answer is the server's: an error
/// quotes from it only the `resource`, escaped and cut short.
pub(crate) async fn discover(http: &reqwest::Client, base: &str, upstream: &str) -> Result<String> {
    let endpoint = format!("{base}/mcp/{upstream}");
    let url = format!("{base}/.well-known/oauth-protected-resource/mcp/{upstream}");
    let fail = |why: String| anyhow!("--resource auto: {why}");
    let resp = http
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .timeout(METADATA_TIMEOUT)
        .send()
        .await
        .map_err(|e| fail(format!("cannot fetch {url}: {e}")))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(fail(format!(
            "{url} answered with a redirect (HTTP {status}), which is not followed; --server \
             must be the URL that answers without one"
        )));
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(fail(format!(
            "the server serves no Protected Resource Metadata for /mcp/{upstream} (HTTP 404 at \
             {url}). OAuth discovery is off there, or there is no such upstream, so it binds no \
             token to an endpoint and refuses `resource` (resource_unavailable). Leave out \
             --resource"
        )));
    }
    if status != reqwest::StatusCode::OK {
        return Err(fail(format!("{url} answered HTTP {status}")));
    }
    // Every field: a second `Content-Encoding` field encodes the body too.
    for encoding in resp.headers().get_all(reqwest::header::CONTENT_ENCODING) {
        let encoding = String::from_utf8_lossy(encoding.as_bytes())
            .trim()
            .to_ascii_lowercase();
        if !encoding.is_empty() && encoding != "identity" {
            let cut: String = encoding.chars().take(40).collect();
            return Err(fail(format!(
                "{url} answered a body with Content-Encoding {:?}; it was asked for none",
                escape_controls(&cut)
            )));
        }
    }
    let body = read_capped(resp, MAX_METADATA_BYTES)
        .await
        .map_err(|why| fail(format!("{url}: {why}")))?;
    let doc: Value = serde_json::from_slice(&body)
        .map_err(|_| fail(format!("{url} did not answer a JSON document")))?;
    if has_duplicate_member(&body) {
        return Err(fail(format!(
            "the document at {url} has an object with two members of one name, which parsers \
             read differently"
        )));
    }
    let Some(resource) = doc.get("resource").and_then(Value::as_str) else {
        return Err(fail(format!(
            "the document at {url} has no `resource` string"
        )));
    };
    if resource != endpoint {
        let cut: String = resource.chars().take(200).collect();
        return Err(fail(format!(
            "the metadata names the resource {:?}, not the URL attenuo connect calls ({endpoint}), \
             so it is not used (RFC 9728 §3.3). The server binds tokens to its [server] \
             public_url: set --server to it, or pass that URL as --resource after checking it",
            escape_controls(&cut)
        )));
    }
    check_resource(resource).map_err(fail)?;
    Ok(resource.to_owned())
}

/// Does `json`, which serde_json has read as a JSON value, hold an object with two members of
/// one name (after unescaping)? serde_json keeps the last one; another parser may keep the
/// first, so such a document is not used.
fn has_duplicate_member(json: &[u8]) -> bool {
    // One entry per open object (its names) or array (`None`).
    let mut open: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let mut want_name = false;
    let mut i = 0;
    while i < json.len() {
        match json[i] {
            b'{' => {
                open.push(Some(std::collections::HashSet::new()));
                want_name = true;
            }
            b'[' => {
                open.push(None);
                want_name = false;
            }
            b'}' | b']' => {
                open.pop();
                want_name = false;
            }
            b',' => want_name = matches!(open.last(), Some(Some(_))),
            b':' => want_name = false,
            b'"' => {
                let start = i;
                i += 1;
                while i < json.len() && json[i] != b'"' {
                    i += if json[i] == b'\\' { 2 } else { 1 };
                }
                if want_name {
                    let Ok(name) =
                        serde_json::from_slice::<String>(&json[start..=i.min(json.len() - 1)])
                    else {
                        return true;
                    };
                    if let Some(Some(names)) = open.last_mut() {
                        if !names.insert(name) {
                            return true;
                        }
                    }
                    want_name = false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// The body of `resp`, refused when it is over `max` bytes.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if resp
        .content_length()
        .is_some_and(|n| n > u64::try_from(max).unwrap_or(u64::MAX))
    {
        return Err(format!("the document is larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("reading the document failed: {e}"))?
    {
        if out.len() + chunk.len() > max {
            return Err(format!("the document is larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB: &str = "https://attenuo.example/mcp/github";
    const FILES: &str = "https://attenuo.example/mcp/files";

    #[test]
    fn flags_win_over_the_environment_and_repeats_are_dropped() {
        let flags = vec![GITHUB.to_owned(), FILES.to_owned(), GITHUB.to_owned()];
        assert_eq!(
            resolve(&flags, Some("https://other.example/mcp/x")).unwrap(),
            [GITHUB, FILES]
        );
        // The environment, split on spaces; empty or blank is none.
        assert_eq!(
            resolve(&[], Some(&format!("  {GITHUB}\t{FILES} "))).unwrap(),
            [GITHUB, FILES]
        );
        assert!(resolve(&[], Some("")).unwrap().is_empty());
        assert!(resolve(&[], Some("   ")).unwrap().is_empty());
        assert!(resolve(&[], None).unwrap().is_empty());
    }

    #[test]
    fn what_can_never_be_an_endpoint_url_is_refused_before_sending() {
        let long = format!("https://a.example/{}", "x".repeat(MAX_RESOURCE_BYTES));
        for (bad, why) in [
            ("", "empty"),
            ("github", "not an http"),
            ("ftp://a.example/mcp/x", "not an http"),
            ("https://a.example/mcp/x#frag", "fragment"),
            ("https://a.example/mcp/\u{1b}[31m", "control character"),
            ("https://a.example/mcp/\u{e9}", "not ASCII"),
            (long.as_str(), "longer than 2048"),
        ] {
            let err = resolve(&[bad.to_owned()], None).unwrap_err().to_string();
            assert!(err.starts_with("--resource: "), "{err}");
            assert!(err.contains(why), "{bad:?}: {err}");
            assert!(!err.contains('\u{1b}'), "{err}");
        }
        let err = resolve(&[], Some("not-a-url")).unwrap_err().to_string();
        assert!(err.starts_with("ATTENUO_RESOURCE: "), "{err}");
        let many: Vec<String> = (0..=MAX_RESOURCES)
            .map(|i| format!("https://a.example/mcp/s{i}"))
            .collect();
        let err = resolve(&many, None).unwrap_err().to_string();
        assert!(err.contains("at most 64"), "{err}");
        assert_eq!(resolve(&many[..MAX_RESOURCES], None).unwrap().len(), 64);
    }

    #[test]
    fn every_resource_refusal_has_a_hint_and_nothing_else_does() {
        for code in [
            "resource_unavailable",
            "resource_unknown",
            "resource_without_capability",
            "resource_exceeds_parent",
            "resource_mismatch",
            "resource_required",
        ] {
            let h = hint(code).unwrap();
            assert!(h.starts_with("hint: "), "{code}");
            assert!(!h.contains('\u{2014}'), "{code}");
        }
        for code in ["invalid_target", "invalid_scope", "", "resource"] {
            assert!(hint(code).is_none(), "{code}");
        }
        let err = with_hint(crate::client::api_error(
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_target","code":"resource_unavailable","detail":"resource indicators are off"}"#,
        ))
        .to_string();
        assert_eq!(
            err.lines().next().unwrap(),
            "server answered 400 Bad Request: invalid_target (resource_unavailable): resource \
             indicators are off"
        );
        assert!(err
            .lines()
            .nth(1)
            .unwrap()
            .starts_with("hint: this server binds no token"));
        // Another refusal is left as it is.
        let other = r#"{"error":"invalid_scope","detail":"wider"}"#;
        assert_eq!(
            with_hint(crate::client::api_error(
                reqwest::StatusCode::BAD_REQUEST,
                other
            ))
            .to_string(),
            crate::client::api_error(reqwest::StatusCode::BAD_REQUEST, other).to_string()
        );
    }

    #[test]
    fn a_member_twice_is_found_at_any_depth_and_after_unescaping() {
        for (doc, dup) in [
            (r#"{"resource":"a","resource":"b"}"#, true),
            (r#"{"resource":"a","reso\u0075rce":"b"}"#, true),
            (r#"{"x":{"a":1,"a":2}}"#, true),
            (r#"{"x":[{"a":1},{"a":2,"a":3}]}"#, true),
            (r#"{"a":{"a":1},"b":[{"a":1},{"a":1}]}"#, false),
            (r#"{"a":"\"a\":1,","b":"}"}"#, false),
            (r#"{"a":"x\\","a2":1}"#, false),
            (r#"[1,"a","a"]"#, false),
        ] {
            assert_eq!(has_duplicate_member(doc.as_bytes()), dup, "{doc}");
            serde_json::from_str::<Value>(doc).unwrap();
        }
    }

    #[test]
    fn connect_judges_the_resources_of_each_token() {
        let wanted = vec![GITHUB.to_owned()];
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // No --resource: nothing to judge.
        assert_eq!(judge(Some(&owned(&[FILES])), &[], false), Ok(None));
        assert_eq!(judge(None, &[], false), Ok(None));
        // Bound to it (and maybe more): fine.
        assert_eq!(judge(Some(&owned(&[GITHUB])), &wanted, false), Ok(None));
        assert_eq!(
            judge(Some(&owned(&[FILES, GITHUB])), &wanted, false),
            Ok(None)
        );
        // Unbound, or unreadable: refused, unless --allow-unbound-token says to use it.
        let err = judge(Some(&[]), &wanted, false).unwrap_err();
        assert!(
            err.contains("bound to no") && err.contains("--allow-unbound-token"),
            "{err}"
        );
        let err = judge(None, &wanted, false).unwrap_err();
        assert!(
            err.contains("not an attenuo") && err.contains("--allow-unbound-token"),
            "{err}"
        );
        assert!(judge(Some(&[]), &wanted, true)
            .unwrap()
            .unwrap()
            .contains("bound to no"));
        assert!(judge(None, &wanted, true)
            .unwrap()
            .unwrap()
            .contains("not an attenuo"));
        // Bound elsewhere: refused, naming what is missing, with or without the opt-out.
        for allow in [false, true] {
            let err = judge(Some(&owned(&[FILES])), &wanted, allow).unwrap_err();
            assert!(err.contains(GITHUB), "{err}");
            let both = vec![GITHUB.to_owned(), FILES.to_owned()];
            let err = judge(Some(&owned(&[GITHUB])), &both, allow).unwrap_err();
            assert!(err.contains(FILES) && !err.contains(GITHUB), "{err}");
        }
    }
}
