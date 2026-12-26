//! Reading the sink's newest checkpoint back: the rollback reference of ADR-0037 section 7
//! (plan PR 8).
//!
//! A database that lost commits (a failover to a standby that was behind, a restore) can look
//! whole from inside. What already left the host cannot be taken back: the checkpoints the
//! sink acknowledged. The full rollback check reads the newest one back and compares it with
//! the database (`crate::rollback`).
//!
//! - **S3** ([`S3Reference`]): `ListObjectsV2` under the sink's prefix (it needs the list
//!   right on the prefix and the get right on its objects), from the newest delivery the
//!   database records (a hint only: the listing goes on past it), and `GET` of the highest
//!   checkpoint key. Checkpoint keys are `<prefix><seq, 20 digits>-<sha16>.json`, so the
//!   last one listed has the highest seq. Other keys under the prefix are skipped; the
//!   listing ends at the first key past every checkpoint key (the anchors). At most [`MAX_LIST_PAGES`] pages are read; past
//!   that the reference is not readable (fail closed).
//! - **Webhook** ([`WebhookReference`]): `GET reference_url` (with the sink's bearer token),
//!   which answers the newest checkpoint the receiver took, as the body the sink posted, or
//!   404 or 204 when it holds none.
//! - **File**: none. A file sink is refused with Postgres.
//!
//! Whatever is read must verify under a key the node trusts, or it is not a reference: the
//! check is made by the caller with the node's keys.
//!
//! Each call has a runtime and an HTTP client of its own, so it runs from any blocking context
//! (the lease's thread, a takeover's blocking step, start-up). A call for many chains
//! ([`ReadReference::newest_of`]) uses one client for all of them, whose connections are used
//! again, and reads [`READS_AT_ONCE`] chains at a time.

use std::borrow::Cow;
use std::time::{Duration, Instant, SystemTime};

use attenuo_audit::ShippedCheckpoint;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};

use super::{
    amz_date, request_failed, signed_host, sigv4_authorization, sink_client, uri_encode,
    S3Credentials, SigV4Request,
};
use crate::config::{SinkKind, SinkSection, SINK_TOKEN_ENV};

/// The most `ListObjectsV2` pages one S3 read goes through (1000 keys each).
pub const MAX_LIST_PAGES: usize = 64;

/// The most bytes read of one listing page.
const MAX_LISTING: usize = 4 * 1024 * 1024;

/// The most bytes read of one shipped checkpoint. One is about 1 KiB; a call for many chains
/// holds an answer for each of them, so what one answer may take is kept small.
const MAX_CHECKPOINT: usize = 64 * 1024;

/// How many chains [`ReadReference::newest_of`] reads from the sink at once.
pub const READS_AT_ONCE: usize = 16;

/// One chain to read ([`ReadReference::newest_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask<'a> {
    /// Its tenant; `None`: the default chain.
    pub tenant: Option<&'a str>,
    /// A seq the database says was delivered, as `hint` of [`ReadReference::newest_in`].
    pub hint: u64,
}

/// What the sink answered for one chain ([`ReadReference::newest_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The chain's newest checkpoint, `None` when the sink holds none.
    Read(Option<Box<ShippedCheckpoint>>),
    /// It could not be read, and why.
    NotRead(String),
    /// The time was over before the sink answered.
    Late,
}

impl From<Result<Option<ShippedCheckpoint>, String>> for Answer {
    fn from(read: Result<Option<ShippedCheckpoint>, String>) -> Self {
        read.map_or_else(Self::NotRead, |cp| Self::Read(cp.map(Box::new)))
    }
}

/// What can read the sink's newest checkpoint back.
pub trait ReadReference: Send + Sync {
    /// The newest checkpoint the sink holds (`None`: it holds none). `hint` is a seq the
    /// database says was delivered: a sink that lists may start there (it still reads past
    /// it). Blocks.
    ///
    /// # Errors
    ///
    /// Why the sink could not be read, as text.
    fn newest(&self, hint: u64) -> Result<Option<ShippedCheckpoint>, String> {
        self.newest_in(None, hint)
    }

    /// [`newest`](Self::newest) of the chain of `tenant` (`None`: the default chain), read
    /// from that chain's own place in the sink (plan PR 5, part 5c): S3 lists under
    /// `<prefix><tenant>/`, a webhook asks `reference_url` with `tenant=<tenant>` added to its
    /// query. Blocks.
    ///
    /// # Errors
    ///
    /// Why the sink could not be read, as text.
    fn newest_in(
        &self,
        tenant: Option<&str>,
        hint: u64,
    ) -> Result<Option<ShippedCheckpoint>, String>;

    /// [`newest_in`](Self::newest_in) of each of `asks`: one answer for each, in their order
    /// whatever came first. The call ends at `until`, and a chain not read by then is
    /// [`Answer::Late`]. Blocks. This one reads them one after another; a sink over the
    /// network reads [`READS_AT_ONCE`] at a time, and gives one chain a third of the time at
    /// most, so that one that never answers does not use up the time of the others.
    fn newest_of(&self, asks: &[Ask<'_>], until: Instant) -> Vec<Answer> {
        asks.iter()
            .map(|a| {
                if Instant::now() >= until {
                    Answer::Late
                } else {
                    self.newest_in(a.tenant, a.hint).into()
                }
            })
            .collect()
    }

    /// What is read, for logs: `s3` or `webhook`.
    fn kind(&self) -> &'static str;
}

/// The reader of `cfg`, when its kind can be read back: S3 always, a webhook with
/// `reference_url`; `None` otherwise.
///
/// # Errors
///
/// When the CA file cannot be read, or S3 credentials are missing.
pub fn from_config(cfg: &SinkSection) -> anyhow::Result<Option<Box<dyn ReadReference>>> {
    let timeout = Duration::from_secs(cfg.timeout_seconds);
    let roots = super::sink_roots(cfg)?;
    Ok(match cfg.kind {
        SinkKind::S3 => {
            let d = super::S3Deliver::from_config(cfg, timeout, &roots)?;
            Some(Box::new(S3Reference {
                endpoint: d.endpoint,
                bucket: d.bucket,
                region: d.region,
                prefix: d.prefix,
                creds: d.creds,
                timeout,
                roots,
            }))
        }
        SinkKind::Webhook => cfg.reference_url.clone().map(|url| {
            Box::new(WebhookReference {
                url,
                bearer: cfg
                    .bearer_token
                    .clone()
                    .or_else(|| std::env::var(SINK_TOKEN_ENV).ok().filter(|t| !t.is_empty())),
                timeout,
                roots,
            }) as Box<dyn ReadReference>
        }),
        SinkKind::File => None,
    })
}

/// The id of the sink `cfg` names in `checkpoint_deliveries` and `sink_notes`: hex SHA-256 of its
/// kind and destination (a webhook's URL without its user name and password, an S3 endpoint,
/// bucket and prefix, a file's path), so a delivery to another sink never counts for this one.
/// No key, token or password of the section goes into it. The path and the query of a URL are
/// part of the destination, whatever they hold.
pub fn sink_id(cfg: &SinkSection) -> String {
    let dest = match cfg.kind {
        SinkKind::Webhook => format!(
            "webhook\n{}",
            without_user_info(cfg.url.as_deref().unwrap_or_default())
        ),
        SinkKind::S3 => format!(
            "s3\n{}\n{}\n{}",
            cfg.endpoint
                .clone()
                .unwrap_or_default()
                .trim_end_matches('/'),
            cfg.bucket.clone().unwrap_or_default(),
            cfg.prefix
                .clone()
                .unwrap_or_else(|| "attenuo/checkpoints/".into())
        ),
        SinkKind::File => format!(
            "file\n{}",
            cfg.path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
    };
    hex::encode(Sha256::digest(dest.as_bytes()))
}

/// `url` as it is written, without the user name and password that the HTTP client reads in it.
/// A URL that has none, or that the client cannot parse, is given back as it is: the id of its
/// sink must stay the one stored with earlier deliveries.
fn without_user_info(url: &str) -> Cow<'_, str> {
    let Ok(mut bare) = reqwest::Url::parse(url) else {
        return url.into();
    };
    if bare.username().is_empty() && bare.password().is_none() {
        return url.into();
    }
    // Neither fails for a URL that has them.
    let _ = bare.set_username("");
    let _ = bare.set_password(None);
    let written = url.split_once("://").and_then(|(scheme, rest)| {
        let host_ends = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        let user_info_ends = rest[..host_ends].rfind('@')?;
        Some(format!("{scheme}://{}", &rest[user_info_ends + 1..]))
    });
    // The text without them, as someone would write it, if the client reads the same URL in it.
    match written {
        Some(w) if reqwest::Url::parse(&w).is_ok_and(|u| u == bare) => w.into(),
        _ => String::from(bare).into(),
    }
}

/// Run `fut` on a runtime of its own. On a thread inside a Tokio runtime (where `block_on`
/// panics: a `spawn_blocking` thread, the sink's delivery thread) it runs on a helper thread.
fn block<T: Send>(
    fut: impl std::future::Future<Output = Result<T, String>> + Send,
) -> Result<T, String> {
    let go = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("could not start a runtime: {e}"))?;
        let out = runtime.block_on(fut);
        // Dropped as it is, a runtime waits for a name lookup that hangs, past every bound of
        // the read.
        runtime.shutdown_background();
        out
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return go();
    }
    std::thread::scope(|s| match s.spawn(go).join() {
        Ok(out) => out,
        Err(panic) => std::panic::resume_unwind(panic),
    })
}

/// The answers of `reads`, in their order, [`READS_AT_ONCE`] at a time, until `until` in all
/// and for a third of the time that is left now each.
async fn all_by<F>(reads: Vec<F>, until: Instant) -> Vec<Answer>
where
    F: std::future::Future<Output = Result<Option<ShippedCheckpoint>, String>>,
{
    let mut out = vec![Answer::Late; reads.len()];
    let each = until.saturating_duration_since(Instant::now()) / 3;
    let reads = reads
        .into_iter()
        .enumerate()
        .map(|(i, read)| async move { (i, tokio::time::timeout(each, read).await) });
    let mut reads =
        std::pin::pin!(futures_util::stream::iter(reads).buffer_unordered(READS_AT_ONCE));
    while Instant::now() < until {
        match tokio::time::timeout_at(until.into(), reads.next()).await {
            Ok(Some((i, Ok(read)))) => out[i] = read.into(),
            Ok(Some((_, Err(_late)))) => {}
            Ok(None) | Err(_) => break,
        }
    }
    out
}

/// [`all_by`] on a runtime of its own ([`block`]), for `n` chains. A client or a runtime that
/// could not be made is each chain's error.
fn block_all(
    n: usize,
    fut: impl std::future::Future<Output = Result<Vec<Answer>, String>> + Send,
) -> Vec<Answer> {
    block(fut).unwrap_or_else(|why| vec![Answer::NotRead(why); n])
}

/// Read at most `max` bytes of `resp`.
async fn body(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(c) = resp.chunk().await.map_err(request_failed)? {
        out.extend_from_slice(&c);
        if out.len() > max {
            return Err(format!("the answer is larger than {max} bytes"));
        }
    }
    Ok(out)
}

/// A shipped checkpoint from `bytes`, consistent with itself.
fn parse(bytes: &[u8]) -> Result<ShippedCheckpoint, String> {
    let s: ShippedCheckpoint =
        serde_json::from_slice(bytes).map_err(|e| format!("not a shipped checkpoint: {e}"))?;
    if let Some(why) = s.inconsistency() {
        return Err(format!("the shipped checkpoint is not consistent: {why}"));
    }
    Ok(s)
}

/// `GET reference_url`: the newest checkpoint a webhook receiver took.
pub struct WebhookReference {
    url: String,
    bearer: Option<String>,
    timeout: Duration,
    roots: Vec<reqwest::Certificate>,
}

impl WebhookReference {
    /// `reference_url` for the chain of `tenant`: as configured for the default chain, with
    /// `tenant=<tenant>` added to its query for a tenant's (a tenant name needs no escaping).
    pub fn url_for(&self, tenant: Option<&str>) -> String {
        match tenant {
            None => self.url.clone(),
            Some(t) if self.url.contains('?') => format!("{}&tenant={t}", self.url),
            Some(t) => format!("{}?tenant={t}", self.url),
        }
    }

    /// The newest checkpoint of the chain of `tenant`, asked with `client`.
    async fn read(
        &self,
        client: &reqwest::Client,
        tenant: Option<&str>,
    ) -> Result<Option<ShippedCheckpoint>, String> {
        let mut req = client.get(self.url_for(tenant));
        if let Some(t) = &self.bearer {
            req = req.bearer_auth(t);
        }
        // The URL is left out of the error: its query may hold a credential (SR-94).
        let resp = req.send().await.map_err(request_failed)?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("reference_url answered {status}"));
        }
        parse(&body(resp, MAX_CHECKPOINT).await?).map(Some)
    }
}

impl ReadReference for WebhookReference {
    fn newest_in(
        &self,
        tenant: Option<&str>,
        _hint: u64,
    ) -> Result<Option<ShippedCheckpoint>, String> {
        block(async {
            let client =
                sink_client(&self.url, self.timeout, &self.roots).map_err(request_failed)?;
            self.read(&client, tenant).await
        })
    }

    fn newest_of(&self, asks: &[Ask<'_>], until: Instant) -> Vec<Answer> {
        block_all(asks.len(), async {
            let client =
                sink_client(&self.url, self.timeout, &self.roots).map_err(request_failed)?;
            let reads: Vec<_> = asks.iter().map(|a| self.read(&client, a.tenant)).collect();
            Ok(all_by(reads, until).await)
        })
    }

    fn kind(&self) -> &'static str {
        "webhook"
    }
}

/// `ListObjectsV2` and `GET` on the sink's bucket.
pub struct S3Reference {
    endpoint: String,
    bucket: String,
    region: String,
    prefix: String,
    creds: S3Credentials,
    timeout: Duration,
    roots: Vec<reqwest::Certificate>,
}

/// Hex SHA-256 of an empty body.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

impl S3Reference {
    /// One signed `GET` of `path` (already encoded) with `query` (canonical: encoded and
    /// sorted).
    async fn get(
        &self,
        client: &reqwest::Client,
        path: &str,
        query: &str,
    ) -> Result<reqwest::Response, String> {
        let amz_date = amz_date(SystemTime::now());
        let mut headers = vec![
            ("host".to_string(), signed_host(&self.endpoint)),
            ("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        if let Some(t) = &self.creds.session_token {
            headers.push(("x-amz-security-token".to_string(), t.clone()));
        }
        let auth = sigv4_authorization(&SigV4Request {
            method: "GET",
            canonical_uri: path,
            canonical_query: query,
            headers: &headers,
            payload_sha256: EMPTY_SHA256,
            region: &self.region,
            service: "s3",
            amz_date: &amz_date,
            creds: &self.creds,
        });
        let url = if query.is_empty() {
            format!("{}{path}", self.endpoint)
        } else {
            format!("{}{path}?{query}", self.endpoint)
        };
        let mut req = client.get(&url).header("authorization", auth);
        for (k, v) in &headers {
            if k != "host" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        req.send().await.map_err(request_failed)
    }

    /// The highest checkpoint key under the prefix, listing from the key of `hint`.
    async fn newest_key(
        &self,
        client: &reqwest::Client,
        prefix: &str,
        hint: u64,
    ) -> Result<Option<String>, String> {
        let bucket_path = format!("/{}", uri_encode(&self.bucket, true));
        // Just below the key of `hint`, so that its own object is listed.
        let start_after = format!("{prefix}{:020}", hint.saturating_sub(1));
        let mut token: Option<String> = None;
        let mut newest: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            // Sorted by name, as SigV4 wants.
            let mut q = Vec::new();
            if let Some(t) = &token {
                q.push(format!("continuation-token={}", uri_encode(t, true)));
            }
            q.push("list-type=2".to_string());
            q.push("max-keys=1000".to_string());
            q.push(format!("prefix={}", uri_encode(prefix, true)));
            if token.is_none() {
                q.push(format!("start-after={}", uri_encode(&start_after, true)));
            }
            let query = q.join("&");
            let resp = self.get(client, &bucket_path, &query).await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(format!("S3 listing answered {status}"));
            }
            let text = String::from_utf8(body(resp, MAX_LISTING).await?)
                .map_err(|_| "the S3 listing is not UTF-8".to_string())?;
            let page = parse_listing(&text);
            let mut past_checkpoints = false;
            for key in page.keys {
                match key.strip_prefix(prefix) {
                    Some(rest) if is_checkpoint_key(rest) => newest = Some(key),
                    // Keys sort by name, and every checkpoint key starts with a digit: a key
                    // that starts with a later byte (the anchors, `anchor-...`) comes after
                    // every one. Any other key (one of another tool, between the checkpoint
                    // keys) is skipped, and the listing goes on.
                    Some(rest) if rest.bytes().next().is_some_and(|b| b > b'9') => {
                        past_checkpoints = true;
                    }
                    _ => {}
                }
            }
            match page.next {
                Some(t) if page.truncated && !past_checkpoints => token = Some(t),
                _ => return Ok(newest),
            }
        }
        Err(format!(
            "the S3 listing has more than {MAX_LIST_PAGES} pages of checkpoints past the \
             newest delivery the database records"
        ))
    }

    /// The newest checkpoint of the chain of `tenant`, listed from `hint` and fetched with
    /// `client`.
    async fn read(
        &self,
        client: &reqwest::Client,
        tenant: Option<&str>,
        hint: u64,
    ) -> Result<Option<ShippedCheckpoint>, String> {
        // A tenant's objects are under a prefix of their own; the default chain's listing
        // passes over them (they sort after every checkpoint key, as the anchors do).
        let prefix = super::chain_prefix(&self.prefix, tenant);
        let prefix = prefix.as_str();
        let Some(key) = self.newest_key(client, prefix, hint).await? else {
            return Ok(None);
        };
        let path = format!(
            "/{}/{}",
            uri_encode(&self.bucket, true),
            uri_encode(&key, false)
        );
        let resp = self.get(client, &path, "").await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("S3 answered {status} for the newest checkpoint"));
        }
        let shipped = parse(&body(resp, MAX_CHECKPOINT).await?)?;
        // The key names the seq and the start of the digest: they must agree.
        let rest = key.strip_prefix(prefix).unwrap_or_default();
        let expected = format!(
            "{:020}-{}.json",
            shipped.checkpoint.seq,
            &shipped.checkpoint_sha256[..16.min(shipped.checkpoint_sha256.len())]
        );
        if rest != expected {
            return Err("the newest checkpoint object does not match its key".into());
        }
        Ok(Some(shipped))
    }
}

impl ReadReference for S3Reference {
    fn newest_in(
        &self,
        tenant: Option<&str>,
        hint: u64,
    ) -> Result<Option<ShippedCheckpoint>, String> {
        block(async {
            let client =
                sink_client(&self.endpoint, self.timeout, &self.roots).map_err(request_failed)?;
            self.read(&client, tenant, hint).await
        })
    }

    fn newest_of(&self, asks: &[Ask<'_>], until: Instant) -> Vec<Answer> {
        block_all(asks.len(), async {
            let client =
                sink_client(&self.endpoint, self.timeout, &self.roots).map_err(request_failed)?;
            let reads: Vec<_> = asks
                .iter()
                .map(|a| self.read(&client, a.tenant, a.hint))
                .collect();
            Ok(all_by(reads, until).await)
        })
    }

    fn kind(&self) -> &'static str {
        "s3"
    }
}

/// `<seq, 20 digits>-<16 hex>.json`.
fn is_checkpoint_key(rest: &str) -> bool {
    let b = rest.as_bytes();
    b.len() == 20 + 1 + 16 + 5
        && b[..20].iter().all(u8::is_ascii_digit)
        && b[20] == b'-'
        && b[21..37].iter().all(u8::is_ascii_hexdigit)
        && rest.ends_with(".json")
}

/// One page of a `ListObjectsV2` answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct Listing {
    keys: Vec<String>,
    truncated: bool,
    next: Option<String>,
}

/// The keys, `IsTruncated` and `NextContinuationToken` of a listing (no XML parser: the
/// elements are plain text with the five XML escapes).
fn parse_listing(text: &str) -> Listing {
    fn unescape(s: &str) -> String {
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    }
    fn elements(text: &str, name: &str) -> Vec<String> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(i) = rest.find(&open) {
            let after = &rest[i + open.len()..];
            let Some(j) = after.find(&close) else { break };
            out.push(unescape(&after[..j]));
            rest = &after[j + close.len()..];
        }
        out
    }
    Listing {
        keys: elements(text, "Key"),
        truncated: elements(text, "IsTruncated")
            .first()
            .is_some_and(|v| v == "true"),
        next: elements(text, "NextContinuationToken").into_iter().next(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_page_is_read() {
        let xml = "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>true</IsTruncated>\
                   <Contents><Key>p/00000000000000000012-0123456789abcdef.json</Key></Contents>\
                   <Contents><Key>p/a&amp;b</Key></Contents>\
                   <NextContinuationToken>tok/en=</NextContinuationToken></ListBucketResult>";
        let l = parse_listing(xml);
        assert_eq!(
            l.keys,
            vec!["p/00000000000000000012-0123456789abcdef.json", "p/a&b"]
        );
        assert!(l.truncated);
        assert_eq!(l.next.as_deref(), Some("tok/en="));
        assert_eq!(parse_listing("<x/>"), Listing::default());
    }

    #[test]
    fn only_checkpoint_keys_count() {
        assert!(is_checkpoint_key(
            "00000000000000000012-0123456789abcdef.json"
        ));
        assert!(!is_checkpoint_key(
            "anchor-00000000000000000012-0123456789abcdef.json"
        ));
        assert!(!is_checkpoint_key(
            "0000000000000000012-0123456789abcdef.json"
        ));
        assert!(!is_checkpoint_key(
            "00000000000000000012-0123456789abcdeg.json"
        ));
    }

    /// A fake S3 bucket: `ListObjectsV2` two keys a page (so the reader follows continuation
    /// tokens), honouring `prefix` and `start-after`, and `GET` of an object. It records each
    /// listing's query and whether every request was signed.
    #[derive(Default)]
    struct Bucket {
        objects: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        listings: std::sync::Mutex<Vec<std::collections::HashMap<String, String>>>,
        unsigned: std::sync::atomic::AtomicUsize,
    }

    async fn fake_s3(bucket: std::sync::Arc<Bucket>) -> String {
        use axum::extract::{Path, Query, State};
        use axum::http::HeaderMap;
        use axum::response::IntoResponse;
        type Q = Query<std::collections::HashMap<String, String>>;
        fn signed(h: &HeaderMap, b: &Bucket) {
            let ok = h
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential="));
            if !ok {
                b.unsigned.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        async fn list(
            State(b): State<std::sync::Arc<Bucket>>,
            h: HeaderMap,
            Query(q): Q,
        ) -> axum::response::Response {
            signed(&h, &b);
            b.listings.lock().unwrap().push(q.clone());
            let prefix = q.get("prefix").cloned().unwrap_or_default();
            let after = q
                .get("continuation-token")
                .or(q.get("start-after"))
                .cloned()
                .unwrap_or_default();
            let keys: Vec<String> = b
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(&prefix) && **k > after)
                .cloned()
                .collect();
            let page: Vec<&String> = keys.iter().take(2).collect();
            let more = keys.len() > 2;
            let mut xml = format!("<ListBucketResult><IsTruncated>{more}</IsTruncated>");
            for k in &page {
                xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
            }
            if more {
                xml.push_str(&format!(
                    "<NextContinuationToken>{}</NextContinuationToken>",
                    page.last().unwrap()
                ));
            }
            xml.push_str("</ListBucketResult>");
            xml.into_response()
        }
        async fn object(
            State(b): State<std::sync::Arc<Bucket>>,
            h: HeaderMap,
            Path((_bucket, key)): Path<(String, String)>,
        ) -> axum::response::Response {
            signed(&h, &b);
            match b.objects.lock().unwrap().get(&key) {
                Some(v) => v.clone().into_response(),
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
        let app = axum::Router::new()
            .route("/{bucket}", axum::routing::get(list))
            .route("/{bucket}/{*key}", axum::routing::get(object))
            .with_state(bucket);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    fn shipped(signer: &attenuo_token::DetachedSigner, seq: u64) -> ShippedCheckpoint {
        let cp = attenuo_audit::Checkpoint::sign(
            signer,
            seq,
            &format!("{seq:064x}"),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
        ShippedCheckpoint::new(&cp, None)
    }

    fn key_of(prefix: &str, s: &ShippedCheckpoint) -> String {
        format!(
            "{prefix}{:020}-{}.json",
            s.checkpoint.seq,
            &s.checkpoint_sha256[..16]
        )
    }

    /// The S3 reader lists from the hint, follows continuation tokens, skips the anchors and
    /// other keys, and fetches the highest checkpoint key, signed; an object that does not
    /// match its key is refused; an empty prefix holds none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_s3_reader_finds_the_newest_checkpoint() {
        let bucket = std::sync::Arc::new(Bucket::default());
        let endpoint = fake_s3(bucket.clone()).await;
        let signer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        let prefix = "attenuo/checkpoints/";
        let mut cfg = SinkSection::new(SinkKind::S3);
        cfg.endpoint = Some(endpoint);
        cfg.bucket = Some("b".into());
        cfg.access_key_id = Some(["test", "id"].concat());
        cfg.secret_access_key = Some(["test", "secret"].concat());
        let reader = from_config(&cfg).unwrap().expect("s3 is read back");
        assert_eq!(reader.kind(), "s3");
        let reader = std::sync::Arc::new(reader);
        let read = |hint: u64| {
            let r = reader.clone();
            async move {
                tokio::task::spawn_blocking(move || r.newest(hint))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(read(0).await.unwrap(), None, "an empty bucket holds none");
        {
            let mut o = bucket.objects.lock().unwrap();
            for seq in [3, 5, 8, 13, 21] {
                let s = shipped(&signer, seq);
                o.insert(key_of(prefix, &s), s.to_canonical_json());
            }
            o.insert(format!("{prefix}anchor-x.json"), b"{}".to_vec());
            o.insert(
                "other/00000000000000000099-0000000000000000.json".into(),
                b"{}".to_vec(),
            );
        }
        let got = read(5).await.unwrap().expect("a checkpoint");
        assert_eq!(got.checkpoint.seq, 21);
        let listings = bucket.listings.lock().unwrap().clone();
        let last = listings.len();
        assert!(last >= 3, "pages were not followed: {listings:?}");
        assert_eq!(
            listings[1].get("start-after").map(String::as_str),
            Some(format!("{prefix}{:020}", 4).as_str()),
            "the listing does not start at the hint"
        );
        assert!(listings[2].contains_key("continuation-token"));
        assert_eq!(bucket.unsigned.load(std::sync::atomic::Ordering::SeqCst), 0);
        // An object whose body is another checkpoint than its key names is refused.
        {
            let mut o = bucket.objects.lock().unwrap();
            let other = shipped(&signer, 7).to_canonical_json();
            let newest = shipped(&signer, 34);
            o.insert(key_of(prefix, &newest), other);
        }
        let err = read(0).await.expect_err("a mismatched object");
        assert!(err.contains("does not match its key"), "{err}");
    }

    /// Plan PR 5, part 5c: each chain's reference is read from its own prefix. The default
    /// chain's reader passes over every tenant's objects (they sort after its checkpoint keys),
    /// and a tenant's reader finds only that tenant's newest checkpoint, never the default
    /// chain's or another tenant's, even when theirs has a higher seq.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_s3_reader_reads_each_chain_under_its_own_prefix() {
        let bucket = std::sync::Arc::new(Bucket::default());
        let endpoint = fake_s3(bucket.clone()).await;
        let signer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        let prefix = "attenuo/checkpoints/";
        let mut cfg = SinkSection::new(SinkKind::S3);
        cfg.endpoint = Some(endpoint);
        cfg.bucket = Some("b".into());
        cfg.access_key_id = Some(["test", "id"].concat());
        cfg.secret_access_key = Some(["test", "secret"].concat());
        let reader = std::sync::Arc::new(from_config(&cfg).unwrap().expect("s3 is read back"));
        let tenant_cp = |t: &str, seq: u64| {
            let chain = attenuo_audit::ChainRef::of(&attenuo_core::TenantId::parse(t).unwrap());
            let cp = attenuo_audit::Checkpoint::sign_in(
                &signer,
                &chain,
                seq,
                &format!("{seq:064x}"),
                time::OffsetDateTime::now_utc(),
            )
            .unwrap();
            ShippedCheckpoint::new(&cp, None)
        };
        {
            let mut o = bucket.objects.lock().unwrap();
            for s in [shipped(&signer, 4), shipped(&signer, 9)] {
                o.insert(key_of(prefix, &s), s.to_canonical_json());
            }
            for s in [tenant_cp("acme", 3), tenant_cp("acme", 7)] {
                o.insert(key_of(&format!("{prefix}acme/"), &s), s.to_canonical_json());
            }
            let s = tenant_cp("zeta", 50);
            o.insert(key_of(&format!("{prefix}zeta/"), &s), s.to_canonical_json());
        }
        let read = |tenant: Option<&'static str>| {
            let r = reader.clone();
            async move {
                tokio::task::spawn_blocking(move || r.newest_in(tenant, 0))
                    .await
                    .unwrap()
            }
        };
        let default = read(None).await.unwrap().expect("the default chain's");
        assert_eq!(
            (default.checkpoint.seq, default.checkpoint.tenant),
            (9, None)
        );
        let acme = read(Some("acme")).await.unwrap().expect("acme's");
        assert_eq!(
            (acme.checkpoint.seq, acme.checkpoint.tenant.as_deref()),
            (7, Some("acme"))
        );
        assert_eq!(
            read(Some("other")).await.unwrap(),
            None,
            "no chain of its own"
        );
        let listed: Vec<String> = bucket
            .listings
            .lock()
            .unwrap()
            .iter()
            .filter_map(|q| q.get("prefix").cloned())
            .collect();
        assert!(listed.contains(&format!("{prefix}acme/")), "{listed:?}");
        // The three in one call, each from its own hint: the same answers, each under its own
        // prefix.
        bucket.listings.lock().unwrap().clear();
        let r = reader.clone();
        let many = tokio::task::spawn_blocking(move || {
            let asks = [("zeta", 50), ("other", 0), ("acme", 7)].map(|(t, hint)| Ask {
                tenant: Some(t),
                hint,
            });
            r.newest_of(&asks, Instant::now() + Duration::from_secs(60))
        })
        .await
        .unwrap();
        let seqs: Vec<Option<u64>> = many.iter().map(seq_of).collect();
        assert_eq!(seqs, vec![Some(50), None, Some(7)]);
        let listed = bucket.listings.lock().unwrap().clone();
        assert_eq!(listed.len(), 3);
        for q in listed {
            let after = match q["prefix"].strip_prefix(prefix) {
                Some("zeta/") => 49,
                Some("other/") => 0,
                Some("acme/") => 6,
                other => panic!("{other:?}"),
            };
            assert_eq!(q["start-after"], format!("{}{after:020}", q["prefix"]));
        }
    }

    /// Plan PR 5, part 5c: the S3 key, the file and the webhook header of a tenant's items name
    /// the tenant; the default chain's are as before.
    #[test]
    fn a_tenants_items_go_to_a_place_of_their_own() {
        assert_eq!(super::super::chain_prefix("p/", None), "p/");
        assert_eq!(super::super::chain_prefix("p/", Some("acme")), "p/acme/");
        let w = WebhookReference {
            url: "https://r.example/newest".into(),
            bearer: None,
            timeout: Duration::from_secs(1),
            roots: Vec::new(),
        };
        assert_eq!(w.url_for(None), "https://r.example/newest");
        assert_eq!(
            w.url_for(Some("acme")),
            "https://r.example/newest?tenant=acme"
        );
        let w = WebhookReference {
            url: "https://r.example/newest?x=1".into(),
            ..w
        };
        assert_eq!(
            w.url_for(Some("acme")),
            "https://r.example/newest?x=1&tenant=acme"
        );
    }

    /// Finding C7: a key of another tool between the checkpoint keys does not end the listing
    /// (the reader goes on to the newest checkpoint), and a listing longer than
    /// [`MAX_LIST_PAGES`] pages of checkpoint keys is an error, not the newest of what was
    /// read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_s3_reader_skips_foreign_keys_and_bounds_its_pages() {
        let bucket = std::sync::Arc::new(Bucket::default());
        let endpoint = fake_s3(bucket.clone()).await;
        let signer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        let prefix = "attenuo/checkpoints/";
        let mut cfg = SinkSection::new(SinkKind::S3);
        cfg.endpoint = Some(endpoint);
        cfg.bucket = Some("b".into());
        cfg.access_key_id = Some(["test", "id"].concat());
        cfg.secret_access_key = Some(["test", "secret"].concat());
        let reader = std::sync::Arc::new(from_config(&cfg).unwrap().expect("s3 is read back"));
        let read = |hint: u64| {
            let r = reader.clone();
            async move {
                tokio::task::spawn_blocking(move || r.newest(hint))
                    .await
                    .unwrap()
            }
        };
        {
            let mut o = bucket.objects.lock().unwrap();
            for seq in [3, 5, 8, 13, 21] {
                let s = shipped(&signer, seq);
                o.insert(key_of(prefix, &s), s.to_canonical_json());
            }
            // Between seq 8 and 13 by name, on a page of its own with 13.
            o.insert(format!("{prefix}00000000000000000010-note.txt"), Vec::new());
            o.insert(format!("{prefix}0-readme"), Vec::new());
        }
        let got = read(5).await.unwrap().expect("a checkpoint");
        assert_eq!(got.checkpoint.seq, 21, "the foreign key ended the listing");
        // More pages of checkpoint keys past the hint than the reader reads: an error.
        {
            let mut o = bucket.objects.lock().unwrap();
            for seq in 100..100 + 2 * MAX_LIST_PAGES as u64 + 2 {
                o.insert(format!("{prefix}{seq:020}-{:016x}.json", seq), Vec::new());
            }
        }
        let err = read(100).await.expect_err("too many pages");
        assert!(
            err.contains(&format!("more than {MAX_LIST_PAGES} pages")),
            "{err}"
        );
    }

    /// The webhook reader: 404 and 204 hold none; another status is an error; a body is
    /// parsed; and a webhook without `reference_url` is not read back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_webhook_reader_reads_reference_url() {
        type Answer = std::sync::Arc<std::sync::Mutex<(u16, Vec<u8>)>>;
        let answer = std::sync::Arc::new(std::sync::Mutex::new((404u16, Vec::<u8>::new())));
        let app = axum::Router::new()
            .route(
                "/newest",
                axum::routing::get(
                    |axum::extract::State(a): axum::extract::State<Answer>| async move {
                        let (status, body) = a.lock().unwrap().clone();
                        (axum::http::StatusCode::from_u16(status).unwrap(), body)
                    },
                ),
            )
            .with_state(answer.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let mut cfg = SinkSection::new(SinkKind::Webhook);
        cfg.url = Some(format!("http://{addr}/post"));
        assert!(from_config(&cfg).unwrap().is_none());
        cfg.reference_url = Some(format!("http://{addr}/newest"));
        let reader = std::sync::Arc::new(from_config(&cfg).unwrap().unwrap());
        assert_eq!(reader.kind(), "webhook");
        let read = || {
            let r = reader.clone();
            async move {
                tokio::task::spawn_blocking(move || r.newest(0))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(read().await.unwrap(), None);
        *answer.lock().unwrap() = (204, Vec::new());
        assert_eq!(read().await.unwrap(), None);
        *answer.lock().unwrap() = (500, Vec::new());
        assert!(read().await.is_err());
        let signer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        let s = shipped(&signer, 9);
        *answer.lock().unwrap() = (200, s.to_canonical_json());
        assert_eq!(read().await.unwrap().map(|s| s.checkpoint.seq), Some(9));
        *answer.lock().unwrap() = (200, b"not json".to_vec());
        assert!(read().await.is_err());
    }

    /// A receiver that answers for each tenant with a checkpoint at the seq its name gives
    /// (`t<seq>`), later the lower the seq; `t0` never; `t1` with an error; `t2` with more
    /// bytes than a checkpoint may have.
    #[derive(Default)]
    struct Receiver {
        now: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
        asked: std::sync::Mutex<Vec<String>>,
        from: std::sync::Mutex<std::collections::BTreeSet<std::net::SocketAddr>>,
    }

    async fn receiver(state: std::sync::Arc<Receiver>) -> Box<dyn ReadReference> {
        use axum::extract::{ConnectInfo, Query, State};
        use axum::response::IntoResponse;
        use std::sync::atomic::Ordering::SeqCst;
        async fn newest(
            State(r): State<std::sync::Arc<Receiver>>,
            ConnectInfo(from): ConnectInfo<std::net::SocketAddr>,
            Query(q): Query<std::collections::HashMap<String, String>>,
        ) -> axum::response::Response {
            let tenant = q.get("tenant").cloned().unwrap_or_default();
            r.from.lock().unwrap().insert(from);
            r.asked.lock().unwrap().push(tenant.clone());
            r.most.fetch_max(r.now.fetch_add(1, SeqCst) + 1, SeqCst);
            let seq: u64 = tenant.trim_start_matches('t').parse().unwrap();
            let wait = match seq {
                0 => 60_000,
                n => 60 - n.min(50),
            };
            tokio::time::sleep(Duration::from_millis(wait)).await;
            r.now.fetch_sub(1, SeqCst);
            match seq {
                1 => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                2 => vec![b' '; MAX_CHECKPOINT + 1].into_response(),
                n => shipped(&test_signer(), n)
                    .to_canonical_json()
                    .into_response(),
            }
        }
        let app = axum::Router::new()
            .route("/newest", axum::routing::get(newest))
            .with_state(state)
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let mut cfg = SinkSection::new(SinkKind::Webhook);
        cfg.url = Some(format!("http://{addr}/post"));
        cfg.reference_url = Some(format!("http://{addr}/newest"));
        cfg.timeout_seconds = 120;
        from_config(&cfg).unwrap().unwrap()
    }

    fn test_signer() -> attenuo_token::DetachedSigner {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer()
    }

    /// Many chains are read side by side, at most [`READS_AT_ONCE`], each once and over
    /// connections that are used again; the answers stand in the order asked, whichever came
    /// first, and a chain that could not be read is an error of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn many_chains_are_read_side_by_side_and_answered_in_order() {
        use std::sync::atomic::Ordering::SeqCst;
        let state = std::sync::Arc::new(Receiver::default());
        let reader = receiver(state.clone()).await;
        let names: Vec<String> = (1..=100).map(|n| format!("t{n}")).collect();
        let answers = tokio::task::spawn_blocking(move || {
            let asks: Vec<Ask<'_>> = names
                .iter()
                .map(|n| Ask {
                    tenant: Some(n),
                    hint: 0,
                })
                .collect();
            reader.newest_of(&asks, Instant::now() + Duration::from_secs(60))
        })
        .await
        .unwrap();
        assert_eq!(answers.len(), 100);
        assert!(matches!(&answers[0], Answer::NotRead(why) if why.contains("500")));
        assert!(matches!(&answers[1], Answer::NotRead(why) if why.contains("larger than")));
        for (n, answer) in (3..=100).zip(&answers[2..]) {
            assert_eq!(seq_of(answer), Some(n));
        }
        let most = state.most.load(SeqCst);
        assert!(most > 1 && most <= READS_AT_ONCE, "{most} at once");
        let mut asked = state.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 100);
        asked.sort_unstable();
        asked.dedup();
        assert_eq!(asked.len(), 100, "each chain once");
        // One more than those at once: the answer that was too large ends its connection.
        let connections = state.from.lock().unwrap().len();
        assert!(
            connections <= READS_AT_ONCE + 1,
            "{connections} connections"
        );
    }

    /// The seq of the checkpoint read; `None` when the sink holds none.
    fn seq_of(a: &Answer) -> Option<u64> {
        match a {
            Answer::Read(s) => s.as_ref().map(|s| s.checkpoint.seq),
            other => panic!("{other:?}"),
        }
    }

    /// Chains the sink never answers for are late, each after a third of the time, long before
    /// the request's own limit; the chains beside and behind them are read. When the time is
    /// over the call ends, and what was not read is late too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_chain_that_never_answers_is_late_and_the_others_are_read() {
        async fn ask(names: Vec<&'static str>, time: Duration) -> (Vec<Answer>, Duration) {
            let reader = receiver(std::sync::Arc::default()).await;
            tokio::task::spawn_blocking(move || {
                let asks: Vec<Ask<'_>> = names
                    .iter()
                    .map(|t| Ask {
                        tenant: Some(t),
                        hint: 0,
                    })
                    .collect();
                let start = Instant::now();
                (reader.newest_of(&asks, start + time), start.elapsed())
            })
            .await
            .unwrap()
        }
        // As many as are read at once never answer, and stand before two that do.
        let mut names = vec!["t0"; READS_AT_ONCE];
        names.extend(["t9", "t8"]);
        let (out, took) = ask(names, Duration::from_secs(9)).await;
        assert_eq!(out[..READS_AT_ONCE], vec![Answer::Late; READS_AT_ONCE]);
        assert_eq!(
            out[READS_AT_ONCE..].iter().map(seq_of).collect::<Vec<_>>(),
            [Some(9), Some(8)]
        );
        assert!(took >= Duration::from_secs(3), "{took:?}");
        // Four rounds of them do not fit: what was answered before stays.
        let mut names = vec!["t9"];
        names.extend(vec!["t0"; 4 * READS_AT_ONCE]);
        names.push("t8");
        let (out, took) = ask(names, Duration::from_millis(1500)).await;
        assert_eq!(seq_of(&out[0]), Some(9));
        assert_eq!(out[1..], vec![Answer::Late; 4 * READS_AT_ONCE + 1]);
        assert!(took < Duration::from_secs(20), "{took:?}");
        // No time at all: nothing is read.
        let (out, _) = ask(vec!["t9"], Duration::ZERO).await;
        assert_eq!(out, [Answer::Late]);
    }

    /// What a read left on the runtime's blocking threads, such as a name lookup that hangs,
    /// does not hold the caller up.
    #[test]
    fn a_read_does_not_wait_for_what_it_left_behind() {
        let start = Instant::now();
        let (done, hangs) = std::sync::mpsc::channel::<()>();
        block(async move {
            tokio::task::spawn_blocking(move || {
                let _ = hangs.recv_timeout(Duration::from_secs(30));
            });
            Ok(())
        })
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(20));
        drop(done);
    }

    #[test]
    fn the_sink_id_names_the_destination_only() {
        let mut a = SinkSection::new(SinkKind::Webhook);
        a.url = Some("https://r.example/cp".into());
        let mut b = a.clone();
        b.bearer_token = Some("other".into());
        assert_eq!(sink_id(&a), sink_id(&b));
        b.url = Some("https://r.example/other".into());
        assert_ne!(sink_id(&a), sink_id(&b));
        assert_eq!(sink_id(&a).len(), 64);
    }

    /// The id of the webhook sink at `url`.
    fn webhook_id(url: &str) -> String {
        let mut sink = SinkSection::new(SinkKind::Webhook);
        sink.url = Some(url.into());
        sink_id(&sink)
    }

    /// The id is stored with each delivery, so the one of a URL without user info never changes:
    /// it is made of the text as it is written, with nothing normalised.
    #[test]
    fn the_id_of_a_url_without_user_info_is_pinned() {
        for (url, id) in [
            (
                "https://r.example/cp",
                "17ecb297f7dd4557d7dd95a4c1b135999b733d5611480eeec74b432674dd6c0d",
            ),
            (
                "HTTPS://R.Example:443/a/../cp?for=ops@r.example",
                "cd9e6c1d582c2394b3278f6a8a139b16c3639fe9e35071ba31882fc6b46c068e",
            ),
            (
                "https://r.example",
                "cbf249f04134171ac7b715931ac1f8d999ad5fb424f1e44a06a7e2042539a72b",
            ),
            // Nothing before the `@`: no user name and no password.
            (
                "https://@r.example/cp",
                "f164039fcc77453180a25c1e51a2bdaca0a912c26fe954bee23bb64ec92f4d60",
            ),
        ] {
            assert_eq!(webhook_id(url), id, "{url}");
        }
    }

    #[test]
    fn a_user_name_and_a_password_in_the_url_leave_the_id_alone() {
        for (plain, with) in [
            (
                "https://r.example/cp",
                [
                    "https://ops:one@r.example/cp",
                    "https://ops:two@r.example/cp",
                    "https://ops@r.example/cp",
                    "https://:one@r.example/cp",
                    "https://ops:p@ss@r.example/cp",
                    "https:///ops:one@r.example/cp",
                ],
            ),
            (
                "https://R.example:443?for=ops@r.example",
                [
                    "https://ops:one@R.example:443?for=ops@r.example",
                    "https://ops:two@R.example:443?for=ops@r.example",
                    "https://ops@R.example:443?for=ops@r.example",
                    "https://:one@R.example:443?for=ops@r.example",
                    "https://ops:p@ss@R.example:443?for=ops@r.example",
                    "https://o%40ps:one@R.example:443?for=ops@r.example",
                ],
            ),
        ] {
            for url in with {
                assert_eq!(webhook_id(url), webhook_id(plain), "{url}");
            }
        }
        // The host and the path still tell two sinks apart.
        assert_ne!(
            webhook_id("https://ops:one@r.example/cp"),
            webhook_id("https://ops:one@r.example/other")
        );
    }
}
