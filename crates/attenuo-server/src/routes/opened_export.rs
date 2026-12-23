//! `GET /admin/audit/export?open=true`, of a tenant's chain and of the platform's too: an opened
//! copy of the log (`attenuo_audit::OPENED_FORMAT`), with the records of sealed entries in the
//! clear. It is a copy to read, never evidence: no verifier and no import takes it.
//!
//! **Order.** A page of entries is read, and the read ends, before any of them is opened: a key
//! service may take seconds, and no connection waits for it. The entries are opened on the
//! blocking pool in steps, each sent as it is done, so one export holds at most one thread, and a
//! client sees lines while a slow key service answers.
//!
//! **How long.** As the clear export, the copy has no limit of its own: a client that does not
//! read holds nothing but its page. Each key call has the bounds of the key ring, and the first
//! key that cannot be had ends the stream. When the client goes away, the step at work ends
//! after the record it is opening.
//!
//! **Never short.** The last line counts the entries, and only a copy that got to its end has it.
//! A key that cannot be had for now, a fault of the store and a prune that takes entries still to
//! come end the stream with an error. An entry whose key was withdrawn, or that does not open,
//! will not open later either: its envelope is written, marked, and the copy goes on.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{AuditEntry, OpenedEnd};
use axum::body::Bytes;

use super::admin::{ChainView, ExportRange};
use crate::error::ApiError;
use crate::opened::Opener;
use crate::state::AppState;

/// A step ends once it took this long, or holds [`STEP_BYTES`]. Many records open under one key
/// with no call to a service, so a page is mostly one step.
const STEP_TIME: Duration = Duration::from_secs(1);
const STEP_BYTES: usize = 256 * 1024;

/// 400 `invalid_request` for a chain with no keys. An answer in the clear format instead would
/// not be what was asked for, and one that opened nothing would look as if there were nothing to
/// open.
pub(super) fn refuse_without_keys(view: &ChainView) -> Result<(), ApiError> {
    use attenuo_audit::AuditLog as _;
    if view.audit.seals_records() {
        return Ok(());
    }
    Err(ApiError::bad_request(
        "invalid_request",
        "`open` opens sealed records, and this chain has no keys here: its records are not \
         sealed. Take the export without `open`",
    ))
}

/// Tells the step at work, when the stream is dropped, that nobody reads what it opens.
struct Gone(Arc<AtomicBool>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// An opened copy as it is written.
struct Copying {
    state: Arc<AppState>,
    view: ChainView,
    range: ExportRange,
    /// The first seq that was not read yet.
    next: u64,
    /// Entries read and not opened yet.
    page: VecDeque<AuditEntry>,
    counts: OpenedEnd,
    /// The last line was written, or an error was sent in its place.
    over: bool,
    gone: Gone,
}

/// The body of the copy of `range` whose first line is `header`.
pub(super) fn body(
    state: Arc<AppState>,
    view: ChainView,
    range: ExportRange,
    header: String,
) -> axum::body::Body {
    use futures_util::{stream, StreamExt as _};
    let copying = Copying {
        next: range.from,
        state,
        view,
        range,
        page: VecDeque::new(),
        counts: OpenedEnd::default(),
        over: false,
        gone: Gone(Arc::default()),
    };
    let rest = stream::unfold(copying, |mut c| async move {
        if c.over {
            return None;
        }
        let item = c.step().await.map_err(|why| {
            tracing::warn!("opened audit export ended early: {why}");
            c.over = true;
            std::io::Error::other(why)
        });
        Some((item, c))
    });
    let first = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(header)) });
    axum::body::Body::from_stream(first.chain(rest))
}

impl Copying {
    /// The next lines.
    async fn step(&mut self) -> Result<Bytes, String> {
        if self.page.is_empty() && self.next <= self.range.to {
            let entries = self.range.page(&self.state, &self.view, self.next).await?;
            // Nothing the filter keeps is left: the range is read.
            self.next = entries.last().map_or(self.range.to, |e| e.seq) + 1;
            self.page = entries.into();
        }
        if self.page.is_empty() {
            self.over = true;
            return Ok(Bytes::from(self.counts.line()));
        }
        let mut page = std::mem::take(&mut self.page);
        let mut counts = self.counts;
        let gone = Arc::clone(&self.gone.0);
        let (lines, page, counts) = self
            .view
            .blocking(&self.state, move |_, view| {
                let started = Instant::now();
                let mut opener = Opener::new(&*view.audit);
                let mut lines = String::new();
                while lines.len() < STEP_BYTES && started.elapsed() < STEP_TIME {
                    if gone.load(Ordering::Relaxed) {
                        return Err("the client went away".to_owned());
                    }
                    let Some(entry) = page.pop_front() else { break };
                    let opened = opener
                        .open(&entry)
                        .map_err(|e| format!("the entry at seq {}: {e}", entry.seq))?;
                    lines.push_str(&counts.entry_line(&entry, opened.as_ref().map_err(|w| *w)));
                }
                Ok((lines, page, counts))
            })
            .await?;
        (self.page, self.counts) = (page, counts);
        Ok(Bytes::from(lines))
    }
}
