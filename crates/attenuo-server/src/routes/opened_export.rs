//! `GET /admin/audit/export?open=true`, of a tenant's chain and of the platform's too: an opened
//! copy of the log (`attenuo_audit::OPENED_FORMAT`), with the records of sealed entries in the
//! clear. It is a copy to read, never evidence: no verifier and no import takes it.
//!
//! **Order.** A page of entries is read, and the read ends, before any of them is opened: a key
//! service may take seconds, and no connection waits for it. The entries are opened on the
//! blocking pool in steps, each sent as it is done, so one export holds at most one thread, and a
//! client sees lines while a slow key service answers.
//!
//! **How many.** A copy holds a place from its request on
//! ([`crate::limits::Limits::start_opened_copy`]), so that copies that wait for a slow key
//! service cannot take the blocking pool from everybody else. A task of its own makes the lines
//! and holds the place, and ends no sooner than the step at work: a call to a key service whose
//! client went away still has its thread, so it still has its place.
//!
//! **How long.** A step looks at the time and at its client between two records, so it holds its
//! thread for at most [`STEP_TIME`] and the key calls of one record, each of which the key ring
//! bounds. The first key that cannot be had ends the stream. A client that takes no line for
//! [`MOST_IDLE`] loses its copy, since it keeps the place of another one. That time counts from
//! the start, by the task and not by the body: a body that is kept and never read keeps no
//! place either. Over HTTP/1.1, all that the listeners speak, no client brings that about; over
//! HTTP/2 one could, with a window of 0. The whole of a copy has no limit.
//!
//! **Never short.** The last line counts the entries, and only a copy that got to its end has it.
//! A key that cannot be had for now, a fault of the store and a prune that takes entries still to
//! come end the stream with an error. An entry whose key was withdrawn, or that does not open,
//! will not open later either: its envelope is written, marked, and the copy goes on.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{AuditEntry, OpenedEnd};
use axum::body::Bytes;
use tokio::sync::mpsc;
use tracing::Instrument as _;

use super::admin::{ChainView, ExportRange};
use crate::cluster::{scoped, Scope};
use crate::error::ApiError;
use crate::limits::ChainPlace;
use crate::opened::Opener;
use crate::refused_keys::RefusedKeys;
use crate::state::AppState;

/// A step ends once it took this long, or holds [`STEP_BYTES`]. Many records open under one key
/// with no call to a service, so a page is mostly one step.
const STEP_TIME: Duration = Duration::from_secs(1);
const STEP_BYTES: usize = 256 * 1024;

/// How long a copy waits for its client to take the next lines.
pub(crate) const MOST_IDLE: Duration = Duration::from_secs(300);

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
    /// The keys that were refused a short while ago: none is asked for again at each step.
    refused: RefusedKeys,
    /// The last line was made.
    over: bool,
    _place: ChainPlace,
}

/// The next lines, and whether they are the last ones; or why the copy cannot go on.
type Lines = Result<(Bytes, bool), String>;

/// The body of the copy of `range` whose first line is `header`. `place` is held until the copy
/// asks for no key any more, whatever became of the body.
pub(super) fn body(
    state: Arc<AppState>,
    view: ChainView,
    range: ExportRange,
    header: String,
    place: ChainPlace,
) -> axum::body::Body {
    let copying = Copying {
        next: range.from,
        state,
        view,
        range,
        page: VecDeque::new(),
        counts: OpenedEnd::default(),
        refused: RefusedKeys::default(),
        over: false,
        _place: place,
    };
    let (lines, taken) = mpsc::channel(1);
    let header = Ok((Bytes::from(header), false));
    lines.try_send(header).expect("the channel is empty");
    let task = copying.run(lines).instrument(tracing::Span::current());
    tokio::spawn(scoped(Scope::current(), task));
    let lines = futures_util::stream::unfold(Some(taken), |taken| async move {
        let mut taken: mpsc::Receiver<Lines> = taken?;
        // The task ends without a last line or an error only when it waited too long for this
        // body to be read, or panicked.
        let next = taken.recv().await;
        let next = next.unwrap_or_else(|| Err("the copy ended early".to_owned()));
        let more = matches!(next, Ok((_, false))).then_some(taken);
        let next = next.map(|(lines, _)| lines);
        Some((next.map_err(std::io::Error::other), more))
    });
    axum::body::Body::from_stream(lines)
}

impl Copying {
    /// Make the lines and hand them to the body, until the last one, an error, or a body that is
    /// gone or that nobody reads. The next lines are made once the ones before were taken, so a
    /// body that nobody reads asks for no key.
    async fn run(mut self, lines: mpsc::Sender<Lines>) {
        while !self.over {
            let room = match tokio::time::timeout(MOST_IDLE, lines.reserve()).await {
                Ok(Ok(room)) => room,
                Ok(Err(_)) => {
                    tracing::info!("opened audit export ended early: its client went away");
                    return;
                }
                Err(_) => {
                    tracing::warn!("opened audit export ended early: its client reads nothing");
                    return;
                }
            };
            let made = self.step(&lines).await;
            if let Err(why) = &made {
                tracing::warn!("opened audit export ended early: {why}");
                self.over = true;
            }
            room.send(made.map(|made| (made, self.over)));
        }
    }

    /// The next lines. A step of a body that is gone makes no more of them.
    async fn step(&mut self, body: &mpsc::Sender<Lines>) -> Result<Bytes, String> {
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
        let refused = std::mem::take(&mut self.refused);
        let body = body.clone();
        let (lines, page, counts, refused) = self
            .view
            .blocking(&self.state, move |_, view| {
                let started = Instant::now();
                let mut opener = Opener::resuming(&*view.audit, refused);
                let mut lines = String::new();
                while lines.len() < STEP_BYTES && started.elapsed() < STEP_TIME && !body.is_closed()
                {
                    let Some(entry) = page.pop_front() else { break };
                    let opened = opener
                        .open(&entry)
                        .map_err(|e| format!("the entry at seq {}: {e}", entry.seq))?;
                    lines.push_str(&counts.entry_line(&entry, opened.as_ref().map_err(|w| *w)));
                }
                Ok::<_, String>((lines, page, counts, opener.into_refused()))
            })
            .await?;
        (self.page, self.counts, self.refused) = (page, counts, refused);
        Ok(Bytes::from(lines))
    }
}
