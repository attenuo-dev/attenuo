//! Rewriting of `text/event-stream` bodies.
//!
//! A Streamable HTTP server may answer a `POST` with an SSE stream instead of a JSON body. The
//! response to a `tools/list` (or any list request) is then the `data:` of one of the stream's
//! events, possibly after notifications and server requests, possibly inside a JSON-RPC batch.
//! [`rewrite_stream`] parses the stream incrementally, runs a callback over the JSON-RPC
//! message(s) of each event, and emits the event again. Events with no `data` are passed on,
//! and comments keep their place; an event whose `data` does not parse is dropped (SR-80); the
//! stream is never buffered beyond one event.
//!
//! The framing rules are those of the WHATWG SSE specification ([`attenuo_core::sse`], which
//! `attenuo connect` reads with too): lines end in `\n`, `\r\n` or `\r`; an empty line ends
//! an event; several `data:` lines of one event are joined with `\n`; one space after the
//! colon is dropped; a final event that is not terminated by an empty line
//! is discarded (a client would discard it too). A UTF-8 byte order mark that opens the stream
//! is dropped, as clients drop it, and an event that is not UTF-8 ends the stream with an
//! error: a client that decodes leniently would read it, so the proxy must not relay what it
//! could not read (SR-77).
//!
//! Nothing goes out that the proxy did not read as a field it knows: every event, on every
//! path, is written again from its `data`, `event`, `id` and `retry` fields, a comment as a bare
//! `:`, with `\n` line ends ([`attenuo_core::sse::canonical`]). A line whose name the proxy
//! does not know is dropped: one that a second byte order mark starts (a client that drops a
//! mark at the start of what it reads would read `data` there), one that a NUL or a space
//! starts, an unknown field. So a client reads exactly the events, and the fields, the proxy
//! screened, whatever line ends it knows and however many marks it drops.

use std::io;

use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::Value;

use crate::answer_room::Meter;

/// The largest single event the proxy buffers by default (the proxy passes
/// `[proxy] max_upstream_body_bytes`).
pub const MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

pub(crate) use attenuo_core::sse::strip_leading_bom;

/// Cuts the whole events off the front of a stream as it arrives. The scan for an event's end
/// goes on from where the last one stopped, so a long line sent in small pieces is read once.
struct Cutter {
    buf: Vec<u8>,
    /// Where the scan for the next event's end goes on ([`attenuo_core::sse::event_end`]).
    scan: usize,
    limit: usize,
    start: bool,
    /// Bytes the scans read, counted for the tests that hold them to linear time.
    #[cfg(test)]
    read: usize,
}

impl Cutter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            scan: 0,
            limit,
            start: true,
            #[cfg(test)]
            read: 0,
        }
    }

    /// The whole events `chunk` completes, as they came, but for the one byte order mark that
    /// may open the stream, which is dropped.
    ///
    /// # Errors
    ///
    /// An [`io::ErrorKind::Other`] error when the incomplete event left in the buffer exceeds
    /// the limit, and [`io::ErrorKind::InvalidData`] when the completed events are not UTF-8
    /// (SR-77: what the proxy relays, it must have been able to read).
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, io::Error> {
        self.buf.extend_from_slice(chunk);
        if !strip_leading_bom(&mut self.buf, &mut self.start) {
            return Ok(Vec::new());
        }
        let mut end = 0;
        loop {
            let from = self.scan;
            let found = attenuo_core::sse::event_end(&self.buf, from);
            #[cfg(test)]
            {
                self.read += found.unwrap_or(self.buf.len()) - from;
            }
            match found {
                Ok(e) => {
                    end = e;
                    self.scan = e;
                }
                Err(resume) => {
                    self.scan = resume;
                    break;
                }
            }
        }
        if self.buf.len() - end > self.limit {
            return Err(too_large());
        }
        // Whole events end in a line break, so no character is split at `end`.
        if std::str::from_utf8(&self.buf[..end]).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SSE event is not UTF-8",
            ));
        }
        self.scan -= end;
        if end == 0 {
            return Ok(Vec::new());
        }
        // The buffer itself goes on, so that a large event is not there twice and its memory
        // does not stay with the stream.
        let rest = self.buf.split_off(end);
        Ok(std::mem::replace(&mut self.buf, rest))
    }
}

/// One whole event as the proxy relays it: written again from the fields it read
/// ([`attenuo_core::sse::canonical`]), so nothing it did not read as a field it knows goes
/// out. Empty for an event with nothing left. `event` is UTF-8 (as [`Cutter::push`] gives it).
fn relayed(event: &[u8]) -> Result<String, io::Error> {
    let text = std::str::from_utf8(event)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SSE event is not UTF-8"))?;
    Ok(attenuo_core::sse::canonical(text))
}

/// An SSE event over the proxy's limit, as it came or as the proxy wrote it.
fn too_large() -> io::Error {
    io::Error::other("SSE event larger than the proxy's limit")
}

/// `written`, the bytes of one event as the proxy writes it, is within `limit`: writing an
/// event again can make it longer (a bare `data` line gains `: `, a number may be printed
/// longer), and a client that holds events to the same limit must be able to read it.
fn within(written: usize, limit: usize) -> Result<(), io::Error> {
    if written > limit {
        return Err(too_large());
    }
    Ok(())
}

/// Incremental SSE event splitter and rewriter.
pub struct SseRewriter {
    cut: Cutter,
}

impl Default for SseRewriter {
    fn default() -> Self {
        Self::new()
    }
}

impl SseRewriter {
    /// A rewriter that buffers at most [`MAX_EVENT_BYTES`] of an incomplete event.
    pub fn new() -> Self {
        Self::with_limit(MAX_EVENT_BYTES)
    }

    /// Buffer at most `limit` bytes of an incomplete event.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            cut: Cutter::new(limit),
        }
    }

    /// Feed a chunk of the stream; returns the bytes of every event completed by it, rewritten.
    /// `f` is called with the parsed JSON of each event that carries valid JSON `data`, and may
    /// modify it. Such an event is re-serialized (so duplicate object keys cannot survive);
    /// an event with no data is written again from its known fields
    /// ([`attenuo_core::sse::canonical`]), one
    /// whose data does not parse is dropped.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] when a completed event is not UTF-8 or a rewritten value
    /// cannot be re-encoded, and an [`io::ErrorKind::Other`] error when the incomplete event left
    /// in the buffer, or an event as it is written, exceeds the limit. The stream should end at
    /// the first error.
    pub fn push(
        &mut self,
        chunk: &[u8],
        f: &mut impl FnMut(&mut Value),
    ) -> Result<Vec<u8>, io::Error> {
        let events = self.cut.push(chunk)?;
        let mut out = Vec::new();
        for event in split_events(&events) {
            let before = out.len();
            rewrite_event(event, f, &mut out)?;
            within(out.len() - before, self.cut.limit)?;
        }
        Ok(out)
    }
}

/// Byte offset just past the first complete event in `buf` (past its terminating empty line).
/// The rules are those `attenuo connect` reads with ([`attenuo_core::sse`]).
fn find_event_end(buf: &[u8]) -> Option<usize> {
    attenuo_core::sse::event_end(buf, 0).ok()
}

fn split_lines(text: &str) -> Vec<&str> {
    attenuo_core::sse::lines(text)
}

/// Split `buf`, which holds whole events (as [`frame_stream`] and [`rewrite_stream`] emit
/// them), into those events, each with its terminating empty line. Trailing bytes that do not
/// end an event are returned as a last element, unchanged.
pub(crate) fn split_events(buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = buf;
    while let Some(end) = find_event_end(rest) {
        let (event, tail) = rest.split_at(end);
        out.push(event);
        rest = tail;
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// The JSON of an event's `data`, if it has data that parses as JSON (the same reading as
/// [`SseRewriter`]).
pub(crate) fn event_json(event: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(event).ok()?;
    let lines = split_lines(text);
    let data = data_lines(&lines);
    (!data.is_empty())
        .then(|| parse_data(&data.join("\n")))
        .flatten()
}

/// Parse an event's joined `data` as JSON the way clients do. `serde_json` refuses a `\u`
/// escape of a UTF-16 surrogate without its pair (`"\ud800"`), which `JSON.parse` and
/// Python's `json` accept, so a message the proxy could not parse would still be read by
/// those clients, unlabelled and unrewritten (SR-78). Such an escape is read as U+FFFD, as
/// `JSON.parse` would print it; everything else is parsed as is.
pub(crate) fn parse_data(text: &str) -> Option<Value> {
    match serde_json::from_str::<Value>(text) {
        Ok(v) => Some(v),
        Err(_) if text.contains("\\u") => {
            serde_json::from_str::<Value>(&replace_lone_surrogates(text)).ok()
        }
        Err(_) => None,
    }
}

/// `text` with every `\uXXXX` escape of an unpaired UTF-16 surrogate replaced by `\ufffd`.
/// A backslash is only valid JSON inside a string, so escapes are found without tracking
/// strings: each `\` takes the character after it.
pub(crate) fn replace_lone_surrogates(text: &str) -> String {
    fn unit(b: &[u8], at: usize) -> Option<u16> {
        let hex = b.get(at..at + 6)?;
        if hex[0] != b'\\' || hex[1] != b'u' {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(&hex[2..]).ok()?, 16).ok()
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        match unit(b, i) {
            // A pair: kept.
            Some(0xD800..=0xDBFF) if matches!(unit(b, i + 6), Some(0xDC00..=0xDFFF)) => i += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&text[copied..i]);
                out.push_str("\\ufffd");
                i += 6;
                copied = i;
            }
            Some(_) => i += 6,
            None => i += 2,
        }
    }
    out.push_str(&text[copied.min(text.len())..]);
    out
}

/// Does `event` carry data (at least one `data` line)? True for an event that is not UTF-8,
/// whose lines the proxy cannot read. With [`event_json`], tells an event whose data the proxy
/// could not parse, which a client with another JSON parser may still read (SR-79).
pub(crate) fn has_data(event: &[u8]) -> bool {
    std::str::from_utf8(event).map_or(true, |text| !data_lines(&split_lines(text)).is_empty())
}

/// One `message` event carrying `message` as its data.
pub(crate) fn message_event(message: &Value) -> Vec<u8> {
    format!(
        "event: message\ndata: {}\n\n",
        serde_json::to_string(message).unwrap_or_default()
    )
    .into_bytes()
}

/// The values of an event's `data` lines.
fn data_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    attenuo_core::sse::data_values(lines)
}

/// Run `f` over the JSON `data` of one whole `event` and write the event to `out`: re-encoded
/// (other fields kept) when the data is JSON, as it came (line ends written `\n`) when it has
/// no data, and not at all when its data does not parse (SR-80). When `f` sets the message to
/// `null` (it dropped every message in it), only the event's `id` lines are written.
pub(crate) fn rewrite_event(
    event: &[u8],
    f: &mut impl FnMut(&mut Value),
    out: &mut Vec<u8>,
) -> Result<(), io::Error> {
    let text = relayed(event)?;
    let lines = split_lines(&text);
    let data = data_lines(&lines);
    // A large event is not copied more than it has to be: almost all have one line of data.
    let parsed = match data[..] {
        [] => None,
        [one] => parse_data(one),
        _ => parse_data(&data.join("\n")),
    };
    let Some(mut message) = parsed else {
        if data.is_empty() {
            out.extend_from_slice(text.as_bytes());
        } else {
            // Data the proxy cannot parse, which a client with another JSON parser may still
            // read: `f` never saw it, so it is not relayed (SR-80).
            crate::log_window::bounded_warn!(
                crate::log_window::STREAM_LOG.allow("unparsed_event"),
                bytes = event.len(),
                "upstream SSE event whose data does not parse; dropped"
            );
        }
        return Ok(());
    };
    f(&mut message);
    if message.is_null() {
        // `f` dropped every message of the event. Its `id` still moves the client's
        // `Last-Event-ID` on, but an event with no data is never dispatched.
        let ids: Vec<&&str> = lines
            .iter()
            .filter(|l| {
                l.strip_prefix("id")
                    .is_some_and(|r| r.is_empty() || r.starts_with(':'))
            })
            .collect();
        for line in &ids {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        if !ids.is_empty() {
            out.push(b'\n');
        }
        return Ok(());
    }
    out.reserve(text.len() + 16);
    let mut wrote_data = false;
    for line in lines.iter().filter(|l| !l.is_empty()) {
        let is_data = line
            .strip_prefix("data")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'));
        if is_data {
            if !wrote_data {
                out.extend_from_slice(b"data: ");
                serde_json::to_writer(&mut *out, &message)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.push(b'\n');
                wrote_data = true;
            }
        } else {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }
    out.push(b'\n');
    Ok(())
}

/// Incremental SSE event splitter that emits complete events, each written again from the
/// fields the proxy read in it, holding back a partial one. Used where the proxy relays a
/// stream without rewriting messages but must be able to append an event of its own at any
/// point (see [`crate::guard`]).
pub struct SseFramer {
    cut: Cutter,
}

impl Default for SseFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl SseFramer {
    /// A framer that buffers at most [`MAX_EVENT_BYTES`] of an incomplete event.
    pub fn new() -> Self {
        Self::with_limit(MAX_EVENT_BYTES)
    }

    /// Buffer at most `limit` bytes of an incomplete event.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            cut: Cutter::new(limit),
        }
    }

    /// Feed a chunk; returns every event it completes, each written again from the fields
    /// the proxy read in it ([`attenuo_core::sse::canonical`]): a byte order mark that opens
    /// the stream is dropped, as a client drops it, and so is every line that is not a field
    /// the proxy knows (a second byte order mark, an unknown name), and line ends are `\n`.
    ///
    /// # Errors
    ///
    /// An [`io::ErrorKind::Other`] error when the incomplete event left in the buffer, or an
    /// event as it is written, exceeds the limit, and [`io::ErrorKind::InvalidData`] when a
    /// completed event is not UTF-8.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, io::Error> {
        let events = self.cut.push(chunk)?;
        let mut out = Vec::with_capacity(events.len());
        for event in split_events(&events) {
            let text = relayed(event)?;
            within(text.len(), self.cut.limit)?;
            out.extend_from_slice(text.as_bytes());
        }
        Ok(out)
    }
}

/// The most bytes of a stream that are read at once. What arrives together is counted together
/// ([`Meter`]), so that many small messages that arrive in one chunk do not cost what a large one
/// does.
const AT_ONCE: usize = 8 * 1024;

/// What an upstream's bytes run through.
trait Reads {
    /// The events that `bytes` complete, as they go on.
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, io::Error>;
    /// What was read of the event that is not complete.
    fn incomplete(&self) -> &[u8];
}

impl Reads for SseFramer {
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
        SseFramer::push(self, bytes)
    }

    fn incomplete(&self) -> &[u8] {
        &self.cut.buf
    }
}

/// An [`SseRewriter`] with its callback.
struct Rewriting<F> {
    rewriter: SseRewriter,
    f: F,
}

impl<F: FnMut(&mut Value)> Reads for Rewriting<F> {
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
        self.rewriter.push(bytes, &mut self.f)
    }

    fn incomplete(&self) -> &[u8] {
        &self.rewriter.cut.buf
    }
}

/// The state of [`process_stream`].
struct Process<S, R> {
    upstream: S,
    /// What arrived and was not read yet.
    arrived: Bytes,
    reads: R,
    meter: Option<Meter>,
    /// An event was completed, and what came of it is handed on, or dropped.
    next: bool,
    failed: bool,
}

impl<S, R, E> Process<S, R>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    R: Reads,
    E: std::error::Error + Send + Sync + 'static,
{
    async fn events(&mut self) -> Option<Result<Vec<u8>, io::Error>> {
        loop {
            if std::mem::take(&mut self.next) {
                // Asked for more: what was handed on before is out of memory.
                if let Some(meter) = &mut self.meter {
                    meter.next(self.reads.incomplete());
                }
            }
            if self.arrived.is_empty() {
                self.arrived = match self.upstream.next().await? {
                    Ok(chunk) => chunk,
                    Err(e) => return Some(Err(io::Error::other(e))),
                };
            }
            let bytes = self.arrived.split_to(self.arrived.len().min(AT_ONCE));
            if let Some(meter) = &mut self.meter {
                if meter.read(&bytes).await.is_err() {
                    return Some(Err(too_large()));
                }
            }
            let before = self.reads.incomplete().len() + bytes.len();
            let out = match self.reads.push(&bytes) {
                Ok(out) => out,
                Err(e) => return Some(Err(e)),
            };
            self.next = self.reads.incomplete().len() < before;
            if !out.is_empty() {
                if let Some(meter) = &self.meter {
                    meter.held().goes_on();
                }
                return Some(Ok(out));
            }
        }
    }
}

/// Run `upstream` through `reads` and emit what comes of it, skipping empty output. With a
/// `meter`, a long event is read only as far as there is a place for it. A transport error, an
/// error from `reads` or an event that costs too much ends the stream with that error.
fn process_stream<S, R, E>(
    upstream: S,
    reads: R,
    meter: Option<Meter>,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    R: Reads + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let process = Process {
        upstream,
        arrived: Bytes::new(),
        reads,
        meter,
        next: false,
        failed: false,
    };
    futures_util::stream::unfold(process, |mut process| async move {
        if process.failed {
            return None;
        }
        let events = process.events().await?;
        process.failed = events.is_err();
        Some((events.map(Bytes::from), process))
    })
}

/// Wrap an upstream byte stream so that every JSON-RPC message in its events passes through
/// `f`. A trailing event without its empty line is dropped; a transport error, an event over
/// `limit` bytes or a non-UTF-8 event ends the stream with an error.
pub fn rewrite_stream<S, E>(
    upstream: S,
    limit: usize,
    f: impl FnMut(&mut Value) + Send + 'static,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    rewrite_metered(upstream, limit, None, f)
}

/// [`rewrite_stream`], each event of it counted by `meter`, when there is one.
pub(crate) fn rewrite_metered<S, E>(
    upstream: S,
    limit: usize,
    meter: Option<Meter>,
    f: impl FnMut(&mut Value) + Send + 'static,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let rewriter = SseRewriter::with_limit(limit);
    process_stream(upstream, Rewriting { rewriter, f }, meter)
}

/// Wrap an upstream byte stream so that it yields whole events only, unchanged but for a
/// leading byte order mark, which is dropped. A trailing event without its empty line is
/// dropped (a client would discard it too); a transport error, an event over `limit` bytes or
/// a non-UTF-8 event ends the stream with an error.
pub fn frame_stream<S, E>(
    upstream: S,
    limit: usize,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    frame_metered(upstream, limit, None)
}

/// [`frame_stream`], each event of it counted by `meter`, when there is one.
pub(crate) fn frame_metered<S, E>(
    upstream: S,
    limit: usize,
    meter: Option<Meter>,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    process_stream(upstream, SseFramer::with_limit(limit), meter)
}

/// `inner` (whole events, as [`frame_stream`] yields them, after any later rewrite) with every
/// event held to `limit` as it is finally written: the first event over it ends the stream
/// with an error instead.
pub(crate) fn held_to<S>(
    inner: S,
    limit: usize,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send
where
    S: Stream<Item = Result<Bytes, io::Error>> + Send,
{
    let mut failed = false;
    inner
        .map(move |chunk| {
            let chunk = chunk?;
            for event in split_events(&chunk) {
                within(event.len(), limit)?;
            }
            Ok(chunk)
        })
        .take_while(move |item| {
            let go = !failed;
            failed |= item.is_err();
            futures_util::future::ready(go)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(chunks: &[&[u8]]) -> String {
        let mut r = SseRewriter::new();
        let mut out = Vec::new();
        let mut f = |v: &mut Value| {
            if v.get("mark").is_some() {
                v["marked"] = json!(true);
            }
        };
        for c in chunks {
            out.extend(r.push(c, &mut f).unwrap());
        }
        String::from_utf8(out).unwrap()
    }

    /// The memory of a large event goes on with it: the stream keeps only what came after.
    #[test]
    fn a_large_event_leaves_no_large_buffer() {
        let mut cut = Cutter::new(MAX_EVENT_BYTES);
        let event = format!("data: {}\n\n", "x".repeat(1 << 20)).into_bytes();
        let (first, rest) = event.split_at(event.len() / 2);
        assert!(cut.push(first).unwrap().is_empty());
        let out = cut.push(&[rest, b"data: n"].concat()).unwrap();
        assert!(out == event);
        assert_eq!(cut.buf, b"data: n");
        assert!(cut.buf.capacity() < 1 << 10);
        assert_eq!(cut.push(b"ext\n\n").unwrap(), b"data: next\n\n");
    }

    #[test]
    fn rewrites_data_and_keeps_other_fields() {
        let out = run(&[b"id: 7\nevent: message\ndata: {\"mark\":1}\n\n"]);
        assert_eq!(
            out,
            "id: 7\nevent: message\ndata: {\"mark\":1,\"marked\":true}\n\n"
        );
    }

    #[test]
    fn handles_chunks_split_anywhere() {
        let whole = "event: message\r\ndata: {\"mark\":1}\r\n\r\n: ping\n\ndata: {\"x\":2}\n\n";
        let expected = run(&[whole.as_bytes()]);
        for cut in 0..whole.len() {
            let (a, b) = whole.as_bytes().split_at(cut);
            assert_eq!(run(&[a, b]), expected, "cut at {cut}");
        }
        assert!(expected.contains("\"marked\":true"));
        assert!(
            expected.contains("\n\n:\n\n"),
            "the comment keeps its place"
        );
    }

    #[test]
    fn multi_line_data_is_joined_and_collapsed() {
        let out = run(&[b"data: {\"mark\":\ndata: 1}\n\n"]);
        assert_eq!(out, "data: {\"mark\":1,\"marked\":true}\n\n");
    }

    #[test]
    fn data_without_space_and_cr_only_line_ends() {
        // A final lone `\r` could be half of `\r\n`, so it is held back until more arrives.
        let out = run(&[b"data:{\"mark\":1}\r\r", b"data: 2\n\n"]);
        assert_eq!(out, "data: {\"mark\":1,\"marked\":true}\n\ndata: 2\n\n");
    }

    #[test]
    fn data_less_events_pass_through_and_unparsed_data_is_dropped_sr80() {
        let input = ": comment\n\nretry: 5\n\n";
        assert_eq!(run(&[input.as_bytes()]), ":\n\nretry: 5\n\n");
        // Not JSON, or nested deeper than `serde_json` allows: dropped, the rest kept.
        let deep = format!("data: {}{}\n\n", "[".repeat(200), "]".repeat(200));
        let mixed = format!("data: not json\n\n{deep}: comment\n\ndata: {{\"a\":1}}\n\n");
        assert_eq!(run(&[mixed.as_bytes()]), ":\n\ndata: {\"a\":1}\n\n");
    }

    #[test]
    fn unterminated_trailing_event_is_dropped() {
        assert_eq!(
            run(&[b"data: {\"a\":1}\n\ndata: {\"mark\":1}\n"]),
            "data: {\"a\":1}\n\n"
        );
    }

    #[test]
    fn duplicate_keys_do_not_survive() {
        let out = run(&[b"data: {\"id\":1,\"id\":2}\n\n"]);
        assert_eq!(out, "data: {\"id\":2}\n\n");
    }

    #[test]
    fn oversized_event_is_an_error() {
        let mut r = SseRewriter::new();
        let big = vec![b'a'; MAX_EVENT_BYTES + 1];
        assert!(r.push(&big, &mut |_| {}).is_err());
    }

    #[test]
    fn the_event_limit_is_configurable_sr36() {
        let mut r = SseRewriter::with_limit(9);
        assert!(r.push(b"data: 1\n\n", &mut |_| {}).is_ok());
        assert!(r.push(b"data: 123456789", &mut |_| {}).is_err());
        let mut f = SseFramer::with_limit(9);
        assert!(f.push(b"data: 123456789").is_err());
    }

    /// An event is held to the limit as the proxy writes it, not only as it came: writing it
    /// again can make it longer, and a client that holds events to the same limit must be able
    /// to read what the proxy relays. A whole event over the limit in one chunk is refused too.
    #[test]
    fn an_event_is_held_to_the_limit_as_it_is_written() {
        // `data\n\n` (6 bytes) is written `data: \n\n` (8).
        for limit in [6, 7] {
            assert!(
                SseFramer::with_limit(limit).push(b"data\n\n").is_err(),
                "{limit}"
            );
        }
        assert_eq!(
            SseFramer::with_limit(8).push(b"data\n\n").unwrap(),
            b"data: \n\n"
        );
        // `1e5` is re-encoded `100000.0`: 13 bytes in, 18 out.
        let grows = b"data: [1e5]\n\n";
        let mut r = SseRewriter::with_limit(17);
        assert!(r.push(grows, &mut |_| {}).is_err());
        let mut r = SseRewriter::with_limit(18);
        assert_eq!(r.push(grows, &mut |_| {}).unwrap(), b"data: [100000.0]\n\n");
        // A whole event over the limit, in one chunk.
        assert!(SseFramer::with_limit(8).push(b"data: 1234\n\n").is_err());
        assert!(SseRewriter::with_limit(8)
            .push(b"data: 1234\n\n", &mut |_| {})
            .is_err());
    }

    #[test]
    fn non_utf8_event_is_an_error() {
        let mut r = SseRewriter::new();
        assert!(r.push(b"data: \xff\xfe\n\n", &mut |_| {}).is_err());
    }

    #[test]
    fn a_leading_bom_is_dropped_and_a_non_utf8_event_is_refused_sr77() {
        let whole = b"\xef\xbb\xbfdata: {\"a\":1}\n\n";
        for cut in 0..whole.len() {
            let (a, b) = whole.split_at(cut);
            let mut f = SseFramer::new();
            let mut out = f.push(a).unwrap();
            out.extend(f.push(b).unwrap());
            assert_eq!(out, b"data: {\"a\":1}\n\n", "framer, cut at {cut}");
            let mut r = SseRewriter::new();
            let mut seen = 0;
            let mut out = r.push(a, &mut |_: &mut Value| seen += 1).unwrap();
            out.extend(r.push(b, &mut |_: &mut Value| seen += 1).unwrap());
            assert_eq!(seen, 1, "rewriter, cut at {cut}");
            assert_eq!(out, b"data: {\"a\":1}\n\n", "rewriter, cut at {cut}");
        }
        // Only the stream's first mark: a later one starts an unknown field name, and that
        // line is not relayed, so a client that drops a mark there reads no `data` either.
        let mut f = SseFramer::new();
        assert_eq!(f.push(b"data: 1\n\n").unwrap(), b"data: 1\n\n");
        assert_eq!(f.push(b"\xef\xbb\xbfdata: 2\n\n").unwrap(), b"");
        assert_eq!(
            f.push(b"id: 3\n\xef\xbb\xbfdata: 2\n\n").unwrap(),
            b"id: 3\n\n"
        );
        // Not UTF-8, in a comment or in the data: the stream ends with an error.
        for event in [&b": \xff\ndata: {}\n\n"[..], &b"data: \"\xc3\"\n\n"[..]] {
            let mut f = SseFramer::new();
            assert!(f.push(b"data: ok\n\n").is_ok());
            assert!(f.push(event).is_err(), "{event:?}");
        }
        // A character split across chunks is fine once its event is whole.
        let mut f = SseFramer::new();
        assert!(f.push(b"data: \"\xc3").unwrap().is_empty());
        assert_eq!(
            f.push(b"\xa9\"\n\n").unwrap(),
            "data: \"\u{e9}\"\n\n".as_bytes()
        );
    }

    #[test]
    fn a_lone_surrogate_escape_is_read_as_a_replacement_character_sr78() {
        assert_eq!(parse_data(r#""\ud800""#), Some(json!("\u{fffd}")));
        assert_eq!(
            parse_data(r#""\udc00x\ud800""#),
            Some(json!("\u{fffd}x\u{fffd}"))
        );
        // A pair is kept, and so is an escaped backslash before a `u`.
        assert_eq!(parse_data(r#""\ud83d\ude00""#), Some(json!("\u{1f600}")));
        assert_eq!(
            parse_data(r#""\ud800\ud83d\ude00""#),
            Some(json!("\u{fffd}\u{1f600}"))
        );
        assert_eq!(parse_data(r#""\\ud800""#), Some(json!("\\ud800")));
        // Still not JSON.
        assert_eq!(parse_data(r#""\ud800"#), None);
        assert_eq!(parse_data("\\u"), None);
        assert_eq!(parse_data(r#""\u12""#), None);
    }

    #[test]
    fn framer_emits_whole_events_with_lf_line_ends() {
        let whole = "event: message\r\ndata: {\"a\":1}\r\n\r\n: ping\n\ndata: x\rdata: y\r\r\n";
        // The same events, every line end (`\r\n`, `\r`, `\n`) written `\n`, the comment's
        // text dropped.
        let lf = "event: message\ndata: {\"a\":1}\n\n:\n\ndata: x\ndata: y\n\n";
        for cut in 0..whole.len() {
            let (a, b) = whole.as_bytes().split_at(cut);
            let mut f = SseFramer::new();
            let mut out = f.push(a).unwrap();
            out.extend(f.push(b).unwrap());
            out.extend(f.push(b"\n").unwrap());
            assert_eq!(out, lf.as_bytes(), "cut at {cut}");
        }
        // A bare `\r\r` ends an event for the proxy: a client that knows only `\n` sees the
        // same events, and the second one's line, which is no field, does not go out at all.
        let mut f = SseFramer::new();
        assert_eq!(
            f.push(b"data: {\"id\":null,\r\r\"error\":{\"code\":-32001}}\n\n")
                .unwrap(),
            b"data: {\"id\":null,\n\n"
        );
        // The rewriter too, for an event it passes on without data.
        let mut r = SseRewriter::new();
        assert_eq!(
            r.push(b": c\r\rid: 1\r\n\r\n", &mut |_| {}).unwrap(),
            b":\n\nid: 1\n\n"
        );
        let mut f = SseFramer::new();
        assert_eq!(f.push(b"data: 1\n\ndata: 2\n").unwrap(), b"data: 1\n\n");
        assert_eq!(f.push(b"\n").unwrap(), b"data: 2\n\n");
        assert!(SseFramer::new()
            .push(&vec![b'a'; MAX_EVENT_BYTES + 1])
            .is_err());
    }

    /// Nothing the proxy did not read as a field it knows goes out, from the framer or the
    /// rewriter, with data or without: a line that a second byte order mark (or a third)
    /// starts, at the stream's start or in a later event, a NUL in a name, an unknown name.
    #[test]
    fn only_the_fields_the_proxy_read_go_out() {
        let end = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"m\",\
                   \"data\":{\"reason\":\"lease_revoked\"}}}";
        let bom = "\u{feff}";
        for (input, want) in [
            (format!("{bom}{bom}data: {end}\n\n"), String::new()),
            (format!("{bom}{bom}{bom}data: {end}\n\n"), String::new()),
            (
                format!("data: 1\n\n{bom}data: {end}\nid: 2\n\n"),
                "data: 1\n\nid: 2\n\n".to_owned(),
            ),
            (format!("data\0: {end}\n\n"), String::new()),
            (
                format!("x-data: {end}\nevent: m\n\n"),
                "event: m\n\n".to_owned(),
            ),
        ] {
            let mut f = SseFramer::new();
            let framed = String::from_utf8(f.push(input.as_bytes()).unwrap()).unwrap();
            assert_eq!(framed, want, "framer: {input:?}");
            let mut seen = 0;
            let mut r = SseRewriter::new();
            let out = r.push(input.as_bytes(), &mut |_| seen += 1).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), want, "rewriter: {input:?}");
            assert_eq!(seen, usize::from(want.contains("data: 1")), "{input:?}");
        }
        // With data the proxy reads, the other lines are written from their fields too.
        let mut r = SseRewriter::new();
        let out = r
            .push(
                format!("data: {{\"a\":1}}\n{bom}data: {end}\nretry: 9\n\n").as_bytes(),
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(out, b"data: {\"a\":1}\nretry: 9\n\n");
    }

    /// The framer and the rewriter give the same output however the stream is cut: in two at
    /// every point, and one byte at a time (the scan for an event's end goes on where it
    /// stopped).
    #[test]
    fn the_output_is_the_same_at_every_cut() {
        let whole = b"id: 1\r\ndata: {\"mark\":\r\ndata: 1}\r\n\r\n: c\rdata: 2\r\r\
                      \xef\xbb\xbfdata: 3\n\ndata: \"\xc3\xa9\"\n\n";
        let framed = SseFramer::new().push(whole).unwrap();
        let rewritten = run(&[whole]);
        let pieces = |parts: &[&[u8]]| {
            let mut f = SseFramer::new();
            let mut r = SseRewriter::new();
            let (mut a, mut b) = (Vec::new(), Vec::new());
            for p in parts {
                a.extend(f.push(p).unwrap());
                b.extend(r.push(p, &mut |_| {}).unwrap());
            }
            (a, b)
        };
        for cut in 0..whole.len() {
            let (x, y) = whole.split_at(cut);
            assert_eq!(pieces(&[x, y]).0, framed, "framer, cut at {cut}");
            assert_eq!(run(&[x, y]), rewritten, "rewriter, cut at {cut}");
        }
        let bytes: Vec<&[u8]> = whole.chunks(1).collect();
        assert_eq!(pieces(&bytes).0, framed);
        assert_eq!(run(&bytes), rewritten);
        // What the proxy writes, it reads back unchanged.
        assert_eq!(SseFramer::new().push(&framed).unwrap(), framed);
        assert_eq!(run(&[rewritten.as_bytes()]), rewritten);
        assert_eq!(
            String::from_utf8(framed).unwrap(),
            "id: 1\ndata: {\"mark\":\ndata: 1}\n\n:\ndata: 2\n\ndata: \"\u{e9}\"\n\n"
        );
    }

    /// The scans read each byte a bounded number of times, however the stream is cut: a long
    /// line byte by byte, and many events in one piece.
    #[test]
    fn the_scan_reads_in_linear_time() {
        let mut long = b"data: \"".to_vec();
        long.extend(std::iter::repeat_n(b'x', 20_000));
        long.extend_from_slice(b"\"\r\n\r\n");
        let mut f = SseFramer::new();
        let mut out = Vec::new();
        for b in long.chunks(1) {
            out.extend(f.push(b).unwrap());
        }
        assert_eq!(out.len(), long.len() - 2);
        assert!(
            f.cut.read <= 2 * long.len(),
            "{} for {}",
            f.cut.read,
            long.len()
        );
        let many = b"data: 1\n\n".repeat(5_000);
        let mut r = SseRewriter::new();
        for piece in many.chunks(7) {
            r.push(piece, &mut |_| {}).unwrap();
        }
        assert!(
            r.cut.read <= 2 * many.len(),
            "{} for {}",
            r.cut.read,
            many.len()
        );
    }

    #[tokio::test]
    async fn stream_wrapper_rewrites_and_stops_on_error() {
        let chunks: Vec<Result<Bytes, io::Error>> = vec![
            Ok(Bytes::from_static(b"data: {\"mark\":1}\n")),
            Ok(Bytes::from_static(b"\n")),
            Err(io::Error::other("boom")),
        ];
        let mut s = Box::pin(rewrite_stream(
            futures_util::stream::iter(chunks),
            MAX_EVENT_BYTES,
            |v: &mut Value| v["marked"] = json!(true),
        ));
        let first = s.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"data: {\"mark\":1,\"marked\":true}\n\n");
        assert!(s.next().await.unwrap().is_err());
        assert!(s.next().await.is_none());
    }

    fn metered(
        chunks: impl Stream<Item = Bytes> + Send + Unpin + 'static,
    ) -> (
        std::sync::Arc<crate::answer_room::AnswerRoom>,
        crate::answer_room::Held,
        impl Stream<Item = Result<Bytes, io::Error>> + Unpin,
    ) {
        use crate::answer_room::{AnswerRoom, WHOLE};
        use crate::request_body::Values;
        let pool = crate::SessionPool::named("whole", None, 1);
        let room = AnswerRoom::new(WHOLE, pool, 1);
        let meter = Meter::new(room.of("a"), Values::of_events(), 64 * 1024);
        let held = meter.held();
        let chunks = chunks.map(Ok::<_, io::Error>);
        let events = rewrite_metered(chunks, 64 * 1024, Some(meter), |_: &mut Value| {});
        (room, held, Box::pin(events))
    }

    /// Small events take no place, however many arrive at once, and all of them go on.
    #[tokio::test]
    async fn small_events_that_arrive_together_take_no_place() {
        let event = format!("data: {{\"text\":\"{}\"}}\n\n", "x".repeat(500));
        let many = event.into_bytes().repeat(2_000);
        let chunks = futures_util::stream::iter([Bytes::from(many.clone())]);
        let (room, held, mut events) = metered(chunks);
        let mut got = Vec::new();
        while let Some(event) = events.next().await {
            got.extend_from_slice(&event.unwrap());
            assert_eq!(held.since(), None);
            assert_eq!(room.now().0, 64);
        }
        assert!(got == many);
    }

    /// A long event has its place from the part that needs it until the next one is asked for,
    /// and its time starts again when it goes on. One that costs too much ends the stream.
    #[tokio::test(start_paused = true)]
    async fn a_long_event_has_a_place_until_the_next_is_asked_for() {
        use futures_util::FutureExt;
        let (send, chunks) = channel();
        let (room, held, mut events) = metered(chunks);
        send(&format!("data: [\"{}", "x".repeat(40_000)));
        assert!(events.next().now_or_never().is_none());
        assert_eq!(room.now().0, 63);
        let first = held.since().unwrap();
        let later = std::time::Duration::from_secs(5);
        tokio::time::advance(later).await;
        send("\"]\n\n");
        let event = events.next().await.unwrap().unwrap();
        assert!(event.len() > 40_000);
        assert_eq!(room.now().0, 63);
        assert_eq!(held.since(), Some(first + later));
        assert!(events.next().now_or_never().is_none());
        assert_eq!(room.now().0, 64);
        send(&format!("data: {}", "[".repeat(50_000)));
        assert!(events.next().await.unwrap().is_err());
        assert!(events.next().await.is_none());
    }

    /// What sends text, and the stream of it.
    fn channel() -> (impl Fn(&str), impl Stream<Item = Bytes> + Send + Unpin) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|bytes| (bytes, rx))
        });
        let send = move |text: &str| tx.send(Bytes::from(text.to_owned())).unwrap();
        (send, Box::pin(stream))
    }
}
