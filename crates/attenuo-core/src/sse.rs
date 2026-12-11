//! The framing of a `text/event-stream` body (Server-Sent Events), as the WHATWG SSE
//! specification gives it: a line ends in `\r\n`, `\r` or `\n`; an empty line ends an event;
//! a field is the text before the first `:` of a line, its value the text after it, less one
//! leading space; a line with no `:` is a field with an empty value; a line that starts with
//! `:` is a comment.
//!
//! The proxy screens an SSE answer with these rules, and `attenuo connect` reads one with the
//! same rules, so the two cannot see different events in the same bytes: an upstream that
//! frames its events with a bare `\r` cannot get the connector to read an event the proxy did
//! not screen.

/// Where the first event of `buf` ends, scanning from `from`: `Ok` with the offset just past
/// the empty line that ends it, or `Err` with the offset to scan from once more bytes came.
/// `from` is `0`, the start of an event, or an offset an earlier `Err` gave for the same
/// buffer.
///
/// A `\r` that is the last byte of `buf` may be the first half of `\r\n`: it ends nothing yet.
///
/// # Errors
///
/// No event ends in `buf`: the `Err` holds where to scan from once more bytes came. That is
/// the last byte read of the line that is not complete yet, when it has one that is not a line
/// end (so a scan that goes on from there knows the line is not empty and reads each byte at
/// most twice however small the pieces it comes in), and the start of that line otherwise.
pub fn event_end(buf: &[u8], from: usize) -> Result<usize, usize> {
    // Where to go on from in a line that starts at `start` and whose bytes up to `end`
    // (excluded) are not line ends.
    let resume = |start: usize, end: usize| if end > start { end - 1 } else { start };
    let mut i = from;
    let mut line_start = from;
    while let Some(&b) = buf.get(i) {
        let term = match b {
            b'\n' => 1,
            b'\r' => match buf.get(i + 1) {
                Some(b'\n') => 2,
                Some(_) => 1,
                None => return Err(resume(line_start, i)),
            },
            _ => {
                i += 1;
                continue;
            }
        };
        let empty_line = i == line_start;
        i += term;
        if empty_line {
            return Ok(i);
        }
        line_start = i;
    }
    Err(resume(line_start, buf.len()))
}

/// The lines of `text`, each without its end (`\r\n`, `\r` or `\n`). A last line with no end
/// is a line too.
pub fn lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\n' => {
                out.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                out.push(&text[start..i]);
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        out.push(&text[start..]);
    }
    out
}

/// One line read as a field: its name and value. `None` for an empty line and a comment.
pub fn field(line: &str) -> Option<(&str, &str)> {
    if line.is_empty() || line.starts_with(':') {
        return None;
    }
    Some(match line.split_once(':') {
        Some((name, value)) => (name, value.strip_prefix(' ').unwrap_or(value)),
        None => (line, ""),
    })
}

/// The values of the `data` fields of `lines`, in order.
pub fn data_values<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .filter_map(|l| field(l))
        .filter(|(name, _)| *name == "data")
        .map(|(_, value)| value)
        .collect()
}

/// One whole event written again from the fields read in it, and from nothing else: `data`,
/// `event`, `id` (not one that holds a NUL, which a reader ignores) and `retry` (digits only),
/// each as `name: value`; a comment as a bare `:`, its text dropped; every other line
/// (a field name no reader knows, one that a byte order mark or a NUL starts) dropped. Lines end
/// in `\n`, and the event in an empty line. Empty when nothing is left. A reader that follows
/// the specification, and one that knows only `\n` line ends, read from it exactly the fields
/// read here.
pub fn canonical(event: &str) -> String {
    let mut out = String::new();
    for line in lines(event) {
        if line.starts_with(':') {
            out.push_str(":\n");
            continue;
        }
        let Some((name, value)) = field(line) else {
            continue;
        };
        let keep = match name {
            "data" | "event" => true,
            "id" => !value.contains('\0'),
            "retry" => !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
            _ => false,
        };
        if keep {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// The UTF-8 byte order mark, which a client drops when it opens an event stream, once.
pub const BOM: &[u8] = b"\xef\xbb\xbf";

/// Drop the one byte order mark that may open the stream from `buf`, as a client does. Returns
/// `false` while `buf` is still too short to tell (a strict prefix of the mark): wait for more
/// bytes. `start` is cleared once decided. A second mark is not dropped: it is part of the
/// first line, whose field name it then starts, and that name is no field a reader knows.
pub fn strip_leading_bom(buf: &mut Vec<u8>, start: &mut bool) -> bool {
    if !*start {
        return true;
    }
    if buf.len() < BOM.len() && BOM.starts_with(buf) {
        return false;
    }
    if buf.starts_with(BOM) {
        buf.drain(..BOM.len());
    }
    *start = false;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(buf: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut start = 0;
        while let Ok(end) = event_end(buf, start) {
            out.push(&buf[start..end]);
            start = end;
        }
        out
    }

    #[test]
    fn an_event_ends_at_an_empty_line_whatever_ends_the_lines() {
        // LF, CRLF, CR, and each mixed with the others.
        for (buf, want) in [
            (
                &b"data: 1\n\ndata: 2\n\n"[..],
                vec![&b"data: 1\n\n"[..], b"data: 2\n\n"],
            ),
            (
                b"data: 1\r\n\r\ndata: 2\r\n\r\n",
                vec![b"data: 1\r\n\r\n", b"data: 2\r\n\r\n"],
            ),
            (
                b"data: 1\r\rdata: 2\r\r\n",
                vec![b"data: 1\r\r", b"data: 2\r\r\n"],
            ),
            (
                b"data: 1\r\ndata: 2\n\r\n",
                vec![b"data: 1\r\ndata: 2\n\r\n"],
            ),
            (
                b"data: 1\n\r\ndata: 2\r\n\n",
                vec![b"data: 1\n\r\n", b"data: 2\r\n\n"],
            ),
            (b"data: 1\r\n\rx", vec![b"data: 1\r\n\r"]),
        ] {
            assert_eq!(events(buf), want, "{:?}", String::from_utf8_lossy(buf));
        }
        // `\r\r` inside what an LF-only reader takes for one line ends the event.
        let body = b"data: {\"id\":null,\r\r\"error\":{\"code\":-32001}}\n\n";
        assert_eq!(events(body).len(), 2);
    }

    #[test]
    fn a_last_cr_waits_for_the_next_byte() {
        assert_eq!(event_end(b"data: 1\n\r", 0), Err(8));
        assert_eq!(event_end(b"data: 1\n\r\n", 0), Ok(10));
        assert_eq!(event_end(b"data: 1\r", 0), Err(6));
        assert_eq!(event_end(b"data: 1\r\r", 0), Err(8));
        assert_eq!(event_end(b"data: 1\r\rx", 0), Ok(9));
        assert_eq!(event_end(b"data: 1", 0), Err(6));
        assert_eq!(event_end(b"", 0), Err(0));
        // Going on from there, the line is still known not to be empty.
        assert_eq!(event_end(b"data: 1\r\n\n", 6), Ok(10));
        assert_eq!(event_end(b"data: 1\n\n", 6), Ok(9));
    }

    /// A long line that comes in small pieces is read in linear time: each scan goes on from
    /// where the last stopped, so every byte is read at most twice.
    #[test]
    fn a_long_line_in_small_pieces_is_read_once() {
        let mut whole = b"data: ".to_vec();
        whole.extend(std::iter::repeat_n(b'x', 10_000));
        whole.extend_from_slice(b"\r\n\r\n");
        let mut from = 0;
        let mut read = 0;
        for n in 1..=whole.len() {
            let buf = &whole[..n];
            read += buf.len() - from;
            match event_end(buf, from) {
                Ok(end) => {
                    assert_eq!(end, whole.len());
                    break;
                }
                Err(at) => from = at,
            }
        }
        assert!(
            read <= 2 * whole.len(),
            "{read} bytes read for {}",
            whole.len()
        );
    }

    #[test]
    fn a_scan_resumes_where_it_stopped() {
        let whole = b"id: 1\r\ndata: a\r\ndata: b\r\n\r\nrest";
        for cut in 0..whole.len() {
            let mut buf = whole[..cut].to_vec();
            let from = match event_end(&buf, 0) {
                Ok(end) => {
                    assert_eq!(end, 27, "{cut}");
                    continue;
                }
                Err(from) => from,
            };
            buf.extend_from_slice(&whole[cut..]);
            assert_eq!(event_end(&buf, from), Ok(27), "{cut}");
        }
    }

    #[test]
    fn lines_end_in_cr_lf_or_crlf() {
        assert_eq!(lines("a\nb\r\nc\rd"), vec!["a", "b", "c", "d"]);
        assert_eq!(lines("a\r\r\nb\n"), vec!["a", "", "b"]);
        assert_eq!(lines(""), Vec::<&str>::new());
    }

    #[test]
    fn fields_follow_the_specification() {
        assert_eq!(field("data: x"), Some(("data", "x")));
        assert_eq!(field("data:x"), Some(("data", "x")));
        assert_eq!(field("data:  x"), Some(("data", " x")));
        assert_eq!(field("data"), Some(("data", "")));
        assert_eq!(field("id:7"), Some(("id", "7")));
        assert_eq!(field(": keep-alive"), None);
        assert_eq!(field(""), None);
        assert_eq!(field("dataX: y"), Some(("dataX", "y")));
        assert_eq!(
            data_values(&lines("data: a\r: c\rdata\rdata:b\rid: 1")),
            vec!["a", "", "b"]
        );
    }

    #[test]
    fn an_event_is_written_again_from_its_known_fields_only() {
        assert_eq!(
            canonical("id: 7\r\nevent:message\rdata:{\"a\":\ndata\ndata:  1}\r\n\r\n"),
            "id: 7\nevent: message\ndata: {\"a\":\ndata: \ndata:  1}\n\n"
        );
        // A comment keeps its place, not its text.
        assert_eq!(canonical(": keep-alive\n\n"), ":\n\n");
        // Names no reader knows: dropped, with whatever they hold.
        for odd in [
            "\u{feff}data: {\"id\":null}",
            "\u{feff}\u{feff}data: x",
            "data\0: x",
            "Data: x",
            "x-data: y",
            " data: x",
        ] {
            assert_eq!(canonical(&format!("{odd}\n\n")), "", "{odd:?}");
        }
        assert_eq!(
            canonical("id: a\0b\nretry: 1x\nretry: 30\n\n"),
            "retry: 30\n\n"
        );
        // What is written reads back the same, as it does for a reader that knows only `\n`.
        let raw = "data: a\r\u{feff}data: b\rid: 1\r\rdata: c\n\n";
        let mut start = 0;
        let mut again = String::new();
        while let Ok(end) = event_end(raw.as_bytes(), start) {
            again.push_str(&canonical(&raw[start..end]));
            start = end;
        }
        assert_eq!(again, "data: a\nid: 1\n\ndata: c\n\n");
        for e in again.split_inclusive("\n\n") {
            assert_eq!(canonical(e), e);
        }
    }

    #[test]
    fn one_leading_bom_is_dropped() {
        let mut start = true;
        let mut buf = b"\xef\xbb".to_vec();
        assert!(!strip_leading_bom(&mut buf, &mut start));
        buf.extend_from_slice(b"\xbf\xef\xbb\xbfdata: x\n\n");
        assert!(strip_leading_bom(&mut buf, &mut start));
        assert_eq!(buf, b"\xef\xbb\xbfdata: x\n\n");
        // The second mark starts the field name: no `data` field.
        let text = std::str::from_utf8(&buf).unwrap();
        assert!(data_values(&lines(text)).is_empty());
        assert!(strip_leading_bom(&mut buf, &mut start));
        assert_eq!(buf.len(), 12, "decided: nothing more is dropped");
    }
}
