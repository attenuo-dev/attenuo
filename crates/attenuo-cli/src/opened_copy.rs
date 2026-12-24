//! `attenuo audit export --open`: an opened copy of the log (`attenuo_audit::OPENED_FORMAT`), with
//! the records of sealed entries in the clear.
//!
//! The lines are passed on as they come. [`OpenedCopy`] stands before the output and looks at the
//! first and the last of them: nothing is written of an answer that is no opened copy (an older
//! server does not know `open` and sends its ordinary export), and a copy without its last line,
//! or whose last line counts other entries than came, is not a whole one.

use std::io::{self, Write};

use anyhow::{bail, Result};
use attenuo_audit::{OpenedEnd, OPENED_FORMAT};
use serde_json::Value;

/// On stderr before the copy is asked for.
pub(crate) const WARNING: &str =
    "warning: this copy holds the records of sealed entries in the clear. Keep it as you would \
     keep the secrets in it. It is no evidence: no verifier and no import takes it";

/// More than any header: the first line is held back up to here.
const MAX_HEADER: usize = 64 * 1024;

/// Passes the lines of an opened copy on to `sink`.
pub(crate) struct OpenedCopy<W> {
    sink: W,
    /// The first line was an opened copy's header, and what came was passed on.
    begun: bool,
    /// The line that has not ended yet.
    line: Vec<u8>,
    /// The last line that ended.
    last: Vec<u8>,
    lines: u64,
}

impl<W: Write> OpenedCopy<W> {
    pub(crate) fn new(sink: W) -> Self {
        Self {
            sink,
            begun: false,
            line: Vec::new(),
            last: Vec::new(),
            lines: 0,
        }
    }

    /// Whether the copy is whole: what its last line counts.
    ///
    /// # Errors
    ///
    /// When it has no such line, or the line counts other entries than came.
    pub(crate) fn end(&self) -> Result<OpenedEnd> {
        let end = std::str::from_utf8(&self.last).ok();
        let Some(end) = end
            .and_then(OpenedEnd::parse)
            .filter(|_| self.line.is_empty())
        else {
            bail!("the copy is not whole: its last line, which counts its entries, is missing");
        };
        // The header and the last line are no entries.
        let came = self.lines.saturating_sub(2);
        if end.entries != came {
            bail!(
                "the copy is not whole: its last line counts {} entries, and {came} came",
                end.entries
            );
        }
        Ok(end)
    }
}

impl<W: Write> Write for OpenedCopy<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            self.line.extend_from_slice(part);
            let ended = part.ends_with(b"\n");
            if !self.begun && (ended || self.line.len() > MAX_HEADER) {
                let header: Option<Value> = serde_json::from_slice(&self.line).ok();
                let format = header.as_ref().and_then(|h| h["format"].as_str());
                if format != Some(OPENED_FORMAT) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "the server did not answer with an opened copy (`{OPENED_FORMAT}`): a \
                             server of an earlier release does not know `--open`. Nothing was \
                             written"
                        ),
                    ));
                }
                self.begun = true;
                self.sink.write_all(&self.line)?;
            } else if self.begun {
                self.sink.write_all(part)?;
            }
            if ended {
                self.lines += 1;
                self.last = std::mem::take(&mut self.line);
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = r#"{"format":"attenuo-audit-opened-v1","from":1,"to":2,"type":"header"}"#;
    const ENTRY: &str = r#"{"record":{},"seq":1,"type":"entry"}"#;

    fn end(entries: u64) -> String {
        format!(r#"{{"entries":{entries},"opened":0,"type":"end","unopened":0}}"#)
    }

    /// What was passed on of `text`, written `step` bytes at a time, and what came of it.
    fn copy(text: &str, step: usize) -> (String, Result<OpenedEnd>) {
        let mut out = Vec::new();
        let mut copy = OpenedCopy::new(&mut out);
        for part in text.as_bytes().chunks(step) {
            if let Err(e) = copy.write_all(part) {
                return (String::from_utf8(out).unwrap(), Err(e.into()));
            }
        }
        let end = copy.end();
        (String::from_utf8(out).unwrap(), end)
    }

    #[test]
    fn a_whole_copy_is_passed_on_as_it_came() {
        for entries in [0, 1, 3] {
            let mut lines = vec![HEADER.to_owned()];
            lines.extend((0..entries).map(|_| ENTRY.to_owned()));
            lines.push(end(entries));
            let text = lines.join("\n") + "\n";
            for step in [1, 7, 4096] {
                let (out, end) = copy(&text, step);
                assert_eq!(out, text);
                assert_eq!(end.unwrap().entries, entries);
            }
        }
    }

    #[test]
    fn a_copy_that_was_cut_is_not_whole() {
        let one = end(1);
        for (text, why) in [
            (format!("{HEADER}\n{ENTRY}\n"), "last line"),
            (format!("{HEADER}\n"), "last line"),
            (String::new(), "last line"),
            // A line that has not ended, or that something follows.
            (format!("{HEADER}\n{ENTRY}\n{one}"), "last line"),
            (format!("{HEADER}\n{ENTRY}\n{one}\n{ENTRY}\n"), "last line"),
            (format!("{HEADER}\n{one}\n"), "counts 1 entries, and 0 came"),
        ] {
            let e = copy(&text, 16).1.unwrap_err().to_string();
            assert!(e.contains(why), "{text}: {e}");
        }
    }

    #[test]
    fn nothing_is_passed_on_of_another_answer() {
        let export = HEADER.replace("opened-v1", "export-v4");
        for text in [
            format!("{export}\n{ENTRY}\n"),
            format!("{ENTRY}\n"),
            "x".repeat(MAX_HEADER * 2),
        ] {
            let (out, end) = copy(&text, 1000);
            assert_eq!(out, "");
            let e = end.unwrap_err().to_string();
            assert!(e.contains("Nothing was written"), "{e}");
        }
    }
}
