//! Reading `text/event-stream` bodies (Server-Sent Events) one event at a time, as they
//! arrive. Used by `init` (the answer to one request) and `connect` (every message of a
//! stream, in order).

pub(crate) use attenuo_core::sse::{event_end, strip_leading_bom};
use attenuo_core::sse::{field, lines};

/// The parts of one SSE event that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Event {
    /// The `id:` field, if the event has one.
    pub id: Option<String>,
    /// The `data:` lines joined with a line feed, as the SSE format says. `None` when the
    /// event has no `data:` line (a comment, a keep-alive).
    pub data: Option<String>,
}

/// Split one event's text into its fields. Lines end in `\r\n`, `\r` or `\n`, as the proxy
/// reads them ([`attenuo_core::sse`]).
pub(crate) fn parse_event(event: &str) -> Event {
    let mut out = Event::default();
    for (name, value) in lines(event).into_iter().filter_map(field) {
        match name {
            "data" => match out.data.as_mut() {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => out.data = Some(value.to_string()),
            },
            "id" => out.id = Some(value.to_string()),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The events of `buf`, read as `connect` reads them: cut at each end, then parsed.
    fn events(buf: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        let mut start = 0;
        while let Ok(end) = event_end(buf, start) {
            out.push(parse_event(&String::from_utf8_lossy(&buf[start..end])));
            start = end;
        }
        out
    }

    fn data(d: &str) -> Event {
        Event {
            id: None,
            data: Some(d.into()),
        }
    }

    #[test]
    fn sse_events_end_at_a_blank_line_whatever_ends_the_lines() {
        for (buf, want) in [
            (&b"data: 1\n\ndata: 2\n\n"[..], vec![data("1"), data("2")]),
            (
                b"data: 1\r\n\r\ndata: 2\r\n\r\n",
                vec![data("1"), data("2")],
            ),
            (b"data: 1\r\rdata: 2\r\r\n", vec![data("1"), data("2")]),
            (b"data: 1\r\ndata: 2\rdata: 3\n\r\n", vec![data("1\n2\n3")]),
            (b"data: 1\n\r\ndata: 2\r\n\n", vec![data("1"), data("2")]),
            (b"data: 1\n", vec![]),
            (b"data: 1\n\r", vec![]),
            (b"", vec![]),
        ] {
            assert_eq!(events(buf), want, "{:?}", String::from_utf8_lossy(buf));
        }
    }

    /// An upstream that ends a line with a bare `\r` inside what a reader that knows only
    /// `\n` takes for one `data:` line: the proxy reads two events, neither the stream-end
    /// event, and so does the connector, which once read one event holding it.
    #[test]
    fn a_bare_cr_cannot_join_two_events_into_a_stream_end_event() {
        let body = b"data: {\"jsonrpc\":\"2.0\",\"id\":null,\r\r\"error\":{\"code\":-32001,\
                     \"message\":\"m\",\"data\":{\"reason\":\"lease_revoked\"}}}\n\n";
        let got = events(body);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            got[0].data.as_deref(),
            Some("{\"jsonrpc\":\"2.0\",\"id\":null,")
        );
        assert_eq!(got[1].data, None);
    }

    #[test]
    fn events_are_split_into_id_and_data() {
        assert_eq!(
            parse_event("id: 7\nevent: message\ndata: {\"a\":\ndata:1}"),
            Event {
                id: Some("7".into()),
                data: Some("{\"a\":\n1}".into())
            }
        );
        assert_eq!(parse_event(": keep-alive"), Event::default());
        assert_eq!(
            parse_event("data: x\r\nid:9\r"),
            Event {
                id: Some("9".into()),
                data: Some("x".into()),
            }
        );
        assert_eq!(
            parse_event("data\rdata: x\rid:3"),
            Event {
                id: Some("3".into()),
                data: Some("\nx".into()),
            }
        );
    }
}
