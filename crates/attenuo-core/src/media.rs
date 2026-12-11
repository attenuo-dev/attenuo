//! The media type of an MCP answer, read the same way by the proxy and `attenuo connect`.
//!
//! An answer is JSON only when its media type (the `Content-Type` before any `;`, with the
//! whitespace around it removed, in any case) is exactly `application/json`, and SSE only when
//! it is exactly `text/event-stream`. Parameters such as `charset` are ignored. Anything else is
//! neither: `application/x; a=text/event-stream` is not SSE, and `application/jsonx` is not
//! JSON. The proxy decides how to screen a body by this test, so a client that read the type
//! any other way could read a body the proxy never screened as SSE.

/// What an answer's `Content-Type` says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    /// `application/json`.
    Json,
    /// `text/event-stream`.
    EventStream,
    /// Any other media type, or a value that is not text.
    Other,
}

/// The [`Media`] of a `Content-Type` value given as bytes, as a header holds it.
pub fn media_of(content_type: &[u8]) -> Media {
    let Ok(value) = std::str::from_utf8(content_type) else {
        return Media::Other;
    };
    let media_type = value.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("application/json") {
        Media::Json
    } else if media_type.eq_ignore_ascii_case("text/event-stream") {
        Media::EventStream
    } else {
        Media::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_media_type_counts() {
        for (value, media) in [
            ("application/json", Media::Json),
            ("Application/JSON; charset=utf-8", Media::Json),
            ("  application/json ;x=y", Media::Json),
            ("text/event-stream", Media::EventStream),
            ("TEXT/Event-Stream; charset=utf-8", Media::EventStream),
            ("\ttext/event-stream", Media::EventStream),
            ("application/x; a=text/event-stream", Media::Other),
            ("application/x-text/event-stream", Media::Other),
            ("text/event-streams", Media::Other),
            ("application/jsonx", Media::Other),
            ("application/json-seq", Media::Other),
            ("text/plain", Media::Other),
            ("", Media::Other),
        ] {
            assert_eq!(media_of(value.as_bytes()), media, "{value:?}");
        }
        assert_eq!(media_of(b"text/event-stream\xff"), Media::Other);
    }
}
