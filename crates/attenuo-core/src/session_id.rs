//! The MCP session ids (`Mcp-Session-Id`) the proxy binds and `attenuo connect` sends back.

/// The longest session id taken, in bytes. MCP sets no bound; a UUID or a hex digest is far
/// shorter. The proxy binds no longer id, and refuses a request that carries one; the
/// connector uses none.
pub const MAX_SESSION_ID_BYTES: usize = 256;

/// Is `value` a session id that is taken: non-empty, visible ASCII only (`0x21..=0x7E`, as MCP
/// says), and at most [`MAX_SESSION_ID_BYTES`] long?
pub fn is_valid_session_id(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SESSION_ID_BYTES
        && value.iter().all(|b| (0x21..=0x7E).contains(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_id_is_visible_ascii_and_bounded() {
        assert!(is_valid_session_id(b"a"));
        assert!(is_valid_session_id(&[b'x'; MAX_SESSION_ID_BYTES]));
        assert!(!is_valid_session_id(&[b'x'; MAX_SESSION_ID_BYTES + 1]));
        assert!(!is_valid_session_id(b""));
        assert!(!is_valid_session_id(b"a b"));
        assert!(!is_valid_session_id(b"a\x7f"));
        assert!(!is_valid_session_id("é".as_bytes()));
    }
}
