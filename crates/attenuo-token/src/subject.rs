//! The rules of a `sub`: what a value must be like to name a user or a workload.
//!
//! They hold for the `sub` of every credential the server takes in at hop 0, and for the user
//! key of a [user statement](crate::user_statement), so that a subject reads as what it is in
//! logs, records and policies, and at a broker.

pub use attenuo_core::display_text::is_invisible;

/// The most bytes a subject may have. OpenID Connect Core 1.0 section 2 caps an ID token's
/// `sub` at 255 ASCII characters.
pub const MAX_SUBJECT_BYTES: usize = 255;

/// The rules of a `sub`: not empty, at most [`MAX_SUBJECT_BYTES`] bytes, no control character,
/// no invisible formatting character ([`is_invisible`]: bidirectional controls, zero-width
/// characters, line and paragraph separators, and others), and no white space at either end.
///
/// # Errors
///
/// The rule `sub` breaks, as fixed text.
pub fn check_subject(sub: &str) -> Result<(), &'static str> {
    if sub.is_empty() {
        return Err("empty");
    }
    if sub.len() > MAX_SUBJECT_BYTES {
        return Err("longer than 255 bytes");
    }
    if sub.chars().any(char::is_control) {
        return Err("holds a control character");
    }
    if sub.chars().any(is_invisible) {
        return Err("holds an invisible formatting character");
    }
    if sub.trim() != sub {
        return Err("starts or ends with white space");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a `sub` may hold does not change with where the list is kept: a character of it is
    /// refused at any place, a letter with a mark or from another script is not.
    #[test]
    fn a_subject_holds_no_character_of_the_shared_list() {
        for c in [
            '\u{ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{2028}',
            '\u{fe0f}',
            '\u{e0041}',
        ] {
            assert_eq!(
                check_subject(&format!("a{c}b")),
                Err("holds an invisible formatting character"),
                "{c:?}"
            );
        }
        for sub in [
            "alice",
            "J\u{fc}rgen",
            "e\u{301}ve",
            "\u{0906}\u{0930}",
            "a b",
        ] {
            assert_eq!(check_subject(sub), Ok(()), "{sub:?}");
        }
    }
}
