//! The rules of a `sub`: what a value must be like to name a user or a workload.
//!
//! They hold for the `sub` of every credential the server takes in at hop 0, and for the user
//! key of a [user statement](crate::user_statement), so that a subject reads as what it is in
//! logs, records and policies, and at a broker.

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

/// The characters [`is_invisible`] is true for, as inclusive ranges: every character of the
/// general categories Cf (format), Zl (line separator) and Zp (paragraph separator) as of
/// Unicode 15.1, and the characters that show nothing although they are not format characters
/// (the combining grapheme joiner, the Hangul fillers, the Khmer inherent vowels, the blank
/// braille pattern, the object replacement character, the variation selectors).
const INVISIBLE: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),   // Cf: soft hyphen
    ('\u{034F}', '\u{034F}'),   // combining grapheme joiner
    ('\u{0600}', '\u{0605}'),   // Cf: Arabic number signs
    ('\u{061C}', '\u{061C}'),   // Cf: Arabic letter mark
    ('\u{06DD}', '\u{06DD}'),   // Cf: Arabic end of ayah
    ('\u{070F}', '\u{070F}'),   // Cf: Syriac abbreviation mark
    ('\u{0890}', '\u{0891}'),   // Cf: Arabic pound and piastre marks above
    ('\u{08E2}', '\u{08E2}'),   // Cf: Arabic disputed end of ayah
    ('\u{115F}', '\u{1160}'),   // Hangul choseong and jungseong fillers
    ('\u{17B4}', '\u{17B5}'),   // Khmer inherent vowels
    ('\u{180B}', '\u{180F}'),   // Mongolian variation selectors and vowel separator (Cf)
    ('\u{200B}', '\u{200F}'),   // Cf: zero-width characters, direction marks
    ('\u{2028}', '\u{2029}'),   // Zl, Zp: line and paragraph separators
    ('\u{202A}', '\u{202E}'),   // Cf: embeddings, overrides
    ('\u{2060}', '\u{2064}'),   // Cf: word joiner, invisible operators
    ('\u{2066}', '\u{206F}'),   // Cf: isolates, deprecated format characters
    ('\u{2800}', '\u{2800}'),   // blank braille pattern
    ('\u{3164}', '\u{3164}'),   // Hangul filler
    ('\u{FE00}', '\u{FE0F}'),   // variation selectors
    ('\u{FEFF}', '\u{FEFF}'),   // Cf: byte order mark
    ('\u{FFA0}', '\u{FFA0}'),   // halfwidth Hangul filler
    ('\u{FFF9}', '\u{FFFB}'),   // Cf: interlinear annotation
    ('\u{FFFC}', '\u{FFFC}'),   // object replacement character
    ('\u{110BD}', '\u{110BD}'), // Cf: Kaithi number sign
    ('\u{110CD}', '\u{110CD}'), // Cf: Kaithi number sign above
    ('\u{13430}', '\u{1343F}'), // Cf: Egyptian hieroglyph format controls
    ('\u{1BCA0}', '\u{1BCA3}'), // Cf: shorthand format controls
    ('\u{1D173}', '\u{1D17A}'), // Cf: musical symbol format controls
    ('\u{E0000}', '\u{E007F}'), // tags (Cf), with the unassigned rest of the block
    ('\u{E0100}', '\u{E01EF}'), // variation selectors supplement
];

/// Does `c` change how the text around it reads without showing? True for every format
/// character (such as the soft hyphen, zero-width characters and bidirectional controls),
/// line and paragraph separators, fillers and variation selectors.
pub fn is_invisible(c: char) -> bool {
    INVISIBLE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
}
