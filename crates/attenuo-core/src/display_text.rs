//! Text that others chose, as a message for people shows it.
//!
//! A refusal or an error of a store can hold text from a file or a server nobody vouches for: a
//! key id, a name, a database's message. Shown as it is, a control character acts on the
//! terminal, and a character that does not show can hide text or turn its order around.
//! [`bounded`] makes one line of bounded length of it; [`is_invisible`] is the list of the
//! characters that change a text without showing.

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

/// The most characters a reason may have that a person gives for an act ([`reason_problem`]).
pub const MAX_REASON: usize = 500;

/// Why `reason` is refused, if it is: blank, longer than [`MAX_REASON`] characters, or holding
/// a control character or a character that changes how text around it reads without showing
/// ([`is_invisible`]: format characters such as bidirectional controls and isolates, zero-width
/// characters, the word joiner, the byte order mark, the soft hyphen and tags; line and
/// paragraph separators; fillers and variation selectors), so that a reason shown later reads
/// as it was written.
pub fn reason_problem(reason: &str) -> Option<&'static str> {
    if reason.trim().is_empty() {
        return Some("is blank");
    }
    if reason.chars().count() > MAX_REASON {
        return Some("is too long");
    }
    if reason.chars().any(char::is_control) {
        return Some("holds a control character");
    }
    if reason.chars().any(is_invisible) {
        return Some("holds an invisible formatting character");
    }
    None
}

/// What [`bounded`] ends a text with that it cut.
pub const CUT: &str = " [cut]";

/// `text` with each control character and each character of [`is_invisible`] escaped
/// (`\n`, `\u{202e}`), at most `max` characters long, an escape counted by its own length. A
/// longer text ends with [`CUT`], which counts too, after as many whole characters and escapes as
/// fit before it. Every other character stays as it is, a backslash too, so bounding a text twice
/// gives what bounding it once gives. A `max` below the length of [`CUT`] is taken as that.
pub fn bounded(text: &str, max: usize) -> String {
    let max = max.max(CUT.len());
    let room = max - CUT.len();
    let mut out = String::with_capacity(text.len().min(max));
    let mut len = 0;
    // Where the text is cut if it turns out too long.
    let mut cut_at = 0;
    for c in text.chars() {
        if c.is_control() || is_invisible(c) {
            out.extend(c.escape_default());
            len += c.escape_default().count();
        } else {
            out.push(c);
            len += 1;
        }
        if len <= room {
            cut_at = out.len();
        }
        if len > max {
            out.truncate(cut_at);
            out.push_str(CUT);
            return out;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_1_to_500_characters_that_show() {
        for good in ["case 12", "\u{e9}", &"\u{e9}".repeat(MAX_REASON)] {
            assert_eq!(reason_problem(good), None, "{good:?}");
        }
        for (bad, problem) in [
            ("", "is blank"),
            (" \t", "is blank"),
            (&"a".repeat(MAX_REASON + 1), "is too long"),
            ("a\nb", "holds a control character"),
            ("a\u{200b}b", "holds an invisible formatting character"),
        ] {
            assert_eq!(reason_problem(bad), Some(problem), "{bad:?}");
        }
    }

    /// The list is part of what a server takes: a `sub`, a `subject_prefix` and a reason with a
    /// character of it are refused. So every character is pinned, not only a few.
    #[test]
    fn the_list_is_these_characters_and_no_others() {
        let expected: &[(u32, u32)] = &[
            (0x00AD, 0x00AD),
            (0x034F, 0x034F),
            (0x0600, 0x0605),
            (0x061C, 0x061C),
            (0x06DD, 0x06DD),
            (0x070F, 0x070F),
            (0x0890, 0x0891),
            (0x08E2, 0x08E2),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180B, 0x180F),
            (0x200B, 0x200F),
            (0x2028, 0x2029),
            (0x202A, 0x202E),
            (0x2060, 0x2064),
            (0x2066, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF9, 0xFFFB),
            (0xFFFC, 0xFFFC),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE007F),
            (0xE0100, 0xE01EF),
        ];
        for c in '\0'..=char::MAX {
            let n = u32::from(c);
            let listed = expected.iter().any(|(lo, hi)| (*lo..=*hi).contains(&n));
            assert_eq!(is_invisible(c), listed, "U+{n:04X}");
        }
    }

    #[test]
    fn hidden_and_control_characters_are_escaped_and_the_rest_stays() {
        assert_eq!(
            bounded("a\n\u{1b}[31m\u{202e}b\u{2066}\u{2028}\u{200b}\u{85}c", 200),
            "a\\n\\u{1b}[31m\\u{202e}b\\u{2066}\\u{2028}\\u{200b}\\u{85}c"
        );
        let plain = "Gr\u{fc}\u{df}e, \u{0928}\u{092e}\u{0938}\u{094d}\u{0924}\u{0947} \u{1f600} a\\b \"c\"";
        assert_eq!(bounded(plain, 200), plain);
    }

    #[test]
    fn a_long_text_is_cut_between_characters_and_says_so() {
        assert_eq!(bounded("abcdefgh", 8), "abcdefgh");
        assert_eq!(bounded("abcdefghi", 8), "ab [cut]");
        assert_eq!(bounded("a\u{1f600}\u{1f600}bcdefgh", 8), "a\u{1f600} [cut]");
        // An escape is kept whole or left out.
        assert_eq!(bounded("ab\u{202e}", 10), "ab\\u{202e}");
        assert_eq!(bounded("ab\u{202e}c", 10), "ab [cut]");
        assert_eq!(bounded("", 8), "");
        assert_eq!(bounded("abcdefghi", 0), " [cut]");
        // The length holds however much of the text is escaped, and twice is as once.
        for long in ["\u{e0041}".repeat(5_000), "x\u{e9}".repeat(5_000)] {
            let once = bounded(&long, 2_048);
            assert!(once.chars().count() <= 2_048);
            assert!(once.ends_with(CUT));
            assert_eq!(bounded(&once, 2_048), once);
        }
    }
}
