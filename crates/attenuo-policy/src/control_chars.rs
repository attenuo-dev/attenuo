//! Control characters in call arguments.
//!
//! Every stage of the decision compares argument values as they are: a capability constraint
//! `equals = "prod"`, a `prefix`, a Cedar `context.input.env == "prod"`. A value with a control
//! character in it (`"prod"` followed by U+0000) is another value to all of them, while a
//! program that reads it as a C string, a terminal or a log line may show or use only the part
//! before it. No tool that takes names, paths, ids or amounts needs one. So a call is refused
//! (`argument_control_character`, before the capability stage) when a string anywhere in its
//! arguments, or an object member name anywhere in them, holds a control character
//! ([`is_refused`]). A tool that takes raw text (a terminal's input, a file's bytes as text)
//! names the inputs that may carry them in its catalog entry,
//! [`ToolAttrs::allow_control_characters`]: the string values under such an input are not
//! looked at, at any depth. Member names are looked at everywhere, as no tool takes raw text
//! as a name.
//!
//! A refused character is one of Unicode's control characters (general category `Cc`): U+0000
//! to U+001F, U+007F and U+0080 to U+009F, except tab, line feed and carriage return, which
//! ordinary text holds. The C1 range (U+0080 to U+009F) is refused with the rest: some
//! terminals read U+009B as the start of an escape sequence, and no text needs one. Format
//! characters (bidi controls such as U+202E, zero-width characters) and the line and paragraph
//! separators (U+2028, U+2029) are not refused: text in many languages holds them, and a
//! comparison still sees them, so a value with one is not equal to the value without it.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::catalog::ToolAttrs;

/// Is `c` a character a call argument may not hold: a Unicode control character other than
/// tab, line feed and carriage return.
pub(crate) fn is_refused(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n' | '\r')
}

/// The most characters of an argument name a message shows.
pub(crate) const MAX_SHOWN_NAME: usize = 64;

/// `name` as a message shows it: escaped as Rust's `Debug` does (so a control character is
/// written escaped, as `\0` or `\u{1b}`, never as itself), and cut to [`MAX_SHOWN_NAME`] characters.
pub(crate) fn shown(name: &str) -> String {
    let mut s: String = name.chars().take(MAX_SHOWN_NAME).collect();
    if name.chars().count() > MAX_SHOWN_NAME {
        s.push_str("...");
    }
    format!("{s:?}")
}

/// The first refused character in `text`.
fn first_refused(text: &str) -> Option<char> {
    text.chars().find(|&c| is_refused(c))
}

/// The first refused character in `v`: in a member name at any depth, and in a string value
/// at any depth unless `values` is false.
fn in_value(v: &Value, values: bool) -> Option<char> {
    match v {
        Value::String(s) if values => first_refused(s),
        Value::Array(items) => items.iter().find_map(|i| in_value(i, values)),
        Value::Object(members) => members
            .iter()
            .find_map(|(k, v)| first_refused(k).or_else(|| in_value(v, values))),
        _ => None,
    }
}

/// Check `arguments` of a call to a tool with catalog entry `entry`.
///
/// # Errors
///
/// A message for the first argument, in name order, that holds a refused character: in its
/// name, or in a member name or (unless the entry allows it) a string at any depth of its
/// value. The message names the argument escaped and the character as `U+XXXX`; it never holds
/// the character itself.
pub(crate) fn check(
    arguments: &BTreeMap<String, Value>,
    entry: Option<&ToolAttrs>,
) -> Result<(), String> {
    for (name, value) in arguments {
        if let Some(c) = first_refused(name) {
            return Err(format!(
                "argument name {} holds control character U+{:04X}",
                shown(name),
                u32::from(c)
            ));
        }
        let raw = entry.is_some_and(|a| a.allow_control_characters.iter().any(|i| i == name));
        if let Some(c) = in_value(value, !raw) {
            return Err(format!(
                "argument {} holds control character U+{:04X}",
                shown(name),
                u32::from(c)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: Value) -> BTreeMap<String, Value> {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_refused_characters_are_the_control_characters_but_tab_lf_and_cr() {
        for c in (0u32..0x20).chain([0x7f]).chain(0x80..0xa0) {
            let c = char::from_u32(c).unwrap();
            assert_eq!(is_refused(c), !matches!(c, '\t' | '\n' | '\r'), "{c:?}");
        }
        for c in [
            ' ', 'a', '\u{a0}', '\u{200b}', '\u{200e}', '\u{202e}', '\u{2028}', '\u{2029}',
            '\u{2066}', '\u{feff}',
        ] {
            assert!(!is_refused(c), "{c:?}");
        }
    }

    #[test]
    fn a_control_character_is_found_at_any_depth_in_a_value_or_a_name() {
        for ok in [
            json!({"env": "prod", "text": "a\tb\nc\r\n"}),
            json!({"list": ["a", {"b": ["c"]}], "n": 1, "t": true, "z": null}),
            json!({"rtl": "\u{202e}abc", "sep": "a\u{2028}b"}),
        ] {
            assert_eq!(check(&args(ok.clone()), None), Ok(()), "{ok}");
        }
        for (bad, name, code) in [
            (json!({"env": "prod\u{0}"}), "\"env\"", "U+0000"),
            (
                json!({"a": "x", "env": ["ok", {"k": "v\u{1b}[2J"}]}),
                "\"env\"",
                "U+001B",
            ),
            (json!({"env": {"k\u{7f}": "v"}}), "\"env\"", "U+007F"),
            (json!({"env": [[["\u{9b}"]]]}), "\"env\"", "U+009B"),
        ] {
            let e = check(&args(bad.clone()), None).unwrap_err();
            assert_eq!(
                e,
                format!("argument {name} holds control character {code}"),
                "{bad}"
            );
        }
        let e = check(&args(json!({"pa\u{0}th": "/a"})), None).unwrap_err();
        assert_eq!(
            e,
            "argument name \"pa\\0th\" holds control character U+0000"
        );
        assert!(!e.contains('\u{0}'));
    }

    #[test]
    fn an_input_the_catalog_allows_may_carry_them_in_its_values_only() {
        let attrs = ToolAttrs::new().allow_control_characters("input");
        let entry = Some(&attrs);
        assert_eq!(
            check(
                &args(json!({"input": "\u{3}\u{1b}[A", "more": ["\u{0}"]})),
                entry
            )
            .unwrap_err(),
            "argument \"more\" holds control character U+0000"
        );
        assert_eq!(
            check(&args(json!({"input": ["\u{3}", {"k": "\u{0}"}]})), entry),
            Ok(())
        );
        // Member names inside it are still checked.
        assert!(check(&args(json!({"input": {"k\u{0}": "v"}})), entry).is_err());
        // Another tool's entry, or none, allows nothing.
        assert!(check(&args(json!({"input": "\u{3}"})), None).is_err());
        let other = ToolAttrs::new().allow_control_characters("other");
        assert!(check(&args(json!({"input": "\u{3}"})), Some(&other)).is_err());
    }

    #[test]
    fn a_long_name_is_cut_in_the_message() {
        let name = format!("{}\u{0}", "n".repeat(100));
        let e = check(&args(json!({ name: 1 })), None).unwrap_err();
        assert_eq!(
            e,
            format!(
                "argument name \"{}...\" holds control character U+0000",
                "n".repeat(64)
            )
        );
    }
}
