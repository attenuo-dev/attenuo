//! Tests: the reader of JSON here ([`Rest`]) and `serde_json` read the same in every body.
//!
//! [`Rest::of`] lets `serde_json` check a body, and then walks it on its own. When the two did not
//! agree on where a value ends, a member of a body could be read as a part of another one, or the
//! walk would not end. The property tests here and the fuzz target `scim_body` compare them.

use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::fold::{fold_whole, Fold, Items, Key, Keys, Scalar};
use super::json::Rest;
use super::names::short;

/// All of a JSON value, with every member of an object in order.
#[derive(Debug, Clone, PartialEq)]
enum Tree {
    Null,
    Text(String),
    /// A boolean, a number, or a value that cannot be read.
    Other,
    List(Vec<Tree>),
    /// `None` is a name that cannot be read.
    Object(Vec<(Option<String>, Tree)>),
}

struct Build<'a>(&'a mut Option<Tree>);

impl Fold for Build<'_> {
    fn scalar(self, value: Scalar<'_>) {
        *self.0 = Some(match value {
            Scalar::Null => Tree::Null,
            Scalar::Text(text) => Tree::Text(text.to_owned()),
            Scalar::Other => Tree::Other,
        });
    }

    fn list(self, items: &mut Items<'_, '_>) {
        let mut list = Vec::new();
        loop {
            let mut item = None;
            if !items.next(Build(&mut item)) {
                break;
            }
            list.push(item.expect("an item is read"));
        }
        *self.0 = Some(Tree::List(list));
    }

    fn object(self, keys: &mut Keys<'_, '_>) {
        let mut object = Vec::new();
        while let Some(key) = keys.next_key() {
            let mut value = None;
            keys.value(Build(&mut value));
            let name = match key {
                Key::Name(name) => Some(name),
                Key::Unread => None,
            };
            object.push((name, value.expect("a value is read")));
        }
        *self.0 = Some(Tree::Object(object));
    }
}

/// `body` as [`Rest`] and [`super::fold`] read it; `None` when it is not one JSON value.
fn as_here(body: &[u8]) -> Option<Tree> {
    let mut tree = None;
    let at_the_end = fold_whole(Rest::of(body)?, Build(&mut tree));
    assert!(at_the_end, "something is left of {body:?}");
    Some(tree.expect("a value is read"))
}

/// What `serde_json` makes of a value, when it can keep all of it.
impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Tree;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_unit<E>(self) -> Result<Tree, E> {
                Ok(Tree::Null)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Tree, E> {
                Ok(Tree::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Tree, E> {
                Ok(Tree::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Tree, E> {
                Ok(Tree::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Tree, E> {
                Ok(Tree::Other)
            }
            fn visit_str<E>(self, text: &str) -> Result<Tree, E> {
                Ok(Tree::Text(text.to_owned()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Tree, A::Error> {
                let mut list = Vec::new();
                while let Some(item) = items.next_element()? {
                    list.push(item);
                }
                Ok(Tree::List(list))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut keys: A) -> Result<Tree, A::Error> {
                let mut object = Vec::new();
                while let Some((name, value)) = keys.next_entry::<String, Tree>()? {
                    object.push((Some(short(&name).into_owned()), value));
                }
                Ok(Tree::Object(object))
            }
        }
        d.deserialize_any(Any)
    }
}

/// Check that the two read `body` alike.
///
/// # Panics
///
/// When one takes it and the other does not, or the values or the members of an object differ. A
/// body that is JSON and that `serde_json` cannot keep, for a number that no type holds, half of a
/// surrogate pair or too many levels, is read here to its end.
pub(crate) fn assert_alike(body: &[u8]) {
    let here = as_here(body);
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let is_json = serde_json::from_slice::<IgnoredAny>(body).is_ok();
    assert_eq!(here.is_some(), is_json, "{body:?}");
    if is_json {
        // A value that is skipped ends where it ends, too.
        let list = [b"[", body, b",0]"].concat();
        let mut rest = Rest::of(&list).expect("a list of two");
        let skipped = rest.take(b'[') && rest.raw().is_some() && rest.take(b',');
        assert!(skipped, "{body:?}");
    }
    if let Ok(tree) = serde_json::from_slice::<Tree>(body) {
        assert_eq!(here, Some(tree), "{body:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

    /// White space of JSON.
    fn space() -> impl Strategy<Value = String> {
        prop_oneof![3 => Just(String::new()), 1 => "[ \t\r\n]{1,3}"]
    }

    /// A character of a text of JSON in one of the ways to write it.
    fn written() -> impl Strategy<Value = (String, char)> {
        let marks = vec!['"', '\\', '/', '{', '}', '[', ']', ',', ':', '\n', ' '];
        let char = prop_oneof![any::<char>(), prop::sample::select(marks)];
        (char, 0..3u8).prop_map(|(c, how)| {
            let text = match (how, c) {
                (0, _) => {
                    let mut units = [0; 2];
                    let units = c.encode_utf16(&mut units);
                    units.iter().map(|u| format!("\\u{u:04x}")).collect()
                }
                (1, '/') => "\\/".to_owned(),
                _ => {
                    let quoted = serde_json::to_string(&c).unwrap();
                    quoted[1..quoted.len() - 1].to_owned()
                }
            };
            (text, c)
        })
    }

    /// A text of JSON, and what it says; `None` with half of a surrogate pair in it.
    fn one_text() -> impl Strategy<Value = (String, Option<String>)> {
        let cut = vec!["\\ud83d", "\\udc00", "\\ud83d\\ud83d", "\\ud83dx"];
        let cut = prop_oneof![9 => Just(""), 1 => prop::sample::select(cut)];
        let part = || prop::collection::vec(written(), 0..4);
        (part(), cut, part()).prop_map(|(before, cut, behind)| {
            let (texts, chars): (Vec<String>, Vec<String>) = [before, behind]
                .into_iter()
                .map(|part| part.into_iter().unzip::<_, _, String, String>())
                .unzip();
            let says = cut.is_empty().then(|| chars.concat());
            (format!("\"{}{cut}{}\"", texts[0], texts[1]), says)
        })
    }

    /// Any JSON, written in any form, and what it says.
    fn json() -> impl Strategy<Value = (String, Tree)> {
        let other = [
            "true",
            "false",
            "0",
            "-0",
            "1E+2",
            "-1.5e-3",
            "1e999",
            "0.1e-9999",
            "123456789012345678901",
        ];
        let leaf = prop_oneof![
            1 => Just(("null".to_owned(), Tree::Null)),
            2 => prop::sample::select(other.to_vec()).prop_map(|t| (t.to_owned(), Tree::Other)),
            3 => one_text().prop_map(|(t, says)| (t, says.map_or(Tree::Other, Tree::Text))),
        ];
        leaf.prop_recursive(5, 60, 5, |inner| {
            let around = |(before, (text, tree), behind): (String, (String, Tree), String)| {
                (format!("{before}{text}{behind}"), tree)
            };
            let value = (space(), inner, space()).prop_map(around).boxed();
            let member = (space(), one_text(), space(), value.clone()).prop_map(
                |(before, (name, says), behind, (text, tree))| {
                    let says = says.map(|name: String| short(&name).into_owned());
                    (format!("{before}{name}{behind}:{text}"), (says, tree))
                },
            );
            let list = (space(), prop::collection::vec(value, 0..5));
            let object = (space(), prop::collection::vec(member, 0..5));
            prop_oneof![
                list.prop_map(|(empty, items)| {
                    let (texts, trees): (Vec<String>, _) = items.into_iter().unzip();
                    (format!("[{empty}{}]", texts.join(",")), Tree::List(trees))
                }),
                object.prop_map(|(empty, members)| {
                    let (texts, trees): (Vec<String>, _) = members.into_iter().unzip();
                    (
                        format!("{{{empty}{}}}", texts.join(",")),
                        Tree::Object(trees),
                    )
                }),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// What was written is read, each member in its place, also one that is there twice, and one
        /// whose name or value cannot be read.
        #[test]
        fn every_json_is_read_as_it_was_written(
            mark in any::<bool>(),
            before in space(),
            (text, tree) in json(),
            behind in space(),
        ) {
            let mark = if mark { "\u{feff}" } else { "" };
            let body = format!("{mark}{before}{text}{behind}");
            prop_assert_eq!(as_here(body.as_bytes()), Some(tree));
            assert_alike(body.as_bytes());
        }

        /// So is a body that is nearly JSON, or it is refused by both.
        #[test]
        fn a_broken_json_is_refused_by_both_or_read_alike(
            (text, _) in json(),
            at in any::<prop::sample::Index>(),
            with in prop::sample::select(b"\"\\{}[],:u0-e \x00\xff\n".to_vec()),
            how in 0..3u8,
        ) {
            let mut body = text.into_bytes();
            let at = at.index(body.len());
            match how {
                0 => body[at] = with,
                1 => body.insert(at, with),
                _ => { body.remove(at); }
            }
            assert_alike(&body);
        }

        #[test]
        fn any_bytes_are_read_alike(body in prop::collection::vec(any::<u8>(), 0..60)) {
            assert_alike(&body);
        }
    }

    /// The levels that are read are those that `serde_json` keeps, and what is deeper is one value.
    #[test]
    fn as_many_levels_are_read_as_serde_json_keeps() {
        let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        for (levels, kept) in [(1, true), (127, true), (128, false), (5000, false)] {
            let body = nested(levels);
            let read = serde_json::from_str::<Tree>(&body);
            assert_eq!(read.is_ok(), kept, "{levels}");
            assert_alike(body.as_bytes());
        }
    }
}
