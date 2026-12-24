//! How large a schema may be.
//!
//! What Cedar keeps of a schema can be far larger than its text. A declaration with many names
//! (`entity A, B = { .. }`) is kept once for each name, a request is looked at for each pair of a
//! principal and a resource an action applies to, and each entity type and action is kept with
//! every group it is in, through other groups too. Those have bounds here, and so have the names
//! themselves.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// The most entity types of a schema. The built-in schema has 4.
pub const MAX_ENTITY_TYPES: usize = 1_000;

/// The most actions of a schema. A tool of the catalog has one, and the generated `invoke` is
/// one.
pub const MAX_ACTIONS: usize = 10_000;

/// The most parts of a schema: attributes, records, sets, annotations, values of an enumeration
/// and names in a list, once for each name that their declaration declares. A tool of the
/// catalog has about 20, and for each input one, or two when it is a set or a decimal.
pub const MAX_SCHEMA_PARTS: usize = 100_000;

/// The most pairs of an entity type or an action and a group it is in, through others too.
pub const MAX_GROUP_PAIRS: usize = 100_000;

/// The most attributes, values and names in lists of one declaration. The parser moves all
/// attributes of a record it has read for each one before them.
pub const MAX_DECLARATION_ITEMS: usize = 10_000;

/// The most bytes of the words in the name of a namespace, which Cedar keeps with each name
/// declared in it.
pub const MAX_NAMESPACE_BYTES: usize = 1_000;

/// The most words, joined by `::`, in the name of a namespace. Cedar keeps each of them too.
pub const MAX_NAMESPACE_WORDS: usize = 20;

/// The most bytes of a name, with its quotes when it has some. Cedar compares a name it does not
/// find with each that it knows, in memory that grows with the length of both. The text of an
/// annotation is no name.
pub const MAX_NAME_BYTES: usize = 1_000;

/// A name or a string counts as one part more for each time it has this many bytes.
const LONG_WORD: usize = 100;

/// Refuse a schema text with more than [`MAX_ENTITY_TYPES`], [`MAX_ACTIONS`],
/// [`MAX_SCHEMA_PARTS`] or [`MAX_DECLARATION_ITEMS`], or a longer name of a namespace than
/// [`MAX_NAMESPACE_BYTES`] and [`MAX_NAMESPACE_WORDS`], or a name of more than
/// [`MAX_NAME_BYTES`].
/// Reads the text once and builds nothing, so it is done before Cedar parses it. A text that is
/// not a schema gives some count, and Cedar refuses it.
pub(crate) fn check_text(text: &str) -> Result<(), String> {
    let (mut entity_types, mut actions, mut parts) = (0usize, 0usize, 0usize);
    for ended in statements(text) {
        match ended.keyword {
            Some("entity") => entity_types = entity_types.saturating_add(ended.names()),
            Some("action") => actions = actions.saturating_add(ended.names()),
            _ => {}
        }
        parts = parts.saturating_add(ended.parts());
        if entity_types > MAX_ENTITY_TYPES {
            return Err(format!(
                "the schema declares more than {MAX_ENTITY_TYPES} entity types"
            ));
        }
        check_actions(actions)?;
        if ended.longest_name > MAX_NAME_BYTES {
            return Err(format!(
                "the schema has a name of more than {MAX_NAME_BYTES} bytes"
            ));
        }
        if ended.items > MAX_DECLARATION_ITEMS {
            return Err(format!(
                "a declaration of the schema has more than {MAX_DECLARATION_ITEMS} attributes, \
                 values and names in lists"
            ));
        }
        if ended.space_bytes > MAX_NAMESPACE_BYTES || ended.space_words > MAX_NAMESPACE_WORDS {
            return Err(format!(
                "the name of a namespace of the schema has more than {MAX_NAMESPACE_WORDS} words, \
                 or more than {MAX_NAMESPACE_BYTES} bytes in them"
            ));
        }
        if parts > MAX_SCHEMA_PARTS {
            return Err(format!(
                "the schema has more than {MAX_SCHEMA_PARTS} parts: attributes, records, \
                 annotations and names in a list count, once for each name that their declaration \
                 declares, and so does each pair of a principal and a resource of an action"
            ));
        }
    }
    Ok(())
}

/// Refuse more than [`MAX_ACTIONS`].
pub(crate) fn check_actions(actions: usize) -> Result<(), String> {
    if actions > MAX_ACTIONS {
        return Err(format!(
            "the schema declares more than {MAX_ACTIONS} actions (each tool of the catalog is one)"
        ));
    }
    Ok(())
}

/// The declarations of `text`, and what comes after the last one: Cedar reads that too before
/// it finds that its `;` is missing.
fn statements(text: &str) -> impl Iterator<Item = Statement<'_>> {
    let mut tokens = Tokens(text);
    let mut at_end = false;
    std::iter::from_fn(move || {
        if at_end {
            return None;
        }
        let mut statement = Statement::default();
        for token in tokens.by_ref() {
            if !statement.take(&token) {
                return Some(statement);
            }
        }
        at_end = true;
        (!statement.empty()).then_some(statement)
    })
}

/// A word (a name, a keyword or a string) or a sign of a schema text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Token<'a> {
    Word(&'a str),
    Sign(char),
}

/// The tokens of a schema text, without its comments.
pub(crate) struct Tokens<'a>(pub(crate) &'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            self.0 = self.0.trim_start();
            let Some(comment) = self.0.strip_prefix("//") else {
                break;
            };
            let end = comment.find(['\n', '\r']).unwrap_or(comment.len());
            self.0 = &comment[end..];
        }
        let first = self.0.chars().next()?;
        let of_a_name = |c: char| c.is_alphanumeric() || c == '_';
        let end = if first == '"' {
            let mut escaped = false;
            let last = self.0.char_indices().skip(1).find(|(_, c)| {
                let ends = *c == '"' && !escaped;
                escaped = *c == '\\' && !escaped;
                ends
            });
            last.map_or(self.0.len(), |(at, _)| at + 1)
        } else if of_a_name(first) {
            self.0.find(|c| !of_a_name(c)).unwrap_or(self.0.len())
        } else {
            first.len_utf8()
        };
        let (token, rest) = self.0.split_at(end);
        self.0 = rest;
        Some(if first == '"' || of_a_name(first) {
            Token::Word(token)
        } else {
            Token::Sign(first)
        })
    }
}

/// What is counted of a declaration, which ends at its `;`.
#[derive(Debug, Default)]
struct Statement<'a> {
    /// What it declares: its first word that is neither the key of an annotation nor its text.
    keyword: Option<&'a str>,
    /// The names it declares are read: a sign that comes after them was.
    named: bool,
    /// The commas between the names it declares.
    more_names: usize,
    /// The commas and opening brackets after them, the annotations, the `::` of the paths, and
    /// what long words add.
    inside: usize,
    /// The commas after the names.
    items: usize,
    /// The words after `namespace`, and their bytes.
    space_words: usize,
    space_bytes: usize,
    /// The bytes of its longest word that is not the text of an annotation.
    longest_name: usize,
    /// Something was read.
    begun: bool,
    /// The sign right before this token.
    before: Option<char>,
    /// The commas in the list after `principal:` and in that after `resource:`.
    applies_to: [usize; 2],
    /// Which of the two lists this is in.
    list: Option<usize>,
    /// The word before this token, and the one before a `:`.
    word: &'a str,
    key: &'a str,
}

impl<'a> Statement<'a> {
    /// Count `token`. False at the end of the statement, and where a namespace opens.
    fn take(&mut self, token: &Token<'a>) -> bool {
        // A `}` alone is the end of a namespace.
        self.begun |= *token != Token::Sign('}');
        let before = self.before.take();
        let sign = match token {
            Token::Word(word) => {
                match self.keyword {
                    // `external entity` and `external action` are declarations as those without.
                    None | Some("external") if before != Some('@') && !word.starts_with('"') => {
                        self.keyword = Some(word);
                    }
                    Some("namespace") => {
                        self.space_words += 1;
                        self.space_bytes += word.len();
                    }
                    _ => {}
                }
                self.inside += word.len() / LONG_WORD;
                // `@key("text")`: nothing else of a schema has a parenthesis.
                if before != Some('(') {
                    self.longest_name = self.longest_name.max(word.len());
                }
                self.word = word;
                return true;
            }
            Token::Sign(sign) => *sign,
        };
        self.before = Some(sign);
        let key = std::mem::take(&mut self.key);
        match sign {
            ';' => return false,
            '{' if self.keyword == Some("namespace") => return false,
            ',' if !self.named => self.more_names += 1,
            ',' => {
                self.inside += 1;
                self.items += 1;
                if let Some(list) = self.list {
                    self.applies_to[list] += 1;
                }
            }
            '{' | '[' | '<' => {
                self.named = true;
                self.inside += 1;
                self.list = match (sign, key) {
                    ('[', "principal") => Some(0),
                    ('[', "resource") => Some(1),
                    _ => None,
                };
            }
            ']' => self.list = None,
            ':' if before == Some(':') => self.inside += 1,
            ':' => self.key = self.word,
            '@' => self.inside += 1,
            _ => {}
        }
        true
    }

    /// Nothing was read of it.
    fn empty(&self) -> bool {
        !self.begun
    }

    fn names(&self) -> usize {
        self.more_names + 1
    }

    /// What Cedar keeps of the declaration, about: for each name it declares, the name, what is
    /// in its brackets (attributes, records, sets, values and groups) and the pairs of a
    /// principal and a resource.
    fn parts(&self) -> usize {
        let [principals, resources] = self.applies_to.map(|commas| commas + 1);
        let of_one = principals
            .saturating_mul(resources)
            .saturating_add(self.inside);
        self.names().saturating_mul(of_one)
    }
}

/// Refuse a schema, in its JSON form, whose entity types and actions are in more than
/// [`MAX_GROUP_PAIRS`] groups in all, with those they are in through other groups.
pub(crate) fn check_groups(schema: &Value) -> Result<(), String> {
    let mut pairs = 0usize;
    for (part, groups) in [("entityTypes", "memberOfTypes"), ("actions", "memberOf")] {
        // Each name gets a number, and the groups it is directly in.
        let mut numbers: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        let mut declared: Vec<(&str, &Value)> = Vec::new();
        let all = schema.as_object().into_iter().flatten();
        for (space, of) in all {
            for (name, v) in of
                .get(part)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                numbers.insert((space, name), declared.len());
                declared.push((space, v));
            }
        }
        let direct: Vec<BTreeSet<usize>> = declared
            .iter()
            .map(|(space, v)| {
                let of = v.get(groups).and_then(Value::as_array);
                let named = of.into_iter().flatten().filter_map(|group| {
                    // An entity type is a path. The name of an action is any text, and its type
                    // has the namespace, `Other::Action`.
                    let (path, name) = match group.as_str() {
                        Some(path) => (path, None),
                        None => (
                            group.get("type").and_then(Value::as_str).unwrap_or(""),
                            Some(group.get("id")?.as_str()?),
                        ),
                    };
                    let (other, last) = match path.rsplit_once("::") {
                        Some((other, last)) => (Some(other), last),
                        None => (None, path),
                    };
                    let name = name.unwrap_or(last);
                    let own = numbers.get(&(other.unwrap_or(space), name));
                    own.or_else(|| numbers.get(&("", name))).copied()
                });
                // A group that is named again adds nothing.
                named.collect::<BTreeSet<usize>>()
            })
            .collect();
        // From each in turn to every group above it. `seen` holds the last one that came by.
        let mut seen = vec![usize::MAX; direct.len()];
        for from in 0..direct.len() {
            let mut ahead = vec![from];
            while let Some(at) = ahead.pop() {
                for &group in &direct[at] {
                    if seen[group] != from {
                        seen[group] = from;
                        pairs += 1;
                        ahead.push(group);
                    }
                }
                if pairs > MAX_GROUP_PAIRS {
                    return Err(format!(
                        "the entity types and actions of the schema are in more than \
                         {MAX_GROUP_PAIRS} groups in all (`in [..]`, and the groups that those \
                         are in)"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `name` of the namespace `space`, `""` for none.
pub(crate) fn full(space: &str, name: &str) -> String {
    match space {
        "" => name.to_string(),
        _ => format!("{space}::{name}"),
    }
}

/// The type in `types` that `name` is in the namespace `space`. As Cedar does: a name with `::`
/// is taken as it is written, any other is looked up in its own namespace, then in the one
/// without a name.
pub(crate) fn named_type<'a, V>(
    types: &'a BTreeMap<String, V>,
    space: &str,
    name: &str,
) -> Option<&'a String> {
    let own = (!name.contains("::")).then(|| full(space, name));
    let own = own.and_then(|name| types.get_key_value(&name));
    let found = own.or_else(|| types.get_key_value(name));
    found.map(|(name, _)| name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArgType, PolicyEngineBuilder, ToolAttrs, ToolCatalog, DEFAULT_SCHEMA};

    /// The parts of `text`, as they are counted before Cedar reads it.
    fn parts(text: &str) -> usize {
        statements(text).map(|of| of.parts()).sum()
    }

    fn list(n: usize, of: impl Fn(usize) -> String) -> String {
        (0..n).map(of).collect::<Vec<_>>().join(", ")
    }

    /// Whether a server takes the built-in schema with `more`.
    fn with(more: &str) -> Result<(), String> {
        PolicyEngineBuilder::new()
            .with_schema_str(&format!("{DEFAULT_SCHEMA}\n{more}"))
            .check_schema()
            .map_err(|e| e.to_string())
    }

    fn refused(more: &str, why: &str) {
        let e = with(more).expect_err(why);
        assert!(e.contains(why), "{more:.60}: {e:.300}");
    }

    const PARTS: &str = "more than 100000 parts";
    const ENTITIES: &str = "more than 1000 entity types";
    const GROUPS: &str = "in more than 100000 groups in all";

    /// A catalog of a thousand tools with ten inputs each is far from every bound, also with
    /// bare actions.
    #[test]
    fn a_catalog_of_a_thousand_tools_is_well_within_the_bounds() {
        let mut catalog = ToolCatalog::new();
        for i in 0..1_000 {
            let mut attrs = ToolAttrs::new();
            attrs.inputs = (0..10)
                .map(|n| (format!("input_{n}"), ArgType::String))
                .collect();
            catalog.insert("github", format!("tool_{i}"), attrs);
        }
        for bare in [false, true] {
            let builder = PolicyEngineBuilder::new()
                .with_catalog(catalog.clone())
                .with_legacy_bare_actions(bare);
            builder.check_schema().unwrap();
            let parts = parts(&builder.schema_text());
            assert!((20_000..35_000).contains(&parts), "{parts}");
        }
    }

    #[test]
    fn a_schema_with_very_many_entity_types_is_refused() {
        // Four are the built-in ones. One declaration may have all the names.
        with(&format!("entity {};", list(996, |i| format!("E{i}")))).unwrap();
        refused(
            &format!("entity {};", list(997, |i| format!("E{i}"))),
            ENTITIES,
        );
        let each = |n: usize| {
            (0..n)
                .map(|i| format!("entity E{i};\n"))
                .collect::<String>()
        };
        with(&each(996)).unwrap();
        refused(&each(997), ENTITIES);
        let inside = |n| format!("namespace N {{ {} }}", each(n));
        with(&inside(996)).unwrap();
        refused(&inside(997), ENTITIES);
        // An action and a type are none.
        let others = (0..500).map(|i| format!("action a{i};\ntype T{i} = Long;\n"));
        with(&format!("{}{}", each(996), others.collect::<String>())).unwrap();
    }

    /// Each kind of declaration that Cedar keeps once for each of its names.
    #[test]
    fn what_a_declaration_holds_counts_for_each_of_its_names() {
        let names = |n: usize, of: &str| list(n, |i| format!("{of}{i}"));
        let attributes = |n: usize| list(n, |i| format!("a{i}: Long"));
        let applies = "appliesTo { principal: Agent, resource: Tool, context:";
        // Few names with many attributes, and the other way round.
        for (n, few, many) in [(90, 200, 1_200), (900, 90, 120)] {
            for (kind, open, close) in [
                ("entity", "= {", "}"),
                ("entity", "{", "}"),
                ("entity", "tags {", "}"),
                ("entity", "= { r: Set<{", "}> }"),
                ("action", &format!("{applies} {{"), "} }"),
            ] {
                let of = |m| format!("{kind} {} {open} {} {close};", names(n, "E"), attributes(m));
                with(&of(few)).unwrap();
                refused(&of(many), PARTS);
            }
        }
        // One name has room for them all, and so has each of many small declarations.
        with(&format!("entity E = {{ {} }};", attributes(2_000))).unwrap();
        // Values of an enumeration, groups, and long names.
        let values = |n| {
            format!(
                "entity {} enum [{}];",
                names(90, "E"),
                list(n, |i| format!("\"v{i}\""))
            )
        };
        with(&values(1_000)).unwrap();
        refused(&values(1_200), PARTS);
        let groups = |n| {
            format!(
                "entity {}; entity {} in [{}];",
                names(n, "G"),
                names(400, "E"),
                names(n, "G")
            )
        };
        with(&groups(200)).unwrap();
        refused(&groups(300), PARTS);
        // Long names, and long texts of annotations.
        let long = |n: usize| {
            let of = list(110, |i| format!("{}{i:03}: Long", "x".repeat(n)));
            format!("entity {} = {{ {of} }};", names(90, "E"))
        };
        with(&long(897)).unwrap();
        refused(&long(997), PARTS);
        let note = |n| format!("@doc(\"{}\") entity {};", "x".repeat(n), names(90, "E"));
        with(&note(100_000)).unwrap();
        refused(&note(120_000), PARTS);
    }

    #[test]
    fn a_very_long_name_is_refused() {
        const NAME: &str = "a name of more than 1000 bytes";
        for (open, close) in [
            ("entity ", ";"),
            ("entity E = { ", ": Long };"),
            ("entity E = { \"", "\": Long };"),
            ("entity E enum [\"", "\"];"),
            ("action \"", "\";"),
            ("type ", " = Long;"),
            ("@", "(\"x\") entity E;"),
        ] {
            let quotes = open.matches('"').count() * 2;
            let of = |n: usize| format!("{open}{}{close}", "x".repeat(n - quotes));
            with(&of(1_000)).unwrap_or_else(|e| panic!("{open}: {e:.200}"));
            refused(&of(1_001), NAME);
        }
        // A tool and an input of the catalog.
        let catalog = |tool: usize, input: usize| {
            let mut attrs = ToolAttrs::new();
            attrs.inputs.insert("i".repeat(input), ArgType::String);
            let mut catalog = ToolCatalog::new();
            catalog.insert("s", "t".repeat(tool), attrs);
            let builder = PolicyEngineBuilder::new().with_catalog(catalog);
            builder.check_schema().map_err(|e| e.to_string())
        };
        catalog(990, 990).unwrap();
        assert!(catalog(1_000, 1).unwrap_err().contains(NAME));
        assert!(catalog(1, 1_001).unwrap_err().contains(NAME));
    }

    #[test]
    fn each_pair_of_a_principal_and_a_resource_counts() {
        let of = |principals: usize, resources: usize| {
            let names = |n| list(n, |i| format!("E{i}"));
            format!(
                "entity {}; action x, y appliesTo {{ principal: [{}], resource: [{}] }};",
                names(principals.max(resources)),
                names(principals),
                names(resources)
            )
        };
        with(&of(200, 200)).unwrap();
        refused(&of(200, 260), PARTS);
        refused(&of(260, 200), PARTS);
        // Many of one of them are few pairs.
        with(&of(1, 900)).unwrap();
        with(&of(900, 1)).unwrap();
    }

    #[test]
    fn groups_count_through_other_groups() {
        // Each is in all that come before: n * (n - 1) / 2 pairs. The built-in schema has 4 and
        // its generated actions none.
        let entities = |n: usize, space: &str| {
            let of = |i: usize| match i {
                0 => "entity E0;".to_owned(),
                _ => format!("entity E{i} in [{space}E{}];", i - 1),
            };
            (0..n).map(of).collect::<String>()
        };
        let actions = |n: usize, space: &str| {
            let of = |i: usize| match i {
                0 => "action x0;".to_owned(),
                _ => format!("action x{i} in [{space}\"x{}\"];", i - 1),
            };
            (0..n).map(of).collect::<String>()
        };
        with(&entities(440, "")).unwrap();
        refused(&entities(450, ""), GROUPS);
        with(&actions(440, "")).unwrap();
        refused(&actions(450, ""), GROUPS);
        for (space, other) in [("", ""), ("N::", "N::Action::")] {
            let inside = |n| {
                let all = [entities(n, space), actions(n, other)];
                all.map(|of| format!("namespace N {{ {of} }}"))
            };
            for of in inside(440) {
                with(&of).unwrap_or_else(|e| panic!("{space}: {e:.200}"));
            }
            for of in inside(450) {
                refused(&of, GROUPS);
            }
        }
        // Groups outside every namespace, from inside one.
        for (outside, inside) in [
            (
                entities(400, ""),
                format!(
                    "entity Y in [E399]; entity {} in Y;",
                    list(60, |i| format!("Z{i}"))
                ),
            ),
            (
                actions(400, ""),
                format!(
                    "action y in [\"x399\"]; action {} in y;",
                    list(60, |i| format!("z{i}"))
                ),
            ),
        ] {
            refused(&format!("{outside} namespace N {{ {inside} }}"), GROUPS);
        }
        // Actions of another namespace.
        let across = |n: usize| {
            format!(
                "namespace M {{ {} }} namespace N {{ action {} in [M::Action::\"x439\"]; }}",
                actions(440, "M::Action::"),
                list(n, |i| format!("y{i}"))
            )
        };
        with(&across(5)).unwrap();
        refused(&across(10), GROUPS);
        // An action's name may look like that of one in a namespace. They are two.
        let twins = |n: usize| {
            let of = |i: usize| match i {
                0 => "action \"N::x0\";".to_owned(),
                _ => format!("action \"N::x{i}\" in [\"N::x{}\"];", i - 1),
            };
            let row = (0..n).map(of).collect::<String>();
            let same = list(n, |i| format!("x{i}"));
            format!("{row} namespace N {{ action {same}; }}")
        };
        with(&twins(440)).unwrap();
        refused(&twins(450), GROUPS);
        // Both together, and a group that two ways lead to counts once.
        refused(
            &format!("{}{}", entities(330, ""), actions(330, "")),
            GROUPS,
        );
        let ladder: String = (1..200)
            .map(|i| {
                format!(
                    "entity A{i} in [A{0}, B{0}]; entity B{i} in [A{0}, B{0}];",
                    i - 1
                )
            })
            .collect();
        with(&format!("entity A0, B0; {ladder}")).unwrap();
        // So does one that is named again.
        let again = |n: usize| list(n, |_| "A".to_owned());
        let names = list(900, |i| format!("E{i}"));
        with(&format!("entity A; entity {names} in [{}];", again(100))).unwrap();
    }

    /// The last declaration counts without its `;`, also where the text goes on in a string that
    /// has no end: Cedar has read the attributes by then.
    #[test]
    fn a_declaration_without_its_end_counts() {
        let of = |n: usize| list(n, |i| format!("a{i}: Long"));
        assert_eq!(parts(&format!("entity A; entity B = {{ {} }}", of(9))), 11);
        assert_eq!(
            parts(&format!("entity A; entity B = {{ {} }} \"; ;", of(9))),
            11
        );
        for end in ["", " \""] {
            let e = check_text(&format!("entity A; entity B = {{ {} }}{end}", of(20_000)));
            assert!(e.unwrap_err().contains("a declaration of the schema"));
            let names = list(1_001, |i| format!("E{i}"));
            let e = check_text(&format!("entity A; entity {names}{end}"));
            assert!(e.unwrap_err().contains(ENTITIES));
        }
    }

    /// Cedar keeps the annotations of a declaration and the paths in it once for each of its
    /// names, and the name of a namespace with each name in it.
    #[test]
    fn annotations_and_paths_count_for_each_name() {
        let names = |n: usize| list(n, |i| format!("x{i}"));
        let notes = |n: usize| (0..n).map(|i| format!("@a{i} ")).collect::<String>();
        let of = |n| format!("{}action {};", notes(n), names(900));
        with(&of(100)).unwrap();
        refused(&of(120), PARTS);
        let inside = |n| format!("entity {} = {{ {} r: Long }};", names(900), notes(n));
        with(&inside(90)).unwrap();
        refused(&inside(120), PARTS);
        let path = |n| format!("entity {} = {{ r: {}T }};", names(900), "a::".repeat(n));
        assert_eq!(parts(&path(7)), 900 * (1 + 1 + 7));
        refused(&path(120), PARTS);
        let space = |name: String| format!("@doc(\"x\") namespace {name} {{ type T = Long; }}");
        for (fits, not) in [
            (
                "N".repeat(500) + "::" + &"M".repeat(500),
                "N".repeat(500) + "::" + &"M".repeat(501),
            ),
            ("a::".repeat(19) + "N", "a::".repeat(20) + "N"),
        ] {
            with(&space(fits)).unwrap();
            refused(&space(not), "the name of a namespace");
        }
        // The text of an annotation is no name.
        let long = "x".repeat(1_200);
        with(&format!("@namespace(\"{long}\") entity Q;")).unwrap();
    }

    #[test]
    fn a_schema_with_very_many_actions_is_refused() {
        const ACTIONS: &str = "more than 10000 actions";
        // The generated `invoke` is one.
        let of = |n: usize| format!("@entity action {};", list(n, |i| format!("x{i}")));
        with(&of(9_999)).unwrap();
        refused(&of(10_000), ACTIONS);
        refused(&format!("external {}", &of(10_000)[8..]), ACTIONS);
        // A catalog is refused before the text is made. With bare names, tools of the same name
        // are one action.
        let catalog = |servers: usize, bare: bool| {
            let mut catalog = ToolCatalog::new();
            for i in 0..10_002 {
                catalog.insert(
                    format!("s{}", i % servers),
                    format!("t{}", i / servers),
                    ToolAttrs::new(),
                );
            }
            let count = catalog.action_count(bare);
            assert_eq!(count, catalog.actions(bare).len());
            let builder = PolicyEngineBuilder::new().with_catalog(catalog);
            let builder = builder.with_legacy_bare_actions(bare);
            (count, builder.check_schema().map_err(|e| e.to_string()))
        };
        for bare in [false, true] {
            let (count, e) = catalog(1, bare);
            assert_eq!(count, 10_002);
            assert!(e.unwrap_err().contains(ACTIONS));
        }
        let (count, fits) = catalog(3, true);
        assert_eq!(count, 3_334);
        fits.unwrap();
    }

    /// The shape of a base of one's own is checked in the time of one request, however many
    /// actions it puts in `invoke`, and what is missing is said once.
    #[test]
    fn a_base_with_thousands_of_actions_in_invoke_loads_at_once() {
        let own = |applies: &str| {
            let names = list(5_000, |i| format!("x{i}"));
            format!("action {names} in \"invoke\" appliesTo {{ {applies}, context: {{}} }};")
        };
        with(&own("principal: Agent, resource: Tool")).unwrap();
        let base = DEFAULT_SCHEMA.replace("sensitive: Bool,", "");
        let base = format!("{base}\n{}", own("principal: Agent, resource: Tool"));
        let e = PolicyEngineBuilder::new()
            .with_schema_str(&base)
            .check_schema();
        let e = e.unwrap_err().to_string();
        assert!(e.contains("sensitive") && e.len() < 2_000, "{e:.2000}");
    }

    /// The size is what is wrong with a schema that is also wrong in a way that only Cedar
    /// tells: it is found first.
    #[test]
    fn the_size_is_told_before_cedar_reads_the_schema() {
        let names = list(1_001, |i| format!("E{i}"));
        refused(&format!("entity {names}"), ENTITIES);
        let row = |i: usize| match i {
            0 => "entity E0;".to_owned(),
            _ => format!("entity E{i} in [E{}];", i - 1),
        };
        let rows = (0..450).map(row).collect::<String>();
        refused(&format!("{rows} entity X = {{ a: Nothing }};"), GROUPS);
    }

    #[test]
    fn a_declaration_with_very_many_items_is_refused() {
        const ITEMS: &str = "more than 10000 attributes, values and names in lists";
        // A name has no more attributes than 1,000: the context of an action has none.
        let of = |n: usize| {
            let attributes = list(n, |i| format!("a{i}: Long"));
            format!(
                "action x appliesTo {{ principal: User, resource: Tool, context: {{ {attributes} }} }};"
            )
        };
        with(&of(9_990)).unwrap();
        refused(&of(10_010), ITEMS);
        // What is declared is told by the first word of the declaration, not by a name.
        for start in [
            "entity namespace =",
            "@namespace entity Q =",
            "@namespace(\"x\") entity Q",
            "entity Q in namespace",
            "entity Q in P::namespace",
        ] {
            let attributes = list(10_010, |i| format!("a{i}: Long"));
            refused(&format!("{start} {{ {attributes} }};"), ITEMS);
        }
        // The context of the built-in `invoke` has each input of the catalog.
        let catalog = |inputs: usize, names: usize, of: ArgType| {
            let mut catalog = ToolCatalog::new();
            for i in 0..1_000 {
                let mut attrs = ToolAttrs::new();
                attrs.inputs = (0..inputs)
                    .map(|n| (format!("input_{}", (i * inputs + n) % names), of.clone()))
                    .collect();
                catalog.insert("github", format!("tool_{i}"), attrs);
            }
            let builder = PolicyEngineBuilder::new().with_catalog(catalog);
            builder.check_schema().map_err(|e| e.to_string())
        };
        for of in [ArgType::String, ArgType::Long, ArgType::Bool] {
            catalog(50, 9_900, of).unwrap();
        }
        // A list is two parts.
        catalog(25, 9_900, ArgType::Set(Box::new(ArgType::String))).unwrap();
        let e = catalog(50, 9_900, ArgType::Set(Box::new(ArgType::String))).unwrap_err();
        assert!(e.contains(PARTS), "{e}");
        let e = catalog(10, 10_000, ArgType::String).unwrap_err();
        assert!(e.contains(ITEMS), "{e}");
    }

    /// What does not count, and where a declaration begins and ends.
    #[test]
    fn a_declaration_is_read_as_cedar_reads_it() {
        for (text, count) in [
            ("entity A;", 1),
            (
                "@doc(\"x\") @a entity A, B { @b x: C::D };",
                2 * (1 + 2 + 1 + 1 + 1),
            ),
            ("entity A, B;", 2),
            ("entity A; // x\rentity B; // y\nentity C;", 3),
            (
                "entity A = { x: Set<Long>, y: Set<Set<Long>> };",
                1 + 1 + 1 + 1 + 2,
            ),
            ("entity A = { x: Long, y: Long };", 3),
            ("entity A, B = { x: Long, y: Long };", 6),
            ("entity A, B in C = { x: Long, y: Long };", 6),
            ("entity A, B { \"x,{;\\\"\": Long, y: Long };", 6),
            ("entity A, // , , {{ ;\n B { x: Long };", 4),
            ("@doc(\"a, { b;\") entity A, B { x: Long };", 6),
            (
                "namespace N { entity A, B { x: Long }; } entity C;",
                1 + 4 + 1,
            ),
            (
                "@doc(\"x\") namespace N::M { entity A; entity B; }",
                (1 + 1 + 1) + 1 + 1,
            ),
            // Names that look like something else.
            ("entity namespace, B { x: Long, y: Long };", 6),
            (
                "action a, b appliesTo { principal: [P, Q], resource: [R, S, T] };",
                2 * (6 + 7),
            ),
            (
                "action a, b appliesTo { principal: P, resource: R, context: { p: Long } };",
                2 * 5,
            ),
        ] {
            assert_eq!(parts(text), count, "{text}");
        }
    }
}
