//! How deep a policy and a schema may be nested.
//!
//! Cedar works through a policy level by level. A level is a pair of brackets, a `!`, an `if`, an
//! attribute access, or one more term of a chain of `&&`, `||` or `+`. Every text is read with a
//! bound ([`MAX_NESTING`]), which is counted without recursion before the policies are built, and
//! what recurses runs on a stack that is large enough for that bound ([`on_a_large_stack`]).
//!
//! The types of a schema are read in the same way: a level is a record or a `Set`, and a type
//! that is used by its name has the levels of its declaration ([`MAX_SCHEMA_NESTING`],
//! [`parse_schema`]).

use std::collections::BTreeMap;

use cedar_policy::{PolicySet, Schema, SchemaFragment};
use serde_json::Value;

use crate::schema_size::{self, full, named_type};
use crate::PolicyError;

/// The most levels one policy may have. Policies written by hand have a few. Cedar's evaluator
/// looks at the stack that is left and answers with an error when it is too little: such a call
/// is denied (`policy_error`).
pub const MAX_NESTING: usize = 256;

/// The most levels a type of a schema may have. The built-in schema has 4.
pub const MAX_SCHEMA_NESTING: usize = 64;

/// The most attributes, counted through all its records, of a type that has a name in a schema.
const MAX_NAMED_TYPE_ATTRIBUTES: usize = 1_000;

/// The most times that one `is .. in` may repeat a part of a policy. Cedar reads `x is T in y` as
/// `x is T && x in y`, so what is in `x` is there twice, and four times when `x` has another such
/// test around it.
const MAX_COPIES: u32 = 16;

/// The stack that reads policies: a level takes about 13 KiB in a release build and 50 KiB in a
/// debug build. Memory that is not used is not taken.
const STACK: usize = 32 * 1024 * 1024;

/// Run `f`, which parses or validates policies of at most [`MAX_NESTING`] levels or walks their
/// JSON form, on a stack of its own.
pub(crate) fn on_a_large_stack<T>(f: impl FnOnce() -> T) -> T {
    stacker::grow(STACK, f)
}

/// Why a policy text was not parsed.
#[derive(Debug)]
pub(crate) enum NotParsed {
    /// What Cedar's parser says.
    Cedar(Box<cedar_policy::ParseErrors>),
    /// The byte of the `is` in a test that repeats its left side more than [`MAX_COPIES`]
    /// times.
    Copies { at: usize, line: usize },
}

impl std::fmt::Display for NotParsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cedar(e) => e.fmt(f),
            Self::Copies { line, .. } => write!(
                f,
                "line {line}: an `is .. in` has too many others inside its left side: each one \
                 doubles what is there, and {MAX_COPIES} times is the most"
            ),
        }
    }
}

/// Parse a policy set of at most [`MAX_NESTING`] levels in each policy. To be called on a large
/// stack ([`on_a_large_stack`]).
pub(crate) fn parse(text: &str) -> Result<PolicySet, NotParsed> {
    if let Some(at) = too_many_copies(text) {
        let line = 1 + text[..at].matches('\n').count();
        return Err(NotParsed::Copies { at, line });
    }
    PolicySet::from_str_with_depth_limit(text, MAX_NESTING)
        .map_err(|e| NotParsed::Cedar(Box::new(e)))
}

/// What is between two brackets of a policy text.
struct Inside {
    /// The most copies that a test in it makes of a part of it.
    most: u32,
    /// The same for the brackets in the operand that is read now.
    operand: u32,
    /// After an `is`: where it is, and the copies in its left side.
    is: Option<(usize, u32)>,
}

/// The first `is .. in` that makes more than [`MAX_COPIES`] copies of a part of its left side.
///
/// The parser makes the copies, so this reads the text before it. The left side can hold
/// another such test in brackets only, so it is enough to keep a number for each open bracket.
/// A text that is not a policy may be refused here for another reason than the parser has.
fn too_many_copies(text: &str) -> Option<usize> {
    const NEW: Inside = Inside {
        most: 1,
        operand: 1,
        is: None,
    };
    let bytes = text.as_bytes();
    let mut open = vec![NEW];
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        i += 1;
        let inside = open.last_mut()?;
        match bytes[start] {
            b'/' if bytes.get(i) == Some(&b'/') => {
                i += bytes[i..]
                    .iter()
                    .take_while(|b| !b"\n\r".contains(b))
                    .count();
            }
            b'"' => {
                while bytes.get(i).is_some_and(|b| *b != b'"') {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'(' | b'[' | b'{' => open.push(NEW),
            b')' | b']' | b'}' => {
                if let [.., around, closed] = open.as_mut_slice() {
                    around.most = around.most.max(closed.most);
                    around.operand = around.operand.max(closed.most);
                    open.pop();
                }
            }
            // Here an operand ends.
            b'&' | b'|' | b',' | b';' | b'=' | b'<' | b'>' => {
                (inside.operand, inside.is) = (1, None);
            }
            // Not at a digit: `1is` is a number and a word.
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let word = |b: &&u8| b.is_ascii_alphanumeric() || **b == b'_';
                i += bytes[i..].iter().take_while(word).count();
                match &bytes[start..i] {
                    b"if" | b"then" | b"else" => (inside.operand, inside.is) = (1, None),
                    b"is" => inside.is = Some((start, inside.operand)),
                    b"in" => {
                        if let Some((at, left)) = inside.is.take() {
                            let copies = left.saturating_mul(2);
                            if copies > MAX_COPIES {
                                return Some(at);
                            }
                            inside.most = inside.most.max(copies);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    None
}

/// What to say of a text that did not parse: Cedar's message, and for a policy that is nested
/// too deeply what counts as a level.
pub(crate) fn parse_message(e: &impl std::fmt::Display) -> String {
    let said = e.to_string();
    if said.contains("exceeds the configured limit") {
        format!(
            "a policy is nested too deeply: {said} (brackets, `!`, `if` and attribute accesses \
             count, and each term of a chain of `&&`, `||` or `+`; compare with many values by \
             `[..].contains(x)`)"
        )
    } else {
        said
    }
}

/// As [`parse`], for a load.
pub(crate) fn parse_for_load(text: &str) -> Result<PolicySet, PolicyError> {
    parse(text).map_err(|e| PolicyError::Parse(load_message(&e)))
}

/// As [`parse_message`], for a text that is not put in force.
pub(crate) fn load_message(e: &impl std::fmt::Display) -> String {
    let said = parse_message(e);
    if said.contains("nested too deeply") {
        format!("{said}; `attenuo policy lint` shows the line")
    } else {
        said
    }
}

/// Parse a schema in Cedar's schema syntax, with at most [`MAX_SCHEMA_NESTING`] levels in each
/// type and of a bounded size ([`crate::schema_size`]). What is refused is refused before Cedar
/// builds the types. The value is the schema in Cedar's JSON form.
pub(crate) fn parse_schema(text: &str) -> Result<(Schema, Value), String> {
    // A type may stand in the brackets of a namespace and of `appliesTo`, and an annotation has
    // its own. The levels of the types themselves are counted below.
    if text_levels(text) > MAX_SCHEMA_NESTING + 3 {
        return Err(schema_too_deep("a type"));
    }
    schema_size::check_text(text)?;
    on_a_large_stack(|| {
        // The fragment keeps the names of types as names: nothing in it is deeper than the text.
        let (fragment, _warnings) =
            SchemaFragment::from_cedarschema_str(text).map_err(|e| e.to_string())?;
        let json = fragment.clone().to_json_value();
        let json = json.map_err(|e| e.to_string())?;
        check_type_levels(&json)?;
        schema_size::check_groups(&json)?;
        let schema = Schema::from_schema_fragments([fragment]).map_err(|e| e.to_string())?;
        Ok((schema, json))
    })
}

fn schema_too_deep(what: &str) -> String {
    format!(
        "{what} of the schema is nested more than {MAX_SCHEMA_NESTING} levels deep (records and \
         `Set<..>` count, and a named type has the levels of its declaration)"
    )
}

/// The most brackets inside each other in a schema text, outside strings and comments.
fn text_levels(text: &str) -> usize {
    let (mut open, mut most) = (0usize, 0usize);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => {
                while chars.next().is_some_and(|c| c != '\n' && c != '\r') {}
            }
            '"' => {
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => drop(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '{' | '<' | '[' | '(' => {
                open += 1;
                most = most.max(open);
            }
            '}' | '>' | ']' | ')' => open = open.saturating_sub(1),
            _ => {}
        }
    }
    most
}

/// What the levels of one declaration are: its own, and the types it names, each with the level
/// it is named at. `attributes` is the number of all attributes of its records.
#[derive(Default)]
struct Declared {
    levels: usize,
    attributes: usize,
    names: Vec<(usize, String)>,
}

impl Declared {
    /// Read `of`, a type in the JSON form of a schema that is inside `level` others.
    fn read(&mut self, of: &Value, level: usize) {
        let Some(kind) = of.get("type").and_then(Value::as_str) else {
            return;
        };
        if kind == "Record" || kind == "Set" {
            let level = level + 1;
            self.levels = self.levels.max(level);
            let attributes = of.get("attributes").and_then(Value::as_object);
            self.attributes += attributes.map_or(0, serde_json::Map::len);
            let attributes = attributes.into_iter().flat_map(|of| of.values());
            for inner in attributes.chain(of.get("element")) {
                self.read(inner, level);
            }
        } else {
            let name = of.get("name").and_then(Value::as_str).unwrap_or(kind);
            self.names.push((level, name.to_string()));
        }
    }
}

/// Refuse a schema, in its JSON form, with a type of more than [`MAX_SCHEMA_NESTING`] levels
/// once each name stands for its declaration. Without recursion over the names.
fn check_type_levels(schema: &Value) -> Result<(), String> {
    let empty = serde_json::Map::new();
    let mut types: BTreeMap<String, Declared> = BTreeMap::new();
    // What uses types and has no name of its own here: entity types and actions.
    let mut users: Vec<(&str, Declared)> = Vec::new();
    let namespaces = schema.as_object().unwrap_or(&empty);
    for (space, of) in namespaces {
        let part = |part: &str| of.get(part).and_then(Value::as_object).unwrap_or(&empty);
        for (name, v) in part("commonTypes") {
            let mut declared = Declared::default();
            declared.read(v, 0);
            if declared.attributes > MAX_NAMED_TYPE_ATTRIBUTES {
                return Err(format!(
                    "type `{name}` of the schema has more than {MAX_NAMED_TYPE_ATTRIBUTES} attributes"
                ));
            }
            types.insert(full(space, name), declared);
        }
        let mut declared = Declared::default();
        for v in part("entityTypes").values() {
            for of in [v.get("shape"), v.get("tags")].into_iter().flatten() {
                declared.read(of, 0);
            }
        }
        for v in part("actions").values() {
            if let Some(of) = v.pointer("/appliesTo/context") {
                declared.read(of, 0);
            }
        }
        users.push((space, declared));
    }
    let names = |space: &str, of: &Declared| -> Vec<(usize, String)> {
        let found = |(at, name): &(usize, String)| {
            named_type(&types, space, name).map(|n| (*at, n.clone()))
        };
        of.names.iter().filter_map(found).collect()
    };
    let mut waits: BTreeMap<&str, usize> = BTreeMap::new();
    let mut used_by: BTreeMap<String, Vec<(usize, &str)>> = BTreeMap::new();
    let mut levels: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, declared) in &types {
        let space = name.rsplit_once("::").map_or("", |(space, _)| space);
        let uses = names(space, declared);
        waits.insert(name, uses.len());
        levels.insert(name, declared.levels);
        for (at, used) in uses {
            used_by.entry(used).or_default().push((at, name));
        }
    }
    let mut ready: Vec<&str> = waits
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(name, _)| *name)
        .collect();
    while let Some(name) = ready.pop() {
        let of = levels[name];
        if of > MAX_SCHEMA_NESTING {
            return Err(schema_too_deep(&format!("type `{name}`")));
        }
        for (at, user) in used_by.get(name).into_iter().flatten() {
            let level = levels.entry(user).or_default();
            *level = (*level).max(at + of);
            let left = waits.entry(user).or_default();
            *left -= 1;
            if *left == 0 {
                ready.push(user);
            }
        }
    }
    if let Some((name, _)) = waits.iter().find(|(_, left)| **left > 0) {
        return Err(format!(
            "type `{name}` of the schema is declared by itself, or uses a type that is"
        ));
    }
    for (space, declared) in &users {
        let named = names(space, declared).into_iter();
        let deepest = named.map(|(at, name)| at + levels[name.as_str()]).max();
        if declared.levels.max(deepest.unwrap_or(0)) > MAX_SCHEMA_NESTING {
            return Err(schema_too_deep("a type"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use attenuo_core::{
        AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
        ToolCall,
    };

    use super::*;
    use crate::{Guard, PolicyEngine, PolicyEngineBuilder, ToolAttrs, ToolCatalog};

    /// Policy conditions of `n` levels, by each way to nest.
    fn nested(n: usize) -> Vec<(&'static str, String)> {
        let wrap = |open: &str, inner: &str, close: &str| {
            format!("{}{inner}{}", open.repeat(n), close.repeat(n))
        };
        vec![
            ("brackets", wrap("(", "true", ")")),
            ("not", wrap("!(", "true", ")")),
            ("if", wrap("if true then ", "true", " else false")),
            ("sets", format!("{} == [1]", wrap("[", "1", "]"))),
            ("records", format!("{} == {{}}", wrap("{a: ", "1", "}"))),
            ("and", format!("true{}", " && true".repeat(n))),
            ("or", format!("false{}", " || false".repeat(n))),
            ("sum", format!("1{} == 1", " + 1".repeat(n))),
            ("access", format!("context{} == 1", ".a".repeat(n))),
            ("index", format!("context{} == 1", "[\"a\"]".repeat(n))),
            (
                "arguments",
                format!("[1]{} == 1", ".contains([1]".repeat(n) + &")".repeat(n)),
            ),
        ]
    }

    fn forbid(condition: &str) -> String {
        format!("forbid(principal, action, resource) when {{ {condition} }};")
    }

    fn load(text: &str) -> Result<PolicyEngine, PolicyError> {
        PolicyEngineBuilder::new()
            .with_catalog(ToolCatalog::new().with("gh", "read", ToolAttrs::new()))
            .with_policies_str(text)
            .build()
    }

    /// Each way that takes a policy text refuses one that is too deep, on the stack of a
    /// server's thread and also when it is much too deep. The process goes on.
    #[test]
    fn a_policy_that_is_nested_too_deeply_is_refused_wherever_policies_are_read() {
        let engine = load("").unwrap();
        for n in [MAX_NESTING + 1, 5_000] {
            for (what, condition) in nested(n) {
                let text = forbid(&condition);
                let what = format!("{what}, {n}");
                let refused = |e: String| {
                    assert!(
                        e.contains("nested too deeply") && e.contains("limit of 256"),
                        "{what}: {e:.300}"
                    );
                };
                for e in [
                    load(&text).map(|_| ()).unwrap_err(),
                    Guard::parse(&text).map(|_| ()).unwrap_err(),
                ] {
                    let e = e.to_string();
                    assert!(
                        e.ends_with("`attenuo policy lint` shows the line"),
                        "{e:.300}"
                    );
                }
                refused(load(&text).map(|_| ()).unwrap_err().to_string());
                refused(
                    engine
                        .with_policies_reloaded(&text)
                        .map(|_| ())
                        .unwrap_err()
                        .to_string(),
                );
                refused(Guard::parse(&text).map(|_| ()).unwrap_err().to_string());
                refused(
                    crate::testing::policy_refs(&text, None)
                        .unwrap_err()
                        .to_string(),
                );
                let report = crate::lint(&text, engine.schema_text());
                assert_eq!(report.issues.len(), 1, "{what}");
                assert_eq!(report.issues[0].stage, "parse", "{what}");
                refused(report.issues[0].message.clone());
            }
        }
    }

    /// `x is T in y` repeats `x`. Four inside each other are taken and five are not, by each way
    /// that takes a policy text, before Cedar reads it. Beside each other any number is taken.
    #[test]
    fn an_is_in_may_repeat_a_part_sixteen_times() {
        let nested = |n: usize, open: &str, close: &str| {
            let is = " is Agent in User::\"a\"";
            let mut test = format!("principal{is}");
            for _ in 1..n {
                test = format!("{open}{test}{close}{is}");
            }
            forbid(&test)
        };
        let one = "principal is Agent in User::\"a\"";
        let branch = ("(if ", " then principal else principal)");
        let other = (
            "(if true then principal else if (",
            ") then principal else principal)",
        );
        let comment = (
            "( // ) is\n if \"\\\"(\" == \"\" || ",
            " then principal else principal)",
        );
        // A number ends where a letter comes.
        let number = ("(if ", " then 1 else 1)");
        let numbers = |n: usize| nested(n, number.0, number.1).replace(") is", ")*1is");
        assert!(numbers(2).contains("1is Agent in"));
        for n in [5, 30, 2_000] {
            let e = parse(&numbers(n)).unwrap_err().to_string();
            assert!(e.contains("16 times is the most"), "{n}: {e:.300}");
        }
        // What is in the test and in a branch before is not in the left side of the last one.
        let four = nested(4, branch.0, branch.1);
        let four = four
            .split_once("{ ")
            .unwrap()
            .1
            .rsplit_once(" }")
            .unwrap()
            .0;
        load(&forbid(&format!("if ({four}) then ({four}) else {one}"))).unwrap();
        load(&forbid(&format!("if true then ({four}) else {one}"))).unwrap();
        load(&forbid(&format!("({four}) && {one}"))).unwrap();
        for (open, close) in [branch, other, comment] {
            load(&nested(4, open, close)).unwrap();
            for n in [5, 30, 2_000] {
                let text = nested(n, open, close);
                let engine = load("").unwrap();
                let report = crate::lint(&text, engine.schema_text());
                assert_eq!((report.issues.len(), report.issues[0].stage), (1, "parse"));
                assert!(report.issues[0].line.is_some());
                for e in [
                    load(&text).map(|_| ()).unwrap_err().to_string(),
                    engine
                        .with_policies_reloaded(&text)
                        .map(|_| ())
                        .unwrap_err()
                        .to_string(),
                    Guard::parse(&text).map(|_| ()).unwrap_err().to_string(),
                    crate::testing::policy_refs(&text, None)
                        .unwrap_err()
                        .to_string(),
                    report.issues[0].message.clone(),
                ] {
                    assert!(e.contains("16 times is the most"), "{n}: {e:.300}");
                }
            }
        }
        let at = |text: &str| parse(text).err().map(|e| e.to_string());
        let second = format!("{}\n{}", forbid("true"), nested(5, branch.0, branch.1));
        assert!(at(&second).unwrap().starts_with("line 2: "));
        // Beside each other, in any brackets.
        for join in [" || ", " && ", ") || (", " == ", ", "] {
            let many = vec![one; 60].join(join);
            let text = forbid(&format!("[({many})] == []"));
            assert_eq!(too_many_copies(&text), None, "{join}");
        }
        let left = format!(
            "{}{one}{}",
            "(".repeat(60),
            format!(" || {one})").repeat(60)
        );
        load(&forbid(&left)).unwrap();
        let chain = format!("if {one} then true else ").repeat(60) + one;
        load(&forbid(&chain)).unwrap();
        // To the right, in a test with `is` alone and in text nothing is repeated.
        let right = format!(
            "{}principal{}",
            "principal is Agent in (".repeat(60),
            ")".repeat(60)
        );
        assert_eq!(too_many_copies(&right), None);
        let alone = forbid(&format!(
            "{}principal{} == principal",
            "(if ".repeat(60),
            " is Agent then principal else principal)".repeat(60)
        ));
        load(&alone).unwrap();
        for text in [
            "",
            "\"",
            "\"\\",
            "//",
            "/",
            "(",
            ")]}",
            "is in is in",
            "\u{e4} is",
        ] {
            assert_eq!(too_many_copies(text), None, "{text}");
        }
    }

    fn chain() -> DelegationChain {
        DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: NOW,
                attributes: Default::default(),
            },
            AgentId::new("root"),
            CapabilitySet::from_iter([Capability::new("gh", "*")]),
            NOW,
            time::Duration::hours(1),
            LeaseId::new("l0"),
        )
        .unwrap()
    }

    const NOW: time::OffsetDateTime = time::macros::datetime!(2026-12-24 10:00 UTC);

    /// A policy as deep as the bound allows loads and is dropped on the stack of a server's
    /// thread, and is evaluated or denies the call: a `forbid` that is true denies, and a
    /// `permit` that Cedar cannot evaluate on the stack that is left allows nothing.
    #[test]
    fn a_policy_at_the_bound_loads_and_is_decided() {
        let call = ToolCall::new("gh", "read", serde_json::json!({}));
        // The levels besides those of the condition, and how many each step takes.
        for (what, steps) in [
            ("brackets", 253),
            ("not", 126),
            ("if", 253),
            ("and", 253),
            ("or", 253),
            ("sum", 252),
        ] {
            let condition = |n: usize| nested(n).into_iter().find(|c| c.0 == what).unwrap().1;
            let deeper = load(&forbid(&condition(steps + 1)));
            assert!(deeper.is_err(), "{what}: {steps} is not the most");
            let on = match what {
                "or" => condition(steps).replacen("false", "true", 1),
                _ => condition(steps),
            };
            let permit = "permit(principal, action, resource);\n";
            let engine = load(&format!("{permit}{}", forbid(&on))).unwrap();
            let outcome = engine.authorize(&chain(), &call, NOW);
            assert_eq!(outcome.decision, Decision::Deny, "{what}: {outcome:?}");
            // Read each on its own, on this stack.
            let text = forbid(&on);
            assert_eq!(Guard::parse(&text).unwrap().len(), 1, "{what}");
            assert_eq!(crate::testing::policy_refs(&text, None).unwrap().len(), 1);
            let report = crate::lint(&text, engine.schema_text());
            assert!(!report.has_errors(), "{what}: {:?}", report.issues);
            let set = on_a_large_stack(|| parse(&text).map_err(|e| e.to_string())).unwrap();
            assert!(!crate::policies_read_usage(&set), "{what}");
            assert!(crate::policies_read_user_window(&set).is_empty(), "{what}");
            let engine = load(&forbid(&on).replacen("forbid", "permit", 1)).unwrap();
            let outcome = engine.authorize(&chain(), &call, NOW);
            assert!(
                outcome.decision == Decision::Allow || outcome.reason == "policy_error",
                "{what}: {outcome:?}"
            );
        }
    }

    /// The arguments of a call come from outside and are nested as deep as a JSON body may be
    /// (127 levels): they are decided on the stack of a server's thread.
    #[test]
    fn arguments_as_deep_as_json_allows_are_decided() {
        let engine = load("permit(principal, action, resource);").unwrap();
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let text = format!("{{\"x\":{}1{}}}", open.repeat(126), close.repeat(126));
            let arguments = serde_json::from_str(&text).unwrap();
            let outcome = engine.authorize(&chain(), &ToolCall::new("gh", "read", arguments), NOW);
            assert_eq!(outcome.decision, Decision::Allow, "{open}: {outcome:?}");
        }
        let deeper = format!("{{\"x\":{}1{}}}", "[".repeat(127), "]".repeat(127));
        assert!(serde_json::from_str::<serde_json::Value>(&deeper).is_err());
    }

    /// The built-in schema with `more` added.
    fn with_types(more: &str) -> Result<(), String> {
        let base = format!("{}\n{more}", crate::DEFAULT_SCHEMA);
        let built = PolicyEngineBuilder::new().with_schema_str(&base);
        let checked = built.check_schema().map_err(|e| e.to_string());
        let loaded = built.build().map(|_| ()).map_err(|e| e.to_string());
        assert_eq!(checked, loaded);
        checked
    }

    /// `n` types, each a record that names the one before.
    fn named(n: usize) -> String {
        (1..n).fold("type T1 = { a: Long };\n".to_string(), |s, i| {
            s + &format!("type T{} = {{ a: T{i} }};\n", i + 1)
        })
    }

    /// Types may have as many levels as the bound, by brackets, by names and by both; one more
    /// is refused, and so is much more, on the stack of a server's thread.
    #[test]
    fn a_schema_that_is_nested_too_deeply_is_refused() {
        let max = MAX_SCHEMA_NESTING;
        let sets = |n: usize, of: &str| format!("{}{of}{}", "Set<".repeat(n), ">".repeat(n));
        let records = |n: usize| format!("{}Long{}", "{ a: ".repeat(n), " }".repeat(n));
        let space = |n: usize| {
            let types = named(n);
            format!("namespace N {{ {types} entity E = {{ x: T{n} }}; }}")
        };
        type Make<'a> = Box<dyn Fn(usize) -> String + 'a>;
        let shapes: Vec<(&str, Make)> = vec![
            (
                "sets",
                Box::new(|n| format!("type A = {};", sets(n, "Long"))),
            ),
            ("records", Box::new(|n| format!("type A = {};", records(n)))),
            (
                "entity",
                Box::new(|n| format!("entity E = {};", records(n))),
            ),
            ("names", Box::new(named)),
            (
                "a set of a name",
                Box::new(|n| named(n - 1) + &format!("type A = Set<T{}>;", n - 1)),
            ),
            (
                "entity of a name",
                Box::new(|n| named(n - 1) + &format!("entity E = {{ x: T{} }};", n - 1)),
            ),
            (
                "tags of a name",
                Box::new(|n| named(n - 1) + &format!("entity E tags Set<T{}>;", n - 1)),
            ),
            (
                "context of a name",
                Box::new(|n| {
                    let last = n - 1;
                    named(last)
                        + &format!(
                            "action \"more\" appliesTo {{ principal: Agent, resource: Tool, \
                     context: {{ x: T{last} }} }};"
                        )
                }),
            ),
            ("in a namespace", Box::new(|n| space(n - 1))),
            (
                "in a namespace, of one without",
                Box::new(|n| {
                    let last = n - 1;
                    named(last) + &format!("namespace N {{ type A = {{ a: T{last} }}; }}")
                }),
            ),
            (
                "of another namespace",
                Box::new(|n| space(n - 2) + &format!("type A = {{ a: Set<N::T{}> }};", n - 2)),
            ),
        ];
        for (what, make) in &shapes {
            with_types(&make(max)).unwrap_or_else(|e| panic!("{what}: {e}"));
            for n in [max + 1, 5_000] {
                let e = with_types(&make(n)).expect_err(what);
                assert!(
                    e.contains("nested more than 64 levels"),
                    "{what}, {n}: {e:.300}"
                );
                let report = crate::lint("", &make(n));
                assert_eq!(report.issues[0].stage, "schema", "{what}, {n}");
                assert!(report.issues[0]
                    .message
                    .contains("nested more than 64 levels"));
            }
        }
    }

    /// Brackets are counted before Cedar reads the text, so their number does not matter.
    #[test]
    fn a_schema_with_very_many_brackets_is_refused() {
        for (open, close) in [("Set<", ">"), ("{ a: ", " }")] {
            let n = 100_000;
            let text = format!("type A = {}Long{};", open.repeat(n), close.repeat(n));
            let e = with_types(&text).unwrap_err();
            assert!(e.contains("nested more than 64 levels"), "{open}: {e:.300}");
        }
    }

    /// A type that is declared by itself is refused, also behind a long row of names.
    #[test]
    fn a_type_that_is_declared_by_itself_is_refused() {
        for n in [1, 2, 5_000] {
            let types = named(n).replacen("a: Long", &format!("a: T{n}"), 1);
            let e = with_types(&types).unwrap_err();
            assert!(e.contains("declared by itself"), "{n}: {e:.300}");
        }
    }

    /// The brackets of a namespace, of `appliesTo` and of an annotation are not levels of a type.
    #[test]
    fn brackets_around_a_type_are_not_its_levels() {
        let of = |n: usize| {
            let records = format!(
                "{}{{ @doc(\"x\") a: Long }}{}",
                "{ a: ".repeat(n - 1),
                " }".repeat(n - 1)
            );
            format!(
                "namespace N {{ entity P; entity R; action \"a\" appliesTo \
                 {{ principal: P, resource: R, context: {records} }}; type A = {records}; }}"
            )
        };
        with_types(&of(MAX_SCHEMA_NESTING)).unwrap();
        let e = with_types(&of(MAX_SCHEMA_NESTING + 1)).unwrap_err();
        assert!(e.contains("nested more than 64 levels"), "{e:.300}");
    }

    /// A name with a namespace is the type of just that name, as it is for Cedar.
    #[test]
    fn a_name_with_a_namespace_is_taken_as_it_is_written() {
        let chain = |n: usize| {
            let (mut long, mut short) = (String::new(), String::new());
            for i in 2..=n {
                long += &format!("type T{i} = {{ a: N::T{} }};\n", i - 1);
                short += &format!("type T{i} = Long;\n");
            }
            format!(
                "namespace N {{ type T1 = {{ a: Long }};\n{long} }}\n\
                 namespace N::N {{ type T1 = Long;\n{short} }}"
            )
        };
        with_types(&chain(MAX_SCHEMA_NESTING)).unwrap();
        for n in [MAX_SCHEMA_NESTING + 1, 5_000] {
            let e = with_types(&chain(n)).unwrap_err();
            assert!(
                e.contains("type `N::T") && e.contains("nested more"),
                "{e:.300}"
            );
        }
        // Not a circle: `A::B` in `N` is not `N::A::B`.
        with_types(
            "namespace A { type B = Long; }
             namespace N::A { type B = { x: N::X }; }
             namespace N { type X = { a: A::B }; }",
        )
        .unwrap();
    }

    /// A type with a name has a bounded number of attributes; an entity type has not.
    #[test]
    fn a_type_with_very_many_attributes_is_refused() {
        let most = MAX_NAMED_TYPE_ATTRIBUTES;
        let of = |n: usize, ty: &str| {
            let all: Vec<String> = (0..n).map(|i| format!("a{i}: {ty}")).collect();
            format!("{{ {} }}", all.join(", "))
        };
        let refused = |types: String| {
            let e = with_types(&types).unwrap_err();
            assert!(
                e.contains("type `A` of the schema has more than 1000 attributes"),
                "{e:.300}"
            );
        };
        // An attribute counts whatever its type is, also one that names no type.
        for ty in ["Long", "{}", "Set<{}>"] {
            with_types(&format!("type A = {};", of(most, ty))).unwrap();
            with_types(&format!("entity E = {};", of(most + 1, ty))).unwrap();
            refused(format!("type A = {};", of(most + 1, ty)));
        }
        // Those of the records inside count too: `inner` and 500 in each.
        let inner = of(500, "{}");
        let nested = |n: usize| format!("type A = {{ inner: {inner}, {}", &of(n, "{}")[1..]);
        with_types(&format!("{};", nested(499))).unwrap();
        refused(format!("{};", nested(500)));
    }

    /// Brackets in a string or a comment are not levels, and what follows them is read.
    #[test]
    fn brackets_in_strings_and_comments_of_a_schema_are_not_levels() {
        let many = "{".repeat(100);
        let text = format!(
            "// {many}\n@doc(\"\\\"{many}\") type A = {{ a: Set<Long> }}; type B = {{ b: Long }}; // {many}"
        );
        assert_eq!(text_levels(&text), 2);
        with_types(&text).unwrap();
        // A comment ends at either end of a line.
        for end in ["\n", "\r"] {
            let text = format!(
                "// x{end}type A = {}Long{};",
                "Set<".repeat(9),
                ">".repeat(9)
            );
            assert_eq!(text_levels(&text), 9, "{end:?}");
        }
        assert_eq!(text_levels("a / b { \"x\" { [ ( <"), 5);
    }

    /// A user attribute's type is bounded in its own text.
    #[test]
    fn a_type_of_a_user_attribute_is_bounded() {
        let ty = |n: usize| format!("{}long{}", "set<".repeat(n), ">".repeat(n));
        // The most that is taken is what a schema takes, in the records the attribute is in.
        let most = crate::catalog::MAX_SETS;
        let schema = |n: usize| {
            let set = |inner, _| crate::ArgType::Set(Box::new(inner));
            let ty = (0..n).fold(crate::ArgType::Long, set);
            PolicyEngineBuilder::new().with_user_attr("x", ty).build()
        };
        ty(most).parse::<crate::ArgType>().unwrap();
        schema(most).unwrap();
        let e = schema(most + 1).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains("nested more than 64 levels"), "{e:.300}");
        for n in [most + 1, 100_000] {
            let e = ty(n).parse::<crate::ArgType>().unwrap_err();
            assert_eq!(e, "a type has more than 61 levels of set<...>", "{n}");
        }
    }

    /// The platform guard is validated on a large stack too: a type error under as many levels
    /// as the bound allows is found.
    #[test]
    fn a_type_error_deep_in_the_guard_is_found() {
        let guard = |end: &str| {
            let not = "!(".repeat(125);
            Guard::parse(&forbid(&format!("{not}{end}{}", ")".repeat(125)))).unwrap()
        };
        let build = |guard: Guard| {
            PolicyEngineBuilder::new()
                .build()
                .unwrap()
                .with_guard(Some(std::sync::Arc::new(guard)))
        };
        assert!(build(guard("true")).is_ok());
        let e = build(guard("1")).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains("platform guard does not validate"), "{e:.300}");
    }
}
