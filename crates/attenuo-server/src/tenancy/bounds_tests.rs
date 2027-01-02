//! Tests of the bounds of a tenant file's lists: each list at its bound and one over it.

use super::*;

/// `n` times what `entry` makes, each with its number.
fn many(n: usize, entry: impl Fn(usize) -> String) -> String {
    (0..n).map(entry).collect()
}

fn checked(toml: &str) -> Result<(), String> {
    check(&toml.parse().unwrap())
}

/// Each list with the numbers the reference gives, and how a refusal names it. Written out, not
/// taken from the constants, so that a changed bound shows here and in the reference.
#[test]
fn each_list_takes_as_many_entries_as_its_bound_and_no_more() {
    type Make = fn(usize) -> String;
    let array =
        |name: &'static str| move |n: usize| many(n, |i| format!("[[{name}]]\nname = \"e{i}\"\n"));
    let arrays: [(&str, usize); 13] = [
        ("agents", 10_000),
        ("peps", 10_000),
        ("root_grants", 10_000),
        ("idps", 32),
        ("actor_trust", 128),
        ("upstreams", 1_024),
        ("ext_authz", 1_024),
        ("token_brokers", 32),
        ("connect.sign_in", 32),
        ("upstream_providers", 32),
        ("operators", 32),
        ("console_roles", 32),
        ("audit.export", 16),
    ];
    for (name, most) in arrays {
        checked(&array(name)(most)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let shown = match name {
            "audit.export" => "[audit] export".to_owned(),
            "connect.sign_in" => "[connect] sign_in".to_owned(),
            name => format!("[[{name}]]"),
        };
        assert_eq!(
            checked(&array(name)(most + 1)).unwrap_err(),
            format!(
                "{shown} has {} entries; at most {most} are allowed",
                most + 1
            )
        );
    }

    let inside: [(&str, usize, Make); 9] = [
        ("[[idps]] entry 1 client_ids", 10_000, |n| {
            let ids = many(n, |i| format!("a{i} = \"x\"\n"));
            format!("[[idps]]\n[[idps]]\n[idps.client_ids]\n{ids}")
        }),
        ("[policy] catalog", 10_000, |n| {
            many(n, |i| format!("[policy.catalog.s{i}]\n"))
        }),
        ("[policy] catalog github", 10_000, |n| {
            many(n, |i| format!("[policy.catalog.github.t{i}]\n"))
        }),
        ("[policy] catalog github read inputs", 1_024, |n| {
            let inputs = many(n, |i| format!("i{i} = \"long\"\n"));
            format!("[policy.catalog.github.read.inputs]\n{inputs}")
        }),
        ("[[agents]] entry 0 tls_client_cert_sha256", 1_024, |n| {
            let pins = many(n, |i| format!("\"{i}\","));
            format!("[[agents]]\ntls_client_cert_sha256 = [{pins}]")
        }),
        ("[[root_grants]] entry 2 capabilities", 1_024, |n| {
            let caps = many(n, |i| format!("\"s:t{i}\","));
            format!("[[root_grants]]\n[[root_grants]]\n[[root_grants]]\ncapabilities = [{caps}]")
        }),
        ("[[idps]] entry 0 id_jag_ceiling resources r", 1_024, |n| {
            let servers = many(n, |i| format!("\"s{i}\","));
            format!("[[idps]]\n[idps.id_jag_ceiling.resources]\nr = [{servers}]")
        }),
        ("[[root_grants]] entry 0 attributes a entry 1", 1_024, |n| {
            let list = many(n, |i| format!("{i},"));
            format!("[[root_grants]]\n[root_grants.attributes]\na = [[1], [{list}]]")
        }),
        ("[[root_grants]] entry 0 attributes a entry 1", 1_024, |n| {
            let keys = many(n, |i| format!("k{i} = 1,"));
            let keys = keys.trim_end_matches(',');
            format!("[[root_grants]]\n[root_grants.attributes]\na = [1, {{ {keys} }}]")
        }),
    ];
    for (name, most, make) in inside {
        checked(&make(most)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            checked(&make(most + 1)).unwrap_err(),
            format!(
                "{name} has {} entries; at most {most} are allowed",
                most + 1
            )
        );
    }
}

/// A key may be the tenant's own word: a refusal shows at most 64 characters of it, escaped.
#[test]
fn a_refusal_shows_a_long_key_cut_and_escaped() {
    let key = format!("a\\n{}", "b".repeat(5_000));
    let inputs = many(1_025, |i| format!("i{i} = \"long\"\n"));
    let why = checked(&format!("[policy.catalog.\"{key}\".read.inputs]\n{inputs}")).unwrap_err();
    let shown = format!("a\\n{}", "b".repeat(62));
    assert_eq!(
        why,
        format!("[policy] catalog {shown} read inputs has 1025 entries; at most 1024 are allowed")
    );
}

/// A reason within the limit is not touched. A longer one keeps its start and its end, has at
/// most the limit of its own text, escapes counted as its JSON text has them, and shows nothing
/// of the directory's path.
#[test]
fn a_long_reason_keeps_its_start_and_its_end() {
    let dir = std::path::Path::new("/srv/tenants");
    let same = |reason: &str| assert_eq!(short(reason.to_owned(), dir), reason);
    same("");
    same(&"x".repeat(1_024));
    same(&"\u{20ac}".repeat(1_024));
    same(&"\"".repeat(512));
    same("`/srv/tenants/acme/a` is not a regular file");

    let why = short(format!("key `{}` is refused", "a".repeat(5_000)), dir);
    let want = format!(
        "key `{} (3993 characters left out) {}` is refused",
        "a".repeat(763),
        "a".repeat(244)
    );
    assert_eq!(why, want);

    for filler in [
        "x", "\u{20ac}", "\"", "\\", "\n", "\u{1}", "\u{8}", "\u{c}", "\u{7f}",
    ] {
        for n in [1_025, 3_000, 100_000] {
            let why = short(format!("start {} end", filler.repeat(n)), dir);
            assert!(why.starts_with("start ") && why.ends_with(" end"), "{why}");
            let json = serde_json::to_string(&why).unwrap();
            let left_out = why.split_once(" (").unwrap().1.split_once(") ").unwrap().0;
            let told = left_out.len() + " () ".len();
            let of_it = json.chars().count() - 2 - told;
            assert!((1_013..=1_024).contains(&of_it), "{filler:?}: {of_it}");
            let kept = why.chars().count() - told;
            let all = "start  end".len() + n;
            assert_eq!(left_out, format!("{} characters left out", all - kept));
        }
    }

    // The directory at the cut: replaced before it.
    for at in 740..780 {
        let why = short(
            format!("{}/srv/tenants/acme/{}", "x".repeat(at), "y".repeat(2_000)),
            dir,
        );
        assert!(!why.contains("/srv"), "{why}");
    }
    // A text that is short enough once the directory is replaced.
    let many = "/srv/tenants/a ".repeat(70);
    assert_eq!(
        short(many.clone(), dir),
        many.replace("/srv/tenants", "<tenants>")
    );
}

/// A file may have 200,000 parts and no more, counted in its text and once more when it is
/// parsed, with one message.
#[test]
fn a_file_has_as_many_parts_as_allowed_and_no_more() {
    // 195 lists of 1,024 entries, and what is missing: each key and each entry is a part.
    let text = |last: usize| {
        let list = |n| many(n, |_| "1,".to_owned());
        let lists = many(195, |i| format!("a{i} = [{}]\n", list(1_023)));
        format!("[zz]\n{lists}b = [{}]\n", list(last))
    };
    // In the text the brackets of a list stand for its last entry, here the comma does.
    let (a, rest) = (195 * 1_025 + 1, 200_000 - (195 * 1_025 + 1) - 2);
    assert_eq!(parts_in(&text(rest)), a + 2 + rest);
    count(&text(rest)).unwrap();
    let why = "tenant.toml has 200001 parts (each key, entry of a list and table is one); at \
               most 200000 are allowed";
    assert_eq!(count(&text(rest + 1)).unwrap_err(), why);

    // The parsed values: the same file has fewer, and more entries take it over.
    checked(&text(rest + 1)).unwrap();
    let parsed = |n| {
        let list = many(1_000, |_| "1,".to_owned());
        let lists = many(199, |i| format!("a{i} = [{list}]\n"));
        format!("[zz]\n{lists}b = [{}]\n", many(n, |_| "1,".to_owned()))
    };
    let rest = 200_000 - 199 * 1_001 - 2;
    checked(&parsed(rest)).unwrap();
    assert_eq!(checked(&parsed(rest + 1)).unwrap_err(), why);
}

/// The signs that are a part each, also an inline table's, and none in a string or a comment.
#[test]
fn a_part_is_a_sign_outside_strings_and_comments() {
    for (text, parts) in [
        ("", 0),
        ("a = 1", 1),
        ("a.b = 1.5", 3),
        ("a = {}", 2),
        ("a = [{}, {}]", 5),
        ("[a]\n[[b.c]]", 4),
        ("a = '=,.[{' # =,.[{", 1),
        ("\"=,.[{\" = \"\"\"\n=,.[{\"\"\"", 1),
    ] {
        assert_eq!(parts_in(text), parts, "{text}");
    }
}

/// Texts of every form TOML has, made with a fixed seed: what is counted in the text is never
/// less than what the parsed file holds, and each text is one the parser takes.
#[test]
fn the_text_never_has_fewer_parts_than_the_parsed_file() {
    struct Dice(u64);
    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % n as u64).unwrap()
        }
        fn of(&mut self, from: &[&str]) -> String {
            from[self.below(from.len())].to_owned()
        }
    }
    const STRINGS: [&str; 12] = [
        r#""""#,
        "''",
        r#""a, b = [1] # {x.y}""#,
        r#""\" , = [ \\""#,
        r#""\u0022,\U0000003D\x2c\e""#,
        "'C:\\, = [ \"'",
        "'# {'",
        "\"\"\"\n, = [ \"\" \\\"\"\" # {\\\n   .\"\"\"",
        "\"\"\"\"a,b\"\"\"\"\"",
        "'''\n, = [ '' \"\"\" # {\n.'''",
        "''''a,b'''''",
        "\"\u{20ac},\u{1f512}\"",
    ];
    const OTHERS: [&str; 18] = [
        "true",
        "-17",
        "1_000",
        "0xdead_beef",
        "0o17",
        "0b101",
        "3.1415",
        "-0.01",
        "5e+22",
        "6.626e-34",
        "inf",
        "-nan",
        "1979-05-27T07:32:00Z",
        "1979-05-27T00:32:00.999999-07:00",
        "1979-05-27 07:32:00.5",
        "1979-05-27",
        "07:32:00.25",
        "07:32",
    ];
    /// Between the entries of an array, where a line may end.
    const GAPS: [&str; 5] = ["", " ", "\n", "\t# , = [ ' \"\n", "\n\n  "];
    /// A key no other key of its table has, of up to three parts.
    fn key(dice: &mut Dice, n: &mut usize) -> String {
        *n += 1;
        let first = match dice.below(4) {
            0 => format!("k{n}"),
            1 => format!("\"k.{n} = [,\\\"\""),
            2 => format!("'k.{n} # {{'"),
            _ => format!("{n}-_"),
        };
        let more = dice.of(&["", "", ".a", " . \"b.c\"", ".'='.d"]);
        first + &more
    }
    fn value(dice: &mut Dice, n: &mut usize, depth: usize) -> String {
        match dice.below(if depth == 0 { 2 } else { 4 }) {
            0 => dice.of(&STRINGS),
            1 => dice.of(&OTHERS),
            2 => {
                let entries = dice.below(5);
                let mut out = format!("[{}", dice.of(&GAPS));
                for i in 0..entries {
                    out += &value(dice, n, depth - 1);
                    out += &dice.of(&GAPS);
                    if i + 1 < entries || dice.below(2) == 0 {
                        out += ",";
                        out += &dice.of(&GAPS);
                    }
                }
                out + "]"
            }
            _ => {
                let entries: Vec<_> = (0..dice.below(4))
                    .map(|_| format!("{} = {}", key(dice, n), value(dice, n, depth - 1)))
                    .collect();
                format!("{{ {} }}", entries.join(", "))
            }
        }
    }
    let mut dice = Dice(0x5eed_0a11_7e4a_4e75);
    let mut most = 0;
    for _ in 0..3_000 {
        let mut n = 0;
        let mut text = dice.of(&["", "", "\u{feff}"]);
        for _ in 0..dice.below(30) {
            let line = match dice.below(6) {
                0 => format!("[{}]", key(&mut dice, &mut n)),
                1 => format!("[[{}]]", key(&mut dice, &mut n)),
                2 => "[[list]]".to_owned(),
                3 => "# , = [ { . ' \" '''".to_owned(),
                _ => format!(
                    "{} = {}",
                    key(&mut dice, &mut n),
                    value(&mut dice, &mut n, 3)
                ),
            };
            text += &line;
            text += &dice.of(&["\n", " # , = [\n", "\n\n"]);
        }
        if dice.below(3) == 0 {
            text = text.replace('\n', "\r\n");
        }
        let parsed: toml::Table = text.parse().unwrap_or_else(|e| panic!("{e}\n{text}"));
        let (in_text, parsed) = (parts_in(&text), parts_of(&parsed));
        assert!(
            in_text >= parsed,
            "{in_text} in the text, {parsed} parsed:\n{text}"
        );
        most = most.max(parsed);
    }
    assert!(most > 100, "the texts are small: {most}");
}

/// A file for 10,000 agents, as many PEPs and as many root grants, with the keys they need.
#[test]
fn a_file_with_every_list_of_agents_full_is_within_the_parts() {
    let entry =
        |list: &str, i: usize| format!("[[{list}]]\nid = \"e{i}\"\nsecret_sha256 = \"{i:064x}\"\n");
    let grant = |i| {
        format!(
            "[[root_grants]]\nissuer = \"https://idp.example.com\"\nagent = \"e{i}\"\n\
             capabilities = [\"github:read\", \"github:list\", \"jira:*\"]\n"
        )
    };
    let text = many(10_000, |i| entry("agents", i))
        + &many(10_000, |i| entry("peps", i))
        + &many(10_000, grant);
    count(&text).unwrap();
    checked(&text).unwrap();
}
