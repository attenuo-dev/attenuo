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
