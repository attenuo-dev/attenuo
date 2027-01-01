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
    let arrays: [(&str, usize); 11] = [
        ("agents", 10_000),
        ("peps", 10_000),
        ("root_grants", 10_000),
        ("idps", 32),
        ("actor_trust", 128),
        ("upstreams", 1_024),
        ("ext_authz", 1_024),
        ("token_brokers", 32),
        ("operators", 32),
        ("console_roles", 32),
        ("audit.export", 16),
    ];
    for (name, most) in arrays {
        checked(&array(name)(most)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let shown = match name {
            "audit.export" => "[audit] export".to_owned(),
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

    let inside: [(&str, usize, Make); 8] = [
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
