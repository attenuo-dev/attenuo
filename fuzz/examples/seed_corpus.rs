//! Write seed inputs for the byte-oriented targets into `fuzz/corpus/<target>/`: the fixture's
//! valid token, its delegation chain, and a valid signed audit export (JSONL and JSON form).
//!
//! `cargo +nightly run --manifest-path fuzz/Cargo.toml --example seed_corpus`

use std::fs;
use std::path::Path;

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    fs::create_dir_all(&dir).expect("create corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
}

fn main() {
    let f = attenuo_fuzz::fixture();
    write("token_verify_bytes", "valid_token", f.token.as_bytes());
    let chain = serde_json::to_vec_pretty(&f.claims["chain"]).unwrap();
    write("chain_validate", "valid_chain", &chain);

    let fields: String = [
        "AccessKeyId",
        "SecretAccessKey",
        "SessionToken",
        "Expiration",
    ]
    .iter()
    .map(|n| format!("<{n}>value</{n}>"))
    .collect();
    let answer = format!(
        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
         {fields}</Credentials></AssumeRoleWithWebIdentityResult>\
         </AssumeRoleWithWebIdentityResponse>"
    );
    write("sts_credentials_xml", "answer.xml", answer.as_bytes());
    // Refused: the four values over two parents.
    let split = answer.replace(
        "<SessionToken>",
        "</Credentials><Credentials><SessionToken>",
    );
    write("sts_credentials_xml", "two_parents.xml", split.as_bytes());

    let user = r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"701984","userName":"bjensen","active":false}"#;
    write("scim_body", "user.json", user.as_bytes());
    let patch = r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false},{"op":"Replace","value":{"active":"True"}}]}"#;
    write("scim_body", "patch.json", patch.as_bytes());
    let unread = r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"User.active","value":[{"value":"False"}]}]}"#;
    write("scim_body", "patch_unread.json", unread.as_bytes());
    write("scim_body", "filter", br#"userName eq "bjensen""#);
    // For a group: the shapes of RFC 7644 section 3.5.2, of RFC 7643 section 8.4, and of a large
    // provider's page, and some that are refused.
    let group = |more: &str| {
        format!(
            r#"{{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Tour Guides"{more}}}"#
        )
    };
    let operations = |list: &str| {
        format!(
            r#"{{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{list}]}}"#
        )
    };
    let member = r#"{"value":"2819c223-7f76-453a-919d-413861904646","$ref":"https://example.com/v2/Users/2819c223-7f76-453a-919d-413861904646","type":"User","display":"Babs Jensen"}"#;
    let nested = r#"{"value":"e9e30dba-f08f-4109-8486-d5c6a331660a","$ref":"../Groups/e9e30dba-f08f-4109-8486-d5c6a331660a","type":"Group"}"#;
    for (name, body) in [
        (
            "group",
            group(&format!(r#","externalId":"g1","members":[{member}]"#)),
        ),
        ("group_empty", group(r#","members":[]"#)),
        ("group_null", group(r#","members":null"#)),
        ("group_no_members", group("")),
        (
            "group_nested",
            group(&format!(r#","members":[{member},{nested}]"#)),
        ),
        (
            "group_nested_no_id",
            group(&format!(
                r#","members":[{member},{{"$ref":"../Groups/g","type":"Group"}}]"#
            )),
        ),
        (
            "group_twice",
            group(&format!(r#","members":[{member}],"Members":[]"#)),
        ),
        (
            "group_urn",
            group(&format!(
                r#","urn:ietf:params:scim:schemas:core:2.0:Group:members":[{member}]"#
            )),
        ),
        (
            "group_patch_add",
            operations(&format!(
                r#"{{"op":"add","path":"members","value":[{member}]}}"#
            )),
        ),
        (
            "group_patch_filter",
            operations(
                r#"{"op":"remove","path":"members[value eq\"2819c223-7f76-453a-919d-413861904646\"]"}"#,
            ),
        ),
        (
            "group_patch_remove_list",
            operations(
                r#"{"op":"Remove","path":"members","value":[{"$ref":null,"value":"f648f8d5ea4e4cd38e9c"}]}"#,
            ),
        ),
        (
            "group_patch_all",
            operations(&format!(
                r#"{{"op":"remove","path":"members"}},{{"op":"add","path":"members","value":[{member}]}}"#
            )),
        ),
        (
            "group_patch_replace",
            operations(&format!(
                r#"{{"op":"replace","value":{{"id":"x","displayName":"New","members":[{member}]}}}}"#
            )),
        ),
        (
            "group_patch_name",
            operations(r#"{"op":"Replace","path":"displayName","value":"New"}"#),
        ),
        (
            "group_patch_unread",
            operations(
                r#"{"op":"copy","path":"members.value","value":"x"},{"op":"remove","path":"members[display eq \"x\"]"}"#,
            ),
        ),
        ("group_filter", r#"displayName eq "Tour Guides""#.to_owned()),
    ] {
        write("scim_body", name, body.as_bytes());
    }

    let a = attenuo_fuzz::audit_fixture();
    write(
        "audit_export_bytes",
        "valid_export.jsonl",
        a.text.as_bytes(),
    );
    let json_form = serde_json::to_vec(&attenuo_audit::to_json_form(&a.export)).unwrap();
    write("audit_export_bytes", "valid_export.json", &json_form);

    let proof = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a"}}}"#;
    let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#;
    write(
        "proxy_sse",
        "event",
        format!("data: {proof}\n\n").as_bytes(),
    );
    write(
        "proxy_sse",
        "batch_event",
        format!("data: {batch}\r\n\r\n").as_bytes(),
    );
    println!("seeds written under fuzz/corpus/");
}
