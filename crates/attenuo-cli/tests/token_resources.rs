//! `attenuo token inspect` names the MCP endpoints a token is bound to (RFC 8707, ADR-0032).

mod common;

use std::collections::BTreeMap;

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{IssueOptions, Issuer, IssuerConfig};
use time::{Duration, OffsetDateTime};

use common::attenuo;

fn token(resources: &[&str]) -> String {
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    });
    let now = OffsetDateTime::now_utc();
    issuer
        .issue_root_with(
            OriginatingUser {
                subject: "user:alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: BTreeMap::new(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            None,
            now,
            &IssueOptions {
                resources: resources.iter().map(|r| (*r).to_owned()).collect(),
                ..IssueOptions::default()
            },
        )
        .unwrap()
        .token
}

fn inspect(jwt: &str) -> String {
    let out = attenuo().args(["token", "inspect", jwt]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn inspect_prints_the_resources_of_a_bound_token_adr0032() {
    let files = "https://attenuo.example/mcp/files";
    let github = "https://attenuo.example/mcp/github";
    let text = inspect(&token(&[github, files]));
    assert!(text.contains("aud attenuo "), "{text}");
    assert!(
        text.contains(&format!("\nresources {files} {github}\n")),
        "{text}"
    );
    assert!(!inspect(&token(&[])).contains("resources "));
}
