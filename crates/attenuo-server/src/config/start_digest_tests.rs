use serde_json::json;

use super::*;

/// Every key of the sections the digest takes, each at another value than its default, those
/// that are left out of it too.
const FULL: &str = r#"
[server]
listen = "127.0.0.1:9000"
public_url = "https://attenuo.example"
allow_insecure_http = true
[server.tls]
cert_pem_path = "left-out/cert.pem"
key_pem_path = "left-out/key.pem"
[server.forwarded_client_cert]
listen = "127.0.0.1:9001"
trusted_peers = ["10.9.9.9"]

[outgoing_tls]
key_exchange = "require_post_quantum"

[issuer]
issuer = "https://issuer.example"
audience = "https://audience.example"
max_depth = 3
default_ttl_seconds = 61
max_ttl_seconds = 62
lease_interval_seconds = 63
private_key_pem_path = "left-out/issuer.pem"
previous_key_paths = ["left-out/old.pem"]
previous_audit_key_paths = ["left-out/audit.pem"]
dropped_audit_kids = ["left-out-kid"]

[policy]
policies_path = "left-out/policies.cedar"
catalog_path = "left-out/catalog.json"
schema_path = "left-out/schema.cedarschema"
unknown_tools = "sensitive"
legacy_bare_actions = true
import_annotations = "narrowing"
track_usage = true
[policy.user_attributes]
team = "string"
[policy.catalog.files]
read_file = { readonly = true }
[policy.catalog.files.send]
sensitive = true
destructive = false
output = "trusted"
amount = "size"
destination = "to"
outbound = ["url"]
allow_control_characters = ["body"]
[policy.catalog.files.send.inputs]
size = "long"

[audit]
sqlite_path = "left-out/audit.db"
checkpoint_every = 11
checkpoint_interval_seconds = 12
durability = "full"
wal_checkpoint_seconds = 13
append_queue_max = 14
append_timeout_seconds = 15
allow_network_filesystem = true
[audit.sink]
kind = "webhook"
url = "https://left-out.example/sink"
bearer_token = "left-out"
[audit.retention]
prune = "auto"
min_age_seconds = 21
batch_rows = 22
keep_seconds = 23
interval_seconds = 24
archive_dir = "left-out/archive"
max_entries_per_run = 25
[[audit.export]]
name = "siem"
format = "webhook"
url = "https://left-out.example/export"

[store]
backend = "postgres"
replication = "synchronous"
rollback_reference = "none_attested"
node_name = "left-out"

[[upstreams]]
name = "files"
url = "https://files.example/mcp"
allow_sampling = true
allow_elicitation = true
[upstreams.credential]
kind = "header"
header = "x-api"
secret_env = "LEFT_OUT"
allow_insecure_http = true
[[upstreams]]
name = "mail"
url = "https://mail.example/mcp"
[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "read"
resource = "https://mail.example"
audience = "mail"
[[upstreams]]
name = "issues"
url = "https://issues.example/mcp"
[upstreams.credential]
kind = "user_connection"
provider = "issues"

[[ext_authz]]
server = "gateway"
secret_sha256 = "left-out"
dpop_url = "https://gateway.example/mcp"

[admin]
token = "left-out"
listen = "127.0.0.1:9002"
serve_on_main_listener = true
[[admin.operators]]
name = "left-out"
token_sha256 = "left-out"
role = "viewer"

[[idps]]
issuer = "https://idp.example"
audience = "attenuo"
jwks_url = "https://idp.example/keys"
ca_pem_path = "left-out/ca.pem"
allowed_algs = ["ES256"]
attribute_claims = ["groups"]
jwks_ttl_seconds = 31
clock_skew_seconds = 32
tenant = "corp"
credentials = ["id-jag"]
id_token_required_claims = ["nonce"]
user_key_claim = "oid"
[idps.client_ids]
app = "agent-a"
[idps.id_jag_ceiling.resources]
"https://attenuo.example" = ["files"]
[idps.id_jag_ceiling.scopes]
read = ["files:read_file"]

[[wag_issuers]]
profile = "p"
issuer = "https://wip.example"
jwks = "{}"
jwks_url = "https://wip.example/keys"
ca_pem_path = "left-out/ca.pem"
allowed_algs = ["ES256"]
subject_prefix = "wip:"
client_auth = "platform"
platform_client = "platform"
tenant_claim = "org"
tenant_value = "corp"
capabilities = ["files:read_file"]
attribute_claims = ["team"]
max_assertion_lifetime_seconds = 41
max_token_ttl_seconds = 42
clock_skew_seconds = 43
jwks_ttl_seconds = 44
require_dpop = true
requests_per_minute = 45
[wag_issuers.scopes]
read = ["files:read_file"]

[[token_brokers]]
name = "corp"
token_url = "https://broker.example/token"
grant = "token_exchange"
assertion_audience = "https://broker.example"
idp = "https://idp.example"
client_id = "attenuo"
client_auth = "client_secret_basic"
client_secret_path = "left-out/secret"
max_cache_seconds = 51
ca_pem_path = "left-out/ca.pem"
subject_token_type = "urn:example:type"

[connect]
enabled = true
max_connection_days = 52
[[connect.sign_in]]
name = "corp"
idp = "https://idp.example"
client_id = "pages"
client_secret_path = "left-out/secret"
scopes = ["openid"]

[[upstream_providers]]
name = "issues"
kind = "oauth"
client_id = "attenuo"
client_secret_path = "left-out/secret"
client_auth = "client_secret_post"
authorize_url = "https://issues.example/authorize"
token_url = "https://issues.example/token"
revoke_url = "https://issues.example/revoke"
issuer = "https://issues.example"
iss_required = true
resource = "https://issues.example/mcp"
scopes = ["read"]
pkce = false
ca_pem_path = "left-out/ca.pem"
allow_non_expiring = true
[upstream_providers.extra_authorize_params]
prompt = "left-out"
[[upstream_providers]]
name = "code"
kind = "github"
client_id = "attenuo"
client_secret_path = "left-out/secret"
base_url = "https://code.example"

[[agents]]
id = "left-out"
[[peps]]
id = "left-out"
secret_sha256 = "left-out"

[[root_grants]]
subject = "alice"
issuer = "https://idp.example"
agent = "agent-a"
capabilities = ["files:read_file", { server = "mail", tool = "*", limits = { calls = 3 } }]
may_act = ["agent-b"]
[root_grants.attributes]
mfa = true

[dev]
allow_root_mint = true
allow_root_mint_off_loopback = true

[metrics]
enabled = true

[admin_ui]
enabled = true
listen = "127.0.0.1:9003"
allow_public = true
allow_write = true

[proxy]
stream_recheck_seconds = 101
require_listed_tools = false
max_upstream_body_bytes = 102
max_request_body_bytes = 103
session_ttl_seconds = 104
max_sessions = 105
max_sessions_per_principal = 106
max_streams = 1111
max_streams_per_principal = 1112
record_window_seconds = 107
record_window_max_keys = 108
list_filter = "policy"
upstream_connect_timeout_seconds = 109
upstream_response_timeout_seconds = 110

[authzen]
allow_unsigned_chain = true
max_batch = 111
diagnostics = "never"

[token]
require_actor_auth = false
actor_auth = "secret"
dpop = "required"
dpop_max_age_seconds = 121
dpop_future_skew_seconds = 122
dpop_replay_capacity = 123
dpop_nonce = "required"
client_assertion_max_lifetime_seconds = 124
client_assertion_clock_skew_seconds = 125
tls_client_certificate_bound_access_tokens = true
resource_indicators = "required"

[oauth_discovery]
mode = "on"
resource_name = "Attenuo"
resource_documentation = "https://docs.example"

[approvals]
ttl_seconds = 131
client_id = "approver"
allow_unset_client_id = true
decline_blocks_retry_seconds = 132
[approvals.notify]
url = "https://left-out.example/approvals"

[leases]
retention_seconds = 141
session_retention_seconds = 142
run_state_retention_seconds = 143
user_window_retention_seconds = 144
maintenance_interval_seconds = 145
maintenance_batch_rows = 146
maintenance_max_passes = 147
[leases.notify]
url = "https://left-out.example/leases"

[[actor_trust]]
issuer = "https://actors.example"
jwks_url = "https://actors.example/keys"
spiffe_trust_domain = "actors.example"
spiffe_bundle_url = "https://actors.example/bundle"
ca_pem_path = "left-out/ca.pem"
audience = "https://attenuo.example"
subject_to_agent = "spiffe_path"
allowed_algs = ["ES256"]
jwks_ttl_seconds = 151
clock_skew_seconds = 152
token_types = ["jwt"]

[logging]
format = "json"

[limits]
max_in_flight = 161
max_body_values = 1611
long_body_rooms = 16
header_read_timeout_seconds = 162
request_body_timeout_seconds = 163
request_timeout_seconds = 164
token_requests_per_minute = 165
token_unauthenticated_requests_per_minute = 166
admin_failed_auth_per_minute = 167
mcp_requests_per_minute = 168
authzen_search_requests_per_minute = 169
tenant_reloads_per_minute = 170
upstream_messages_per_minute = 171
rate_limit_max_keys = 172

[tenancy]
enabled = true
directory = "left-out/tenants"
guard_policies = "left-out/guard.cedar"
guard_allow_empty = true
keys_directory = "left-out/keys"
egress_allow = ["*.example.com"]
own_addresses = ["10.9.9.8"]
max_in_flight = 181
rate_limit_max_keys = 182
replay_capacity = 183
audit_queue_max = 184
max_live_leases = 185
max_pending_approvals = 186
max_policy_bytes = 187
max_policy_checks = 188
max_sessions = 189
max_streams = 1189
dropped_audit_kids = ["left-out-kid"]
[tenancy.overrides.acme]
max_in_flight = 191
rate_limit_max_keys = 192
replay_capacity = 193
audit_queue_max = 194
max_live_leases = 195
max_pending_approvals = 196
max_policy_bytes = 197
max_policy_checks = 198
max_sessions = 199
max_streams = 1199
"#;

const FILES: PolicyFiles<'static> = PolicyFiles {
    catalog: Some("{}"),
    schema: Some("entity User;"),
};

fn config(text: &str) -> Config {
    toml::from_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn digest(text: &str) -> String {
    start_digest(&config(text), PolicyFiles::default())
}

/// What the digest of [`FULL`] with [`FILES`] is made over: each key that counts, by its value,
/// and of a secret, a path of a file and a sink only that it is set.
const FULL_CANONICAL: &str = r#"
{
  "actor_trust": [
    {
      "allowed_algs": ["ES256"],
      "audience": "https://attenuo.example",
      "ca_pem_path": "set",
      "clock_skew_seconds": 152,
      "issuer": "https://actors.example",
      "jwks_ttl_seconds": 151,
      "jwks_url": "https://actors.example/keys",
      "spiffe_bundle_url": "https://actors.example/bundle",
      "spiffe_trust_domain": "actors.example",
      "subject_to_agent": "spiffe_path",
      "token_types": ["jwt"]
    }
  ],
  "admin": {"serve_on_main_listener": true, "token": "set"},
  "admin_ui": {"allow_write": true},
  "approvals": {
    "allow_unset_client_id": true,
    "client_id": "approver",
    "decline_blocks_retry_seconds": 132,
    "notify": "set",
    "ttl_seconds": 131
  },
  "audit": {
    "checkpoint_every": 11,
    "checkpoint_interval_seconds": 12,
    "export": ["siem"],
    "retention": {
      "archive_dir": "set",
      "batch_rows": 22,
      "interval_seconds": 24,
      "keep_seconds": 23,
      "max_entries_per_run": 25,
      "min_age_seconds": 21,
      "prune": "auto"
    },
    "sink": "set"
  },
  "authzen": {"allow_unsigned_chain": true, "diagnostics": "never", "max_batch": 111},
  "connect": {
    "enabled": true,
    "max_connection_days": 52,
    "sign_in": [
      {
        "client_id": "pages",
        "idp": "https://idp.example",
        "name": "corp",
        "scopes": ["openid"]
      }
    ]
  },
  "dev": {"allow_root_mint": true, "allow_root_mint_off_loopback": true},
  "ext_authz": [{"dpop_url": "https://gateway.example/mcp", "server": "gateway"}],
  "idps": [
    {
      "allowed_algs": ["ES256"],
      "attribute_claims": ["groups"],
      "audience": "attenuo",
      "ca_pem_path": "set",
      "client_ids": {"app": "agent-a"},
      "clock_skew_seconds": 32,
      "credentials": ["id-jag"],
      "id_jag_ceiling": {
        "resources": {"https://attenuo.example": ["files"]},
        "scopes": {"read": ["files:read_file"]}
      },
      "id_token_required_claims": ["nonce"],
      "issuer": "https://idp.example",
      "jwks_ttl_seconds": 31,
      "jwks_url": "https://idp.example/keys",
      "tenant": "corp",
      "user_key_claim": "oid"
    }
  ],
  "issuer": {
    "audience": "https://audience.example",
    "default_ttl_seconds": 61,
    "issuer": "https://issuer.example",
    "lease_interval_seconds": 63,
    "max_depth": 3,
    "max_ttl_seconds": 62
  },
  "leases": {
    "maintenance_batch_rows": 146,
    "maintenance_interval_seconds": 145,
    "maintenance_max_passes": 147,
    "notify": "set",
    "retention_seconds": 141,
    "run_state_retention_seconds": 143,
    "session_retention_seconds": 142,
    "user_window_retention_seconds": 144
  },
  "limits": {
    "admin_failed_auth_per_minute": 167,
    "authzen_search_requests_per_minute": 169,
    "header_read_timeout_seconds": 162,
    "long_body_rooms": 16,
    "max_body_values": 1611,
    "max_in_flight": 161,
    "mcp_requests_per_minute": 168,
    "rate_limit_max_keys": 172,
    "request_body_timeout_seconds": 163,
    "request_timeout_seconds": 164,
    "tenant_reloads_per_minute": 170,
    "token_requests_per_minute": 165,
    "token_unauthenticated_requests_per_minute": 166,
    "upstream_messages_per_minute": 171
  },
  "oauth_discovery": {
    "mode": "on",
    "resource_documentation": "https://docs.example",
    "resource_name": "Attenuo"
  },
  "policy": {
    "catalog": {
      "files": {
        "read_file": {"readonly": true},
        "send": {
          "sensitive": true,
          "destructive": false,
          "output": "trusted",
          "inputs": {"size": "long"},
          "amount": "size",
          "destination": "to",
          "outbound": ["url"],
          "allow_control_characters": ["body"]
        }
      }
    },
    "catalog_path": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "import_annotations": "narrowing",
    "legacy_bare_actions": true,
    "schema_path": "22d33efcba662fcf0a791c8e32abe3aaab0487cbc2c6a86575c6d0b9a02fbd8f",
    "track_usage": true,
    "unknown_tools": "sensitive",
    "user_attributes": {"team": "string"}
  },
  "proxy": {
    "list_filter": "policy",
    "max_request_body_bytes": 103,
    "max_sessions": 105,
    "max_sessions_per_principal": 106,
    "max_streams": 1111,
    "max_streams_per_principal": 1112,
    "max_upstream_body_bytes": 102,
    "record_window_max_keys": 108,
    "record_window_seconds": 107,
    "require_listed_tools": false,
    "session_ttl_seconds": 104,
    "stream_recheck_seconds": 101,
    "upstream_connect_timeout_seconds": 109,
    "upstream_response_timeout_seconds": 110
  },
  "root_grants": [
    {
      "agent": "agent-a",
      "attributes": {"mfa": true},
      "capabilities": ["files:read_file", {"server": "mail", "tool": "*", "limits": {"calls": 3}}],
      "issuer": "https://idp.example",
      "may_act": ["agent-b"],
      "subject": "alice"
    }
  ],
  "server": {"forwarded_client_cert": "set", "public_url": "https://attenuo.example"},
  "tenancy": {
    "audit_queue_max": 184,
    "egress_allow": ["*.example.com"],
    "max_in_flight": 181,
    "max_live_leases": 185,
    "max_pending_approvals": 186,
    "max_policy_bytes": 187,
    "max_policy_checks": 188,
    "max_sessions": 189,
    "max_streams": 1189,
    "overrides": {
      "acme": {
        "max_in_flight": 191,
        "rate_limit_max_keys": 192,
        "replay_capacity": 193,
        "audit_queue_max": 194,
        "max_live_leases": 195,
        "max_pending_approvals": 196,
        "max_policy_bytes": 197,
        "max_policy_checks": 198,
        "max_sessions": 199,
        "max_streams": 1199
      }
    },
    "rate_limit_max_keys": 182,
    "replay_capacity": 183
  },
  "store": {"replication": "synchronous", "rollback_reference": "none_attested"},
  "token": {
    "actor_auth": "secret",
    "client_assertion_clock_skew_seconds": 125,
    "client_assertion_max_lifetime_seconds": 124,
    "dpop": "required",
    "dpop_future_skew_seconds": 122,
    "dpop_max_age_seconds": 121,
    "dpop_nonce": "required",
    "dpop_replay_capacity": 123,
    "require_actor_auth": false,
    "resource_indicators": "required",
    "tls_client_certificate_bound_access_tokens": true
  },
  "token_brokers": [
    {
      "assertion_audience": "https://broker.example",
      "ca_pem_path": "set",
      "client_auth": "client_secret_basic",
      "client_id": "attenuo",
      "grant": "token_exchange",
      "idp": "https://idp.example",
      "max_cache_seconds": 51,
      "name": "corp",
      "subject_token_type": "urn:example:type",
      "token_url": "https://broker.example/token"
    }
  ],
  "upstream_providers": [
    {
      "allow_non_expiring": true,
      "authorize_url": "https://issues.example/authorize",
      "ca_pem_path": "set",
      "client_auth": "client_secret_post",
      "client_id": "attenuo",
      "extra_authorize_params": ["prompt"],
      "iss_required": true,
      "issuer": "https://issues.example",
      "name": "issues",
      "pkce": false,
      "resource": "https://issues.example/mcp",
      "revoke_url": "https://issues.example/revoke",
      "scopes": ["read"],
      "token_url": "https://issues.example/token"
    },
    {
      "base_url": "https://code.example",
      "client_id": "attenuo",
      "kind": "github",
      "name": "code"
    }
  ],
  "upstreams": [
    {
      "allow_elicitation": true,
      "allow_sampling": true,
      "credential": {
        "allow_insecure_http": true,
        "header": "x-api",
        "kind": "header",
        "secret": "set"
      },
      "name": "files",
      "url": "https://files.example/mcp"
    },
    {
      "credential": {
        "audience": "mail",
        "broker": "corp",
        "kind": "user_exchange",
        "resource": "https://mail.example",
        "scope": "read"
      },
      "name": "mail",
      "url": "https://mail.example/mcp"
    },
    {
      "credential": {"kind": "user_connection", "provider": "issues"},
      "name": "issues",
      "url": "https://issues.example/mcp"
    }
  ],
  "wag_issuers": [
    {
      "allowed_algs": ["ES256"],
      "attribute_claims": ["team"],
      "ca_pem_path": "set",
      "capabilities": ["files:read_file"],
      "client_auth": "platform",
      "clock_skew_seconds": 43,
      "issuer": "https://wip.example",
      "jwks": "{}",
      "jwks_ttl_seconds": 44,
      "jwks_url": "https://wip.example/keys",
      "max_assertion_lifetime_seconds": 41,
      "max_token_ttl_seconds": 42,
      "platform_client": "platform",
      "profile": "p",
      "requests_per_minute": 45,
      "require_dpop": true,
      "scopes": {"read": ["files:read_file"]},
      "subject_prefix": "wip:",
      "tenant_claim": "org",
      "tenant_value": "corp"
    }
  ]
}
"#;

/// The SHA-256 of [`FULL_CANONICAL`] in its canonical form.
const FULL_DIGEST: &str = "e26eb712a4a3ae03c409f8ddd58721e76963f90d78b09b4a3d2764e8abd96c99";

/// The canonical form and the digest of a fixed config. A change of either is a change of the
/// digest between two versions: the nodes of a cluster that runs both show a difference that is
/// none. So this test changes only when a key is added to [`FULL`], or on purpose.
#[test]
fn the_canonical_form_and_the_digest_are_fixed() {
    let made = json!(canonical(&config(FULL), FILES));
    let want: Value = serde_json::from_str(FULL_CANONICAL).unwrap();
    assert_eq!(made, want, "{made:#}");
    assert!(!made.to_string().contains("left-out"), "{made:#}");
    assert_eq!(start_digest(&config(FULL), FILES), FULL_DIGEST);
}

/// What a node may have of its own, what has a digest of its own, and where a file, a sink or a
/// secret is.
#[test]
fn what_is_left_out_makes_no_difference() {
    not_shown(FULL, &FULL.replace("left-out", "elsewhere"));
    let proxy = |listen: &str, peer: &str| {
        format!(
            "[server.forwarded_client_cert]\nlisten = \"{listen}\"\ntrusted_peers = [\"{peer}\"]\n"
        )
    };
    not_shown(
        &proxy("127.0.0.1:9001", "10.0.0.1"),
        &proxy("127.0.0.1:9002", "10.0.0.2"),
    );
    shown(&proxy("127.0.0.1:9001", "10.0.0.1"), "");
    let url = |url: &str| format!("[server]\npublic_url = \"{url}\"\n");
    shown(&url("https://a.example"), &url("https://b.example"));
    shown(&url("https://a.example"), "");
    let store = |more: &str| format!("[store]\nbackend = \"postgres\"\n{more}");
    let modes = ["synchronous", "storage", "async_accepted"];
    for (i, mode) in modes.iter().enumerate() {
        let mode = store(&format!("replication = \"{mode}\"\n"));
        shown(&mode, &store(""));
        let next = modes[(i + 1) % modes.len()];
        shown(&mode, &store(&format!("replication = \"{next}\"\n")));
    }
    let reference = |is: &str| store(&format!("rollback_reference = \"{is}\"\n"));
    shown(&reference("none_attested"), &store(""));
    assert_eq!(digest(&reference("required")), digest(&store("")));
    for own in [
        "[server]\nlisten = \"127.0.0.1:9000\"\n",
        "[outgoing_tls]\nkey_exchange = \"require_post_quantum\"\n",
        "[issuer]\nprivate_key_pem_path = \"k.pem\"\n",
        "[policy]\npolicies_path = \"p.cedar\"\n",
        "[audit]\nappend_queue_max = 14\nappend_timeout_seconds = 15\n",
        "[store]\nbackend = \"postgres\"\n",
        "[store]\nurl = \"postgres://a@db.example/a\"\npool_size = 15\nleader_ttl_seconds = 16\n",
        "[metrics]\nenabled = true\n",
        "[logging]\nformat = \"json\"\n",
        "[admin]\nlisten = \"127.0.0.1:9002\"\n",
        "[admin_ui]\nenabled = true\nlisten = \"127.0.0.1:9003\"\n",
        "[tenancy]\nenabled = true\nown_addresses = [\"10.9.9.8\"]\nguard_allow_empty = true\n",
        "[tenancy]\nallow_unprotected_hardlinks = true\n",
    ] {
        not_shown(own, "");
    }
}

/// `text` and `other` differ, and the digest says so.
#[track_caller]
fn shown(text: &str, other: &str) {
    assert_ne!(digest(text), digest(other), "{text}\n---\n{other}");
}

/// `text` and `other` differ, and the digest does not say so.
#[track_caller]
fn not_shown(text: &str, other: &str) {
    assert_ne!(config(text), config(other), "the two are one config");
    assert_eq!(digest(text), digest(other), "{text}\n---\n{other}");
}

/// A secret is not in the digest, not even as a digest of its own, since a short one could be
/// guessed from it. Whether one is set is.
#[test]
fn a_secret_shows_only_that_it_is_set() {
    let upstream = |more: &str| {
        format!("[[upstreams]]\nname = \"files\"\nurl = \"https://files.example/mcp\"\n{more}")
    };
    let url = |url: &str| format!("[[upstreams]]\nname = \"files\"\nurl = \"{url}\"\n");
    let sink = |more: &str| {
        format!("[audit.sink]\nkind = \"webhook\"\nurl = \"https://sink.example\"\n{more}")
    };
    let route = |digest: &str| {
        format!("[[ext_authz]]\nserver = \"gateway\"\nsecret_sha256 = \"{digest}\"\n")
    };
    let provider = |more: &str| {
        format!(
            "[[upstream_providers]]\nname = \"issues\"\nclient_id = \"attenuo\"\n\
             client_secret_path = \"secret\"\n{more}"
        )
    };
    let sign_in = |idp: &str| {
        format!(
            "[[connect.sign_in]]\nname = \"company\"\nidp = \"{idp}\"\nclient_id = \"pages\"\n\
             client_secret_path = \"secret\"\n"
        )
    };
    let notify = |section: &str, value: &str| {
        format!(
            "[{section}.notify]\nurl = \"https://hook.example/{value}\"\n\
             [{section}.notify.headers]\nx-token = \"{value}\"\n"
        )
    };
    // One secret or another, and one or none.
    for (one, other, none) in [
        (
            "[admin]\ntoken = \"one\"\n".to_owned(),
            "[admin]\ntoken = \"two\"\n".to_owned(),
            Some(String::new()),
        ),
        (
            upstream("[upstreams.credential]\nkind = \"bearer\"\nsecret_env = \"ONE\"\n"),
            upstream("[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"two\"\n"),
            Some(upstream("[upstreams.credential]\nkind = \"bearer\"\n")),
        ),
        (
            url("https://one:x@files.example/mcp"),
            url("https://two:y@files.example/mcp"),
            Some(url("https://files.example/mcp")),
        ),
        (
            provider("token_url = \"https://one:x@issues.example/token\"\n"),
            provider("token_url = \"https://two:y@issues.example/token\"\n"),
            Some(provider("token_url = \"https://issues.example/token\"\n")),
        ),
        (
            sign_in("https://idp.example/?key=one"),
            sign_in("https://idp.example/?key=two"),
            Some(sign_in("https://idp.example/")),
        ),
        (
            url("https://files.example/mcp?key=one"),
            url("https://files.example/mcp?key=two"),
            Some(url("https://files.example/mcp")),
        ),
        (
            sink("bearer_token = \"one\"\n"),
            sink("bearer_token = \"two\"\n"),
            Some(String::new()),
        ),
        (
            provider("extra_authorize_params = { prompt = \"one\" }\n"),
            provider("extra_authorize_params = { prompt = \"two\" }\n"),
            Some(provider("")),
        ),
        // Always set, so there is no config with none.
        (route("one"), route("two"), None),
        (
            notify("approvals", "one"),
            notify("approvals", "two"),
            Some(String::new()),
        ),
        (
            notify("leases", "one"),
            notify("leases", "two"),
            Some(String::new()),
        ),
    ] {
        not_shown(&one, &other);
        if let Some(none) = none {
            shown(&one, &none);
        }
    }
    // User info and a query are told apart.
    shown(
        &url("https://one:x@files.example/mcp"),
        &url("https://files.example/mcp?key=one"),
    );
    // The rest of such a URL is in the digest.
    shown(
        &url("https://one:x@files.example/mcp"),
        &url("https://one:x@other.example/mcp"),
    );
}

/// Neither is a text that is no URL and may hold user info.
#[test]
fn a_url_is_shown_without_what_may_be_a_secret() {
    for (text, want) in [
        ("https://a.example/x", json!("https://a.example/x")),
        // As it is written: an issuer with a slash at its end is another one.
        ("https://a.example", json!("https://a.example")),
        ("https://a.example/", json!("https://a.example/")),
        ("not a url", json!("not a url")),
        (
            "https://u:p@a.example:8443/x#f",
            json!({"place": "https://a.example:8443/x", "user_info": true, "query": false, "fragment": true}),
        ),
        (
            "https://u@a.example/x",
            json!({"place": "https://a.example/x", "user_info": true, "query": false, "fragment": false}),
        ),
        (
            "https://a.example/x?q=1#f",
            json!({"place": "https://a.example/x", "user_info": false, "query": true, "fragment": true}),
        ),
        (
            "https://a.example/x#f",
            json!({"place": "https://a.example/x", "user_info": false, "query": false, "fragment": true}),
        ),
        // An empty one is one.
        (
            "https://a.example/x#",
            json!({"place": "https://a.example/x", "user_info": false, "query": false, "fragment": true}),
        ),
        // Names, and no secret is in them.
        ("urn:tools#files", json!("urn:tools#files")),
        ("tools#files", json!("tools#files")),
        (
            "u:p@a.example#f",
            json!({"place": "", "user_info": true, "query": false, "fragment": true}),
        ),
        (
            "//u:p@a.example#f",
            json!({"place": "", "user_info": true, "query": false, "fragment": true}),
        ),
        (
            "//u:p@a.example",
            json!({"place": "", "user_info": true, "query": false, "fragment": false}),
        ),
        (
            "10.0.0.1:80/x?q=1",
            json!({"place": "", "user_info": false, "query": true, "fragment": false}),
        ),
        (
            "u:p@a.example/x",
            json!({"place": "", "user_info": true, "query": false, "fragment": false}),
        ),
    ] {
        assert_eq!(place(text), want, "{text}");
    }
}

/// A section written out with its defaults and one that is not there are one, and so are two
/// files with the keys in another order.
#[test]
fn a_default_written_out_is_no_difference() {
    let empty = digest("");
    assert_eq!(empty, attenuo_core::digest::sha256_bytes(b"{}"));
    let written = toml::to_string(&Config::default()).unwrap();
    assert!(written.contains("require_actor_auth"), "{written}");
    assert_eq!(digest(&written), empty);
    assert_eq!(
        digest("[token]\ndpop = \"required\"\nactor_auth = \"secret\"\n"),
        digest("[token]\nactor_auth = \"secret\"\ndpop = \"required\"\n"),
    );
    // The keys of an entry, too.
    let idp = "[[idps]]\nissuer = \"https://idp.example\"\n";
    let written = toml::to_string(&config(idp)).unwrap();
    assert!(written.contains("clock_skew_seconds"), "{written}");
    assert_eq!(digest(&written), digest(idp));
    let provider = |kind: &str, more: &str| {
        digest(&format!(
            "[[upstream_providers]]\nname = \"issues\"\nclient_id = \"attenuo\"\n\
             client_secret_path = \"secret\"\nkind = \"{kind}\"\n{more}"
        ))
    };
    for (kind, written, other) in [
        (
            "oauth",
            "client_auth = \"client_secret_basic\"\n",
            "client_auth = \"client_secret_post\"\n",
        ),
        ("oauth", "pkce = true\n", "pkce = false\n"),
        ("slack", "pkce = false\n", "pkce = true\n"),
        (
            "github",
            "base_url = \"https://github.com\"\n",
            "base_url = \"https://code.example\"\n",
        ),
    ] {
        assert_eq!(provider(kind, written), provider(kind, ""), "{written}");
        assert_ne!(provider(kind, other), provider(kind, ""), "{other}");
    }
    let sign_in = |more: &str| {
        digest(&format!(
            "[[connect.sign_in]]\nname = \"company\"\nidp = \"https://idp.example\"\n\
             client_id = \"pages\"\nclient_secret_path = \"secret\"\n{more}"
        ))
    };
    let scopes = super::super::connect::default_scopes();
    assert_eq!(sign_in(&format!("scopes = {scopes:?}\n")), sign_in(""));
    assert_ne!(sign_in("scopes = [\"openid\", \"more\"]\n"), sign_in(""));
}

/// `[connect] max_connection_days`: no value is not the default written out, since a connection
/// that is there already then ends on another day.
#[test]
fn the_default_days_of_a_connection_written_out_are_a_difference() {
    let days = |more: &str| format!("[connect]\nenabled = true\n{more}");
    let default = crate::config::DEFAULT_MAX_CONNECTION_DAYS;
    let written = days(&format!("max_connection_days = {default}\n"));
    shown(&written, &days(""));
    shown(&written, &days("max_connection_days = 181\n"));
    assert_eq!(digest("[connect]\nenabled = false\n"), digest(""));
}

/// The files `[policy]` names count by their content, and not by their path.
#[test]
fn the_catalog_and_the_schema_count_by_their_text() {
    let at = |path: &str| {
        config(&format!(
            "[policy]\ncatalog_path = \"{path}/c.json\"\nschema_path = \"{path}/s\"\n"
        ))
    };
    let of = |config: &Config, catalog: &str, schema: &str| {
        let files = PolicyFiles {
            catalog: Some(catalog),
            schema: Some(schema),
        };
        start_digest(config, files)
    };
    let (one, two) = (at("one"), at("two"));
    assert_eq!(of(&one, "{}", "s"), of(&two, "{}", "s"));
    assert_ne!(of(&one, "{}", "s"), of(&one, "{ }", "s"));
    assert_ne!(of(&one, "{}", "s"), of(&one, "{}", "t"));
    assert_ne!(of(&one, "x", "y"), of(&one, "y", "x"));
}

/// The digest a start keeps is made with the texts that its policy engine was made from.
#[test]
fn a_start_reads_the_catalog_and_the_schema_into_the_digest() {
    let dir = tempfile::tempdir().unwrap();
    let start = |catalog: &str, comment: &str| {
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let mut config = config("");
        let schema = format!("{}\n{comment}", attenuo_policy::DEFAULT_SCHEMA);
        config.policy.catalog_path = Some(write("catalog.json", catalog));
        config.policy.schema_path = Some(write("base.cedarschema", &schema));
        crate::state::build_engine(&config, &Default::default())
            .unwrap()
            .2
    };
    let one = start(r#"{"files": {"read": {"readonly": true}}}"#, "// one");
    let catalog = start(r#"{"files": {"read": {"readonly": false}}}"#, "// one");
    let schema = start(r#"{"files": {"read": {"readonly": true}}}"#, "// two");
    assert_ne!(one, catalog);
    assert_ne!(one, schema);
    assert_ne!(catalog, schema);
}
