//! One digest of the settings a server reads only at its start (ADR-0037, update of
//! 2026-12-25): the `config` digest of the cluster report (`crate::cluster_status`). A standby
//! whose file differs from the leader's there shows it before it takes over.
//!
//! The digest is over the settings in force, the file with the environment on top, and not over
//! the text of the file. It is the SHA-256 of a canonical JSON object ([`Table`]):
//!
//! - **A key at its default is left out.** So a section written out with its defaults and one
//!   that is not in the file are one, and a later version with one more key gives the same digest
//!   for the same file. A default that changes between two versions does not show.
//! - **No secret is in it.** The digest is shown to admins and kept in the
//!   database, and a short secret could be guessed from it. Only whether one is set is in the
//!   digest. A URL a node sends to or reads from is in it without its user info, its query and its
//!   fragment, which may hold one ([`place`]); its path is in the digest. The names in tokens (an
//!   issuer, an audience, a resource) are public, and in it as they are.
//! - **No path of a file is in it**: nodes may mount the same file in different places. The texts
//!   of the catalog and the schema are in it, each as its SHA-256; of a CA file only whether one
//!   is named.
//! - **What a node may have of its own** is not in it: addresses, listeners, the logs, the metrics,
//!   the store's connection, its bounds and its lease. Of `[store]` it has what the cluster
//!   promises of its records: `replication` and `rollback_reference`. Nor is in it what another
//!   digest of the report has.
//!
//! Each section is taken apart field by field with no `..`: a new key does not compile until
//! someone says here whether it counts. Not so for the sections of which only their being there
//! or their names count (`[audit.sink]`, `[[audit.export]]`, the `notify` sections and
//! `[server.forwarded_client_cert]`), nor for a capability, which is in the digest as tokens hold
//! it, where a member at its default is left out too.

use std::collections::BTreeMap;

use attenuo_policy::ToolAttrs;
use attenuo_proxy::{CredentialConfig, ExtAuthzRoute, UpstreamConfig};
use serde::Serialize;
use serde_json::{json, Value};

use super::{
    ActorTrustConfig, AdminSection, AdminUiSection, ApprovalsSection, AuditSection, AuthzenSection,
    BrokerClientAuth, Config, ConnectSection, ConnectSignIn, DevSection, IdJagCeilingConfig,
    IdpConfig, IssuerSection, LeasesSection, LimitsSection, OAuthDiscoverySection, PolicySection,
    ProxySection, RetentionSection, RootGrant, ServerSection, StoreRollbackReference, StoreSection,
    TenancySection, TenantOverride, TokenBroker, TokenSection, UpstreamProvider,
    UpstreamProviderKind, WagIssuerConfig,
};

/// The texts of the files `[policy]` names, as the policy engine of the start was built from
/// them.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PolicyFiles<'a> {
    /// The text of `catalog_path`.
    pub(crate) catalog: Option<&'a str>,
    /// The text of `schema_path`.
    pub(crate) schema: Option<&'a str>,
}

/// One table of the canonical form: the keys that are not at their default, by name.
#[derive(Default)]
struct Table(BTreeMap<&'static str, Value>);

impl Table {
    /// `key` is `value`, left out when that is `default`.
    fn put<T: Serialize + PartialEq>(&mut self, key: &'static str, value: &T, default: &T) {
        if value != default {
            self.always(key, value);
        }
    }

    /// `key` is `value`, whatever it is.
    fn always<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) {
        // The config was read from TOML, so every map in it has names for keys and nothing here
        // fails. A failure would still show, as text that is no value of the config.
        let value =
            serde_json::to_value(value).unwrap_or_else(|e| json!({ "error": e.to_string() }));
        self.0.insert(key, value);
    }

    /// `key` is `value`, left out when it is `None`.
    fn opt<T: Serialize>(&mut self, key: &'static str, value: Option<&T>) {
        if let Some(value) = value {
            self.always(key, value);
        }
    }

    /// Whether `key` is set, never what it is: a secret, or the path of a file.
    fn set(&mut self, key: &'static str, is_set: bool) {
        if is_set {
            self.always(key, "set");
        }
    }

    /// The SHA-256 of the text of the file `key` names.
    fn text(&mut self, key: &'static str, text: Option<&str>) {
        if let Some(text) = text {
            self.always(key, &attenuo_core::digest::sha256_bytes(text.as_bytes()));
        }
    }

    /// `key` is the section `section`, left out when every key in it is at its default.
    fn section(&mut self, key: &'static str, section: Table) {
        if !section.0.is_empty() {
            self.always(key, &section.0);
        }
    }

    /// `key` is the array of tables `entries`, in the order of the file, left out when it is
    /// empty.
    fn entries<T>(&mut self, key: &'static str, entries: &[T], table: impl Fn(&T) -> Table) {
        if !entries.is_empty() {
            let entries: Vec<_> = entries.iter().map(|e| table(e).0).collect();
            self.always(key, &entries);
        }
    }
}

/// The tables of `entries`, by the names the file gives them.
fn named<T>(
    entries: &BTreeMap<String, T>,
    table: impl Fn(&T) -> Table,
) -> BTreeMap<&str, BTreeMap<&'static str, Value>> {
    let one = entries.iter();
    one.map(|(name, e)| (name.as_str(), table(e).0)).collect()
}

/// The `config` digest of `config`, with the texts of the files its `[policy]` names.
pub(crate) fn start_digest(config: &Config, files: PolicyFiles<'_>) -> String {
    attenuo_core::digest::sha256_json(&canonical(config, files))
}

/// What the digest is made over.
fn canonical(config: &Config, files: PolicyFiles<'_>) -> BTreeMap<&'static str, Value> {
    let Config {
        issuer,
        policy,
        audit,
        upstreams,
        ext_authz,
        admin,
        idps,
        wag_issuers,
        token_brokers,
        connect,
        upstream_providers,
        root_grants,
        dev,
        admin_ui,
        proxy,
        authzen,
        token,
        oauth_discovery,
        approvals,
        leases,
        actor_trust,
        limits,
        tenancy,
        server,
        store,
        // Each node's own.
        metrics: _,
        telemetry: _,
        logging: _,
        source_path: _,
        // Not a key of the file.
        user_connections: _,
        // In the `tls` digest.
        outgoing_tls: _,
        // In the `agents` digest.
        agents: _,
        peps: _,
        // A start refuses the section today.
        encryption: _,
    } = config;
    let mut t = Table::default();
    t.section("server", server_table(server));
    t.section("issuer", issuer_table(issuer));
    t.section("policy", policy_table(policy, files));
    t.section("audit", audit_table(audit));
    t.entries("upstreams", upstreams, upstream_table);
    t.entries("ext_authz", ext_authz, ext_authz_table);
    t.section("admin", admin_table(admin));
    t.entries("idps", idps, idp_table);
    t.entries("wag_issuers", wag_issuers, wag_issuer_table);
    t.entries("token_brokers", token_brokers, token_broker_table);
    if let Some(connect) = connect {
        t.section("connect", connect_table(connect));
    }
    t.entries(
        "upstream_providers",
        upstream_providers,
        upstream_provider_table,
    );
    t.entries("root_grants", root_grants, root_grant_table);
    t.section("dev", dev_table(dev));
    t.section("admin_ui", admin_ui_table(admin_ui));
    t.section("proxy", proxy_table(proxy));
    t.section("authzen", authzen_table(authzen));
    t.section("token", token_table(token));
    t.section("oauth_discovery", oauth_discovery_table(oauth_discovery));
    t.section("approvals", approvals_table(approvals));
    t.section("leases", leases_table(leases));
    t.entries("actor_trust", actor_trust, actor_trust_table);
    t.section("limits", limits_table(limits));
    t.section("store", store_table(store));
    if let Some(tenancy) = tenancy {
        t.section("tenancy", tenancy_table(tenancy));
    }
    t.0
}

/// What of a URL, or of a name that may be one, is in the digest: the text as it is, but for one
/// with user info, a query or a fragment, since each may hold a secret. Of that one: the scheme,
/// the host, the port and the path, and which of the three it has. A text with an `@` or a `?`
/// that is no URL with a host: only that it is there. One with a `#` and neither of them is a name
/// (`urn:tools#files`), and as it is.
fn place(text: &str) -> Value {
    let cut = |place: &str, user_info: bool, query: bool, fragment: bool| {
        json!({
            "place": place,
            "user_info": user_info,
            "query": query,
            "fragment": fragment,
        })
    };
    let Ok(mut url) = reqwest::Url::parse(text) else {
        let (at, query) = (text.contains('@'), text.contains('?'));
        return if at || query {
            cut("", at, query, text.contains('#'))
        } else {
            json!(text)
        };
    };
    let query = url.query().is_some();
    let fragment = url.fragment().is_some();
    if !url.has_host() && text.contains('@') {
        // `user:secret@host` with no scheme parses as a URL of the scheme `user`.
        return cut("", true, query, fragment);
    }
    let user_info = !url.username().is_empty() || url.password().is_some();
    if !query && !user_info && !(fragment && url.has_host()) {
        return json!(text);
    }
    if user_info && (url.set_username("").is_err() || url.set_password(None).is_err()) {
        return cut("", user_info, query, fragment);
    }
    url.set_query(None);
    url.set_fragment(None);
    cut(url.as_str(), user_info, query, fragment)
}

/// Of `[store]`, what the cluster promises of its records whichever node leads: how a commit is
/// replicated, and whether a record of the chain outside the database is required.
fn store_table(section: &StoreSection) -> Table {
    let StoreSection {
        replication,
        rollback_reference,
        // Each node's own: how it reaches the store, and its bounds and its timers there.
        backend: _,
        url: _,
        schema: _,
        password_file: _,
        password_env: _,
        tls: _,
        tls_ca_file: _,
        tls_client_cert_file: _,
        tls_client_key_file: _,
        pool_size: _,
        checkout_timeout_ms: _,
        io_timeout_ms: _,
        lock_timeout_ms: _,
        statement_timeout_ms: _,
        idle_in_transaction_timeout_ms: _,
        transaction_timeout_ms: _,
        max_connection_lifetime_seconds: _,
        node_name: _,
        leader_ttl_seconds: _,
        leader_renew_ms: _,
        leader_margin_ms: _,
        max_clock_skew_ms: _,
        prune_url: _,
        prune_password_file: _,
        prune_password_env: _,
        pod_label: _,
        // Of the command line, for one takeover.
        accept_cluster_digests: _,
    } = section;
    let mut t = Table::default();
    t.opt("replication", replication.as_ref());
    t.put(
        "rollback_reference",
        rollback_reference,
        &StoreRollbackReference::default(),
    );
    t
}

fn server_table(section: &ServerSection) -> Table {
    let ServerSection {
        public_url,
        forwarded_client_cert,
        // Each node's own: where it listens.
        listen: _,
        allow_insecure_http: _,
        // In the `tls` digest.
        tls: _,
    } = section;
    let mut t = Table::default();
    // The one URL clients reach the leader by, whichever node it is. DPoP proofs are checked
    // against it, and with tenancy on it is in the `iss` and the `aud` of the tenants' tokens.
    t.opt("public_url", public_url.as_deref().map(place).as_ref());
    // Whether a node takes certificates from a proxy at all. Which proxies is each node's own:
    // one on the same host, or the ones of its network.
    t.set("forwarded_client_cert", forwarded_client_cert.is_some());
    t
}

fn issuer_table(section: &IssuerSection) -> Table {
    let IssuerSection {
        issuer,
        audience,
        max_depth,
        default_ttl_seconds,
        max_ttl_seconds,
        lease_interval_seconds,
        // In the `keys` digest: the keys these give. The settings of delegated token keys in the
        // last three (`token_signing` and its times) are in no digest. No section takes
        // `"delegated"` yet (`token_signing::ACCEPTED_BY`); once one does, they belong here.
        private_key_pem_path: _,
        previous_key_paths: _,
        previous_audit_key_paths: _,
        vault: _,
        gcp_kms: _,
        pkcs11: _,
        // Each keys reload and each takeover reads it again, so the one of the start may be old.
        dropped_audit_kids: _,
    } = section;
    let d = IssuerSection::default();
    let mut t = Table::default();
    t.put("issuer", issuer, &d.issuer);
    t.put("audience", audience, &d.audience);
    t.put("max_depth", max_depth, &d.max_depth);
    t.put(
        "default_ttl_seconds",
        default_ttl_seconds,
        &d.default_ttl_seconds,
    );
    t.put("max_ttl_seconds", max_ttl_seconds, &d.max_ttl_seconds);
    t.put(
        "lease_interval_seconds",
        lease_interval_seconds,
        &d.lease_interval_seconds,
    );
    t
}

fn policy_table(section: &PolicySection, files: PolicyFiles<'_>) -> Table {
    let PolicySection {
        catalog,
        user_attributes,
        unknown_tools,
        legacy_bare_actions,
        import_annotations,
        track_usage,
        // Paths; the texts of these two are in `files`.
        catalog_path: _,
        schema_path: _,
        // In the `policies` digest.
        policies_path: _,
    } = section;
    let d = PolicySection::default();
    let mut t = Table::default();
    let catalog: BTreeMap<&str, _> = catalog
        .iter()
        .map(|(server, tools)| (server.as_str(), named(tools, tool_table)))
        .collect();
    t.put("catalog", &catalog, &BTreeMap::new());
    t.text("catalog_path", files.catalog);
    t.text("schema_path", files.schema);
    t.put("user_attributes", user_attributes, &d.user_attributes);
    t.put("unknown_tools", unknown_tools, &d.unknown_tools);
    t.put(
        "legacy_bare_actions",
        legacy_bare_actions,
        &d.legacy_bare_actions,
    );
    t.put(
        "import_annotations",
        import_annotations,
        &d.import_annotations,
    );
    t.put("track_usage", track_usage, &d.track_usage);
    t
}

fn tool_table(entry: &ToolAttrs) -> Table {
    let ToolAttrs {
        readonly,
        sensitive,
        destructive,
        output,
        inputs,
        amount,
        destination,
        outbound,
        allow_control_characters,
    } = entry;
    let d = ToolAttrs::default();
    let mut t = Table::default();
    t.put("readonly", readonly, &d.readonly);
    t.put("sensitive", sensitive, &d.sensitive);
    t.opt("destructive", destructive.as_ref());
    t.put("output", output, &d.output);
    t.put("inputs", inputs, &d.inputs);
    t.opt("amount", amount.as_ref());
    t.opt("destination", destination.as_ref());
    t.put("outbound", outbound, &d.outbound);
    t.put(
        "allow_control_characters",
        allow_control_characters,
        &d.allow_control_characters,
    );
    t
}

/// These decide no access. They are in the digest because a standby that takes over with another
/// retention, or without the sink, is the same mistake.
fn audit_table(section: &AuditSection) -> Table {
    let AuditSection {
        checkpoint_every,
        checkpoint_interval_seconds,
        sink,
        retention,
        export,
        // Each node's own: its files, and how it writes and waits.
        sqlite_path: _,
        durability: _,
        wal_checkpoint_seconds: _,
        append_queue_max: _,
        append_timeout_seconds: _,
        allow_network_filesystem: _,
    } = section;
    let d = AuditSection::default();
    let mut t = Table::default();
    t.put("checkpoint_every", checkpoint_every, &d.checkpoint_every);
    t.put(
        "checkpoint_interval_seconds",
        checkpoint_interval_seconds,
        &d.checkpoint_interval_seconds,
    );
    // Where it ships to may be another place in each region, and the entry holds secrets.
    t.set("sink", sink.is_some());
    t.section("retention", retention_table(retention));
    // The names only, for the same reasons. A sink's place in the log is kept by its name.
    let exports: Vec<&str> = export.iter().map(|e| e.name.as_str()).collect();
    t.put("export", &exports, &Vec::new());
    t
}

fn retention_table(section: &RetentionSection) -> Table {
    let RetentionSection {
        prune,
        min_age_seconds,
        batch_rows,
        keep_seconds,
        interval_seconds,
        archive_dir,
        max_entries_per_run,
    } = section;
    let d = RetentionSection::default();
    let mut t = Table::default();
    t.put("prune", prune, &d.prune);
    t.put("min_age_seconds", min_age_seconds, &d.min_age_seconds);
    t.put("batch_rows", batch_rows, &d.batch_rows);
    t.put("keep_seconds", keep_seconds, &d.keep_seconds);
    t.put("interval_seconds", interval_seconds, &d.interval_seconds);
    t.set("archive_dir", archive_dir.is_some());
    t.put(
        "max_entries_per_run",
        max_entries_per_run,
        &d.max_entries_per_run,
    );
    t
}

fn upstream_table(entry: &UpstreamConfig) -> Table {
    let UpstreamConfig {
        name,
        url,
        credential,
        allow_sampling,
        allow_elicitation,
    } = entry;
    let mut t = Table::default();
    t.always("name", name);
    t.always("url", &place(url));
    if let Some(credential) = credential {
        t.always("credential", &credential_table(credential).0);
    }
    t.put("allow_sampling", allow_sampling, &false);
    t.put("allow_elicitation", allow_elicitation, &false);
    t
}

fn credential_table(entry: &CredentialConfig) -> Table {
    let CredentialConfig {
        kind,
        header,
        secret_env,
        secret_path,
        allow_insecure_http,
        broker,
        scope,
        resource,
        audience,
        provider,
    } = entry;
    let mut t = Table::default();
    t.always("kind", kind);
    t.opt("header", header.as_ref());
    // One key for both: a node may read the secret from its environment, another from a file.
    t.set("secret", secret_env.is_some() || secret_path.is_some());
    t.put("allow_insecure_http", allow_insecure_http, &false);
    t.opt("broker", broker.as_ref());
    t.opt("scope", scope.as_ref());
    t.opt("resource", resource.as_deref().map(place).as_ref());
    t.opt("audience", audience.as_deref().map(place).as_ref());
    t.opt("provider", provider.as_ref());
    t
}

fn ext_authz_table(entry: &ExtAuthzRoute) -> Table {
    let ExtAuthzRoute {
        server,
        dpop_url,
        // A digest of a secret, and always set.
        secret_sha256: _,
    } = entry;
    let mut t = Table::default();
    t.always("server", server);
    t.opt("dpop_url", dpop_url.as_deref().map(place).as_ref());
    t
}

fn admin_table(section: &AdminSection) -> Table {
    let AdminSection {
        token,
        serve_on_main_listener,
        // A listener.
        listen: _,
        // In the `operators` digest.
        operators: _,
    } = section;
    let mut t = Table::default();
    t.set("token", token.is_some());
    t.put("serve_on_main_listener", serve_on_main_listener, &false);
    t
}

fn admin_ui_table(section: &AdminUiSection) -> Table {
    let AdminUiSection {
        allow_write,
        // A node may serve the console or not, on a listener of its own.
        enabled: _,
        listen: _,
        allow_public: _,
        tls: _,
        // What decides who gets a role is in the `console_roles` digest, which has `allow_write` too, but only with sign-in on.
        oidc: _,
        scim: _,
    } = section;
    let mut t = Table::default();
    t.put("allow_write", allow_write, &false);
    t
}

fn idp_table(entry: &IdpConfig) -> Table {
    let IdpConfig {
        issuer,
        audience,
        jwks_url,
        ca_pem_path,
        allowed_algs,
        attribute_claims,
        jwks_ttl_seconds,
        clock_skew_seconds,
        client_ids,
        tenant,
        id_jag_ceiling,
        credentials,
        id_token_required_claims,
        user_key_claim,
    } = entry;
    let mut t = Table::default();
    t.always("issuer", &place(issuer));
    t.always("audience", &place(audience));
    t.opt("jwks_url", jwks_url.as_deref().map(place).as_ref());
    t.set("ca_pem_path", ca_pem_path.is_some());
    t.put("allowed_algs", allowed_algs, &super::default_idp_algs());
    t.put(
        "attribute_claims",
        attribute_claims,
        &super::default_attribute_claims(),
    );
    t.put(
        "jwks_ttl_seconds",
        jwks_ttl_seconds,
        &super::default_jwks_ttl(),
    );
    t.put(
        "clock_skew_seconds",
        clock_skew_seconds,
        &super::default_clock_skew(),
    );
    t.put("client_ids", client_ids, &BTreeMap::new());
    t.opt("tenant", tenant.as_ref());
    // There with no key in it, it is not the same as none.
    t.opt(
        "id_jag_ceiling",
        id_jag_ceiling.as_ref().map(|c| ceiling_table(c).0).as_ref(),
    );
    t.put(
        "credentials",
        credentials,
        &super::default_idp_credentials(),
    );
    t.put(
        "id_token_required_claims",
        id_token_required_claims,
        &Vec::new(),
    );
    t.opt("user_key_claim", user_key_claim.as_ref());
    t
}

fn ceiling_table(section: &IdJagCeilingConfig) -> Table {
    let IdJagCeilingConfig { resources, scopes } = section;
    let mut t = Table::default();
    t.put("resources", resources, &BTreeMap::new());
    t.put("scopes", scopes, &BTreeMap::new());
    t
}

fn wag_issuer_table(entry: &WagIssuerConfig) -> Table {
    let WagIssuerConfig {
        profile,
        issuer,
        jwks,
        jwks_url,
        ca_pem_path,
        allowed_algs,
        subject_prefix,
        client_auth,
        platform_client,
        tenant_claim,
        tenant_value,
        capabilities,
        attribute_claims,
        max_assertion_lifetime_seconds,
        max_token_ttl_seconds,
        clock_skew_seconds,
        jwks_ttl_seconds,
        scopes,
        require_dpop,
        requests_per_minute,
    } = entry;
    let mut t = Table::default();
    t.always("profile", profile);
    t.always("issuer", &place(issuer));
    // Public keys.
    t.opt("jwks", jwks.as_ref());
    t.opt("jwks_url", jwks_url.as_deref().map(place).as_ref());
    t.set("ca_pem_path", ca_pem_path.is_some());
    t.put("allowed_algs", allowed_algs, &super::default_wag_algs());
    t.always("subject_prefix", subject_prefix);
    t.always("client_auth", client_auth);
    t.opt("platform_client", platform_client.as_ref());
    t.opt("tenant_claim", tenant_claim.as_ref());
    t.opt("tenant_value", tenant_value.as_ref());
    t.always("capabilities", capabilities);
    t.put("attribute_claims", attribute_claims, &Vec::new());
    t.put(
        "max_assertion_lifetime_seconds",
        max_assertion_lifetime_seconds,
        &super::default_wag_seconds(),
    );
    t.put(
        "max_token_ttl_seconds",
        max_token_ttl_seconds,
        &super::default_wag_seconds(),
    );
    t.put(
        "clock_skew_seconds",
        clock_skew_seconds,
        &super::default_clock_skew(),
    );
    t.put(
        "jwks_ttl_seconds",
        jwks_ttl_seconds,
        &super::default_jwks_ttl(),
    );
    t.opt("scopes", scopes.as_ref());
    t.put("require_dpop", require_dpop, &false);
    t.put("requests_per_minute", requests_per_minute, &0);
    t
}

fn token_broker_table(entry: &TokenBroker) -> Table {
    let TokenBroker {
        name,
        token_url,
        grant,
        assertion_audience,
        idp,
        client_id,
        client_auth,
        max_cache_seconds,
        ca_pem_path,
        subject_token_type,
        // The path of a secret, and always set.
        client_secret_path: _,
    } = entry;
    let mut t = Table::default();
    t.always("name", name);
    t.always("token_url", &place(token_url));
    t.always("grant", grant);
    t.always("assertion_audience", &place(assertion_audience));
    t.always("idp", &place(idp));
    t.always("client_id", client_id);
    t.always("client_auth", client_auth);
    t.put(
        "max_cache_seconds",
        max_cache_seconds,
        &super::DEFAULT_MAX_CACHE_SECONDS,
    );
    t.set("ca_pem_path", ca_pem_path.is_some());
    t.opt("subject_token_type", subject_token_type.as_ref());
    t
}

fn connect_table(section: &ConnectSection) -> Table {
    let ConnectSection {
        enabled,
        max_connection_days,
        sign_in,
    } = section;
    let mut t = Table::default();
    t.put("enabled", enabled, &false);
    // Without a value an older connection keeps the day that is stored with it, so the default
    // written out is not the same as no value.
    t.opt("max_connection_days", max_connection_days.as_ref());
    t.entries("sign_in", sign_in, connect_sign_in_table);
    t
}

fn connect_sign_in_table(entry: &ConnectSignIn) -> Table {
    let ConnectSignIn {
        name,
        idp,
        client_id,
        scopes,
        // The path of a secret, and always set.
        client_secret_path: _,
    } = entry;
    let mut t = Table::default();
    t.always("name", name);
    t.always("idp", &place(idp));
    t.always("client_id", client_id);
    t.put("scopes", scopes, &super::connect::default_scopes());
    t
}

fn upstream_provider_table(entry: &UpstreamProvider) -> Table {
    let UpstreamProvider {
        name,
        kind,
        client_id,
        client_auth,
        authorize_url,
        token_url,
        revoke_url,
        base_url,
        issuer,
        iss_required,
        resource,
        scopes,
        extra_authorize_params,
        pkce,
        ca_pem_path,
        allow_non_expiring,
        // The path of a secret, and always set.
        client_secret_path: _,
    } = entry;
    let url = |url: &Option<String>| url.as_deref().map(place);
    let mut t = Table::default();
    t.always("name", name);
    t.put("kind", kind, &UpstreamProviderKind::default());
    t.always("client_id", client_id);
    // Unset is HTTP Basic.
    let basic = BrokerClientAuth::ClientSecretBasic;
    t.put("client_auth", &client_auth.unwrap_or(basic), &basic);
    t.opt("authorize_url", url(authorize_url).as_ref());
    t.opt("token_url", url(token_url).as_ref());
    t.opt("revoke_url", url(revoke_url).as_ref());
    // Unset is github.com.
    let base_url = base_url.as_ref().filter(|_| {
        let origin = entry.github_origin();
        origin.as_deref() != Some(super::upstream_providers::GITHUB)
    });
    t.opt("base_url", base_url.map(|base| place(base)).as_ref());
    t.opt("issuer", url(issuer).as_ref());
    t.put("iss_required", iss_required, &false);
    t.opt("resource", url(resource).as_ref());
    t.put("scopes", scopes, &Vec::new());
    // The names only: a value is shown nowhere, since a secret may stand in it by mistake.
    let params: Vec<&String> = extra_authorize_params.keys().collect();
    t.put("extra_authorize_params", &params, &Vec::new());
    let default_pkce = kind.sends_pkce();
    t.put("pkce", &pkce.unwrap_or(default_pkce), &default_pkce);
    t.set("ca_pem_path", ca_pem_path.is_some());
    t.put("allow_non_expiring", allow_non_expiring, &false);
    t
}

fn root_grant_table(entry: &RootGrant) -> Table {
    let RootGrant {
        subject,
        issuer,
        agent,
        capabilities,
        attributes,
        may_act,
    } = entry;
    let mut t = Table::default();
    t.opt("subject", subject.as_ref());
    t.always("issuer", &place(issuer));
    t.always("agent", agent);
    t.always("capabilities", capabilities);
    t.put("attributes", attributes, &BTreeMap::new());
    t.opt("may_act", may_act.as_ref());
    t
}

fn dev_table(section: &DevSection) -> Table {
    let DevSection {
        allow_root_mint,
        allow_root_mint_off_loopback,
    } = section;
    let mut t = Table::default();
    t.put("allow_root_mint", allow_root_mint, &false);
    t.put(
        "allow_root_mint_off_loopback",
        allow_root_mint_off_loopback,
        &false,
    );
    t
}

fn proxy_table(section: &ProxySection) -> Table {
    let ProxySection {
        stream_recheck_seconds,
        require_listed_tools,
        max_upstream_body_bytes,
        max_request_body_bytes,
        session_ttl_seconds,
        max_sessions,
        max_sessions_per_principal,
        max_streams,
        max_streams_per_principal,
        record_window_seconds,
        record_window_max_keys,
        list_filter,
        upstream_connect_timeout_seconds,
        upstream_response_timeout_seconds,
    } = section;
    let d = ProxySection::default();
    let mut t = Table::default();
    t.put(
        "stream_recheck_seconds",
        stream_recheck_seconds,
        &d.stream_recheck_seconds,
    );
    t.put(
        "require_listed_tools",
        require_listed_tools,
        &d.require_listed_tools,
    );
    t.put(
        "max_upstream_body_bytes",
        max_upstream_body_bytes,
        &d.max_upstream_body_bytes,
    );
    t.put(
        "max_request_body_bytes",
        max_request_body_bytes,
        &d.max_request_body_bytes,
    );
    t.put(
        "session_ttl_seconds",
        session_ttl_seconds,
        &d.session_ttl_seconds,
    );
    t.put("max_sessions", max_sessions, &d.max_sessions);
    t.put(
        "max_sessions_per_principal",
        max_sessions_per_principal,
        &d.max_sessions_per_principal,
    );
    t.put("max_streams", max_streams, &d.max_streams);
    t.put(
        "max_streams_per_principal",
        max_streams_per_principal,
        &d.max_streams_per_principal,
    );
    t.put(
        "record_window_seconds",
        record_window_seconds,
        &d.record_window_seconds,
    );
    t.put(
        "record_window_max_keys",
        record_window_max_keys,
        &d.record_window_max_keys,
    );
    t.put("list_filter", list_filter, &d.list_filter);
    t.put(
        "upstream_connect_timeout_seconds",
        upstream_connect_timeout_seconds,
        &d.upstream_connect_timeout_seconds,
    );
    t.put(
        "upstream_response_timeout_seconds",
        upstream_response_timeout_seconds,
        &d.upstream_response_timeout_seconds,
    );
    t
}

fn authzen_table(section: &AuthzenSection) -> Table {
    let AuthzenSection {
        allow_unsigned_chain,
        max_batch,
        diagnostics,
    } = section;
    let d = AuthzenSection::default();
    let mut t = Table::default();
    t.put(
        "allow_unsigned_chain",
        allow_unsigned_chain,
        &d.allow_unsigned_chain,
    );
    t.put("max_batch", max_batch, &d.max_batch);
    t.put("diagnostics", diagnostics, &d.diagnostics);
    t
}

fn token_table(section: &TokenSection) -> Table {
    let TokenSection {
        require_actor_auth,
        actor_auth,
        dpop,
        dpop_max_age_seconds,
        dpop_future_skew_seconds,
        dpop_replay_capacity,
        dpop_nonce,
        client_assertion_max_lifetime_seconds,
        client_assertion_clock_skew_seconds,
        tls_client_certificate_bound_access_tokens,
        resource_indicators,
    } = section;
    let d = TokenSection::default();
    let mut t = Table::default();
    t.put(
        "require_actor_auth",
        require_actor_auth,
        &d.require_actor_auth,
    );
    t.put("actor_auth", actor_auth, &d.actor_auth);
    t.put("dpop", dpop, &d.dpop);
    t.put(
        "dpop_max_age_seconds",
        dpop_max_age_seconds,
        &d.dpop_max_age_seconds,
    );
    t.put(
        "dpop_future_skew_seconds",
        dpop_future_skew_seconds,
        &d.dpop_future_skew_seconds,
    );
    t.put(
        "dpop_replay_capacity",
        dpop_replay_capacity,
        &d.dpop_replay_capacity,
    );
    t.put("dpop_nonce", dpop_nonce, &d.dpop_nonce);
    t.put(
        "client_assertion_max_lifetime_seconds",
        client_assertion_max_lifetime_seconds,
        &d.client_assertion_max_lifetime_seconds,
    );
    t.put(
        "client_assertion_clock_skew_seconds",
        client_assertion_clock_skew_seconds,
        &d.client_assertion_clock_skew_seconds,
    );
    t.put(
        "tls_client_certificate_bound_access_tokens",
        tls_client_certificate_bound_access_tokens,
        &d.tls_client_certificate_bound_access_tokens,
    );
    t.put(
        "resource_indicators",
        resource_indicators,
        &d.resource_indicators,
    );
    t
}

fn oauth_discovery_table(section: &OAuthDiscoverySection) -> Table {
    let OAuthDiscoverySection {
        mode,
        resource_name,
        resource_documentation,
    } = section;
    let d = OAuthDiscoverySection::default();
    let mut t = Table::default();
    t.put("mode", mode, &d.mode);
    t.opt("resource_name", resource_name.as_ref());
    t.opt(
        "resource_documentation",
        resource_documentation.as_deref().map(place).as_ref(),
    );
    t
}

fn approvals_table(section: &ApprovalsSection) -> Table {
    let ApprovalsSection {
        ttl_seconds,
        client_id,
        allow_unset_client_id,
        decline_blocks_retry_seconds,
        notify,
    } = section;
    let d = ApprovalsSection::default();
    let mut t = Table::default();
    t.put("ttl_seconds", ttl_seconds, &d.ttl_seconds);
    t.opt("client_id", client_id.as_ref());
    t.put(
        "allow_unset_client_id",
        allow_unset_client_id,
        &d.allow_unset_client_id,
    );
    t.put(
        "decline_blocks_retry_seconds",
        decline_blocks_retry_seconds,
        &d.decline_blocks_retry_seconds,
    );
    // Its URL and headers may hold secrets.
    t.set("notify", notify.is_some());
    t
}

fn leases_table(section: &LeasesSection) -> Table {
    let LeasesSection {
        retention_seconds,
        session_retention_seconds,
        run_state_retention_seconds,
        user_window_retention_seconds,
        maintenance_interval_seconds,
        maintenance_batch_rows,
        maintenance_max_passes,
        notify,
    } = section;
    let d = LeasesSection::default();
    let mut t = Table::default();
    t.put("retention_seconds", retention_seconds, &d.retention_seconds);
    t.put(
        "session_retention_seconds",
        session_retention_seconds,
        &d.session_retention_seconds,
    );
    t.put(
        "run_state_retention_seconds",
        run_state_retention_seconds,
        &d.run_state_retention_seconds,
    );
    t.put(
        "user_window_retention_seconds",
        user_window_retention_seconds,
        &d.user_window_retention_seconds,
    );
    t.put(
        "maintenance_interval_seconds",
        maintenance_interval_seconds,
        &d.maintenance_interval_seconds,
    );
    t.put(
        "maintenance_batch_rows",
        maintenance_batch_rows,
        &d.maintenance_batch_rows,
    );
    t.put(
        "maintenance_max_passes",
        maintenance_max_passes,
        &d.maintenance_max_passes,
    );
    // As that of the approvals.
    t.set("notify", notify.is_some());
    t
}

fn actor_trust_table(entry: &ActorTrustConfig) -> Table {
    let ActorTrustConfig {
        issuer,
        jwks_url,
        spiffe_trust_domain,
        spiffe_bundle_url,
        ca_pem_path,
        audience,
        subject_to_agent,
        allowed_algs,
        jwks_ttl_seconds,
        clock_skew_seconds,
        token_types,
    } = entry;
    let mut t = Table::default();
    t.opt("issuer", issuer.as_deref().map(place).as_ref());
    t.opt("jwks_url", jwks_url.as_deref().map(place).as_ref());
    t.opt("spiffe_trust_domain", spiffe_trust_domain.as_ref());
    t.opt(
        "spiffe_bundle_url",
        spiffe_bundle_url.as_deref().map(place).as_ref(),
    );
    t.set("ca_pem_path", ca_pem_path.is_some());
    t.always("audience", &place(audience));
    t.put(
        "subject_to_agent",
        subject_to_agent,
        &super::SubjectToAgent::default(),
    );
    t.put("allowed_algs", allowed_algs, &super::default_idp_algs());
    t.put(
        "jwks_ttl_seconds",
        jwks_ttl_seconds,
        &super::default_jwks_ttl(),
    );
    t.put(
        "clock_skew_seconds",
        clock_skew_seconds,
        &super::default_clock_skew(),
    );
    t.opt("token_types", token_types.as_ref());
    t
}

fn limits_table(section: &LimitsSection) -> Table {
    let LimitsSection {
        max_in_flight,
        max_body_values,
        long_body_rooms,
        max_decisions_at_once,
        decision_wait_seconds,
        header_read_timeout_seconds,
        request_body_timeout_seconds,
        request_timeout_seconds,
        token_requests_per_minute,
        token_unauthenticated_requests_per_minute,
        admin_failed_auth_per_minute,
        mcp_requests_per_minute,
        authzen_search_requests_per_minute,
        tenant_reloads_per_minute,
        upstream_messages_per_minute,
        rate_limit_max_keys,
    } = section;
    let d = LimitsSection::default();
    let mut t = Table::default();
    t.put("max_in_flight", max_in_flight, &d.max_in_flight);
    t.put("max_body_values", max_body_values, &d.max_body_values);
    t.put("long_body_rooms", long_body_rooms, &d.long_body_rooms);
    t.opt("max_decisions_at_once", max_decisions_at_once.as_ref());
    t.put(
        "decision_wait_seconds",
        decision_wait_seconds,
        &d.decision_wait_seconds,
    );
    t.put(
        "header_read_timeout_seconds",
        header_read_timeout_seconds,
        &d.header_read_timeout_seconds,
    );
    t.put(
        "request_body_timeout_seconds",
        request_body_timeout_seconds,
        &d.request_body_timeout_seconds,
    );
    t.put(
        "request_timeout_seconds",
        request_timeout_seconds,
        &d.request_timeout_seconds,
    );
    t.put(
        "token_requests_per_minute",
        token_requests_per_minute,
        &d.token_requests_per_minute,
    );
    t.put(
        "token_unauthenticated_requests_per_minute",
        token_unauthenticated_requests_per_minute,
        &d.token_unauthenticated_requests_per_minute,
    );
    t.put(
        "admin_failed_auth_per_minute",
        admin_failed_auth_per_minute,
        &d.admin_failed_auth_per_minute,
    );
    t.put(
        "mcp_requests_per_minute",
        mcp_requests_per_minute,
        &d.mcp_requests_per_minute,
    );
    t.put(
        "authzen_search_requests_per_minute",
        authzen_search_requests_per_minute,
        &d.authzen_search_requests_per_minute,
    );
    t.put(
        "tenant_reloads_per_minute",
        tenant_reloads_per_minute,
        &d.tenant_reloads_per_minute,
    );
    t.put(
        "upstream_messages_per_minute",
        upstream_messages_per_minute,
        &d.upstream_messages_per_minute,
    );
    t.put(
        "rate_limit_max_keys",
        rate_limit_max_keys,
        &d.rate_limit_max_keys,
    );
    t
}

fn tenancy_table(section: &TenancySection) -> Table {
    let TenancySection {
        egress_allow,
        max_in_flight,
        rate_limit_max_keys,
        replay_capacity,
        audit_queue_max,
        max_live_leases,
        max_pending_approvals,
        max_policy_bytes,
        max_policy_checks,
        max_sessions,
        max_streams,
        overrides,
        // In the digests of the guard, of the tenants and of their keys, which are there only
        // with tenancy on.
        enabled: _,
        directory: _,
        guard_policies: _,
        keys_directory: _,
        vault: _,
        // Nodes may differ: the addresses around each, what is known of the kernel each runs on,
        // and what one start is told to accept.
        own_addresses: _,
        allow_unprotected_hardlinks: _,
        guard_allow_empty: _,
        // Counts on SQLite only, where there is no cluster.
        dropped_audit_kids: _,
        reuse_names: _,
        // The report compares these with the leader's by itself.
        imports: _,
    } = section;
    let d = TenancySection::default();
    let mut t = Table::default();
    t.put("egress_allow", egress_allow, &d.egress_allow);
    t.opt("max_in_flight", max_in_flight.as_ref());
    t.opt("rate_limit_max_keys", rate_limit_max_keys.as_ref());
    t.opt("replay_capacity", replay_capacity.as_ref());
    t.opt("audit_queue_max", audit_queue_max.as_ref());
    t.opt("max_live_leases", max_live_leases.as_ref());
    t.opt("max_pending_approvals", max_pending_approvals.as_ref());
    t.put("max_policy_bytes", max_policy_bytes, &d.max_policy_bytes);
    t.put("max_policy_checks", max_policy_checks, &d.max_policy_checks);
    t.opt("max_sessions", max_sessions.as_ref());
    t.opt("max_streams", max_streams.as_ref());
    let overrides = named(overrides, override_table);
    t.put("overrides", &overrides, &BTreeMap::new());
    t
}

fn override_table(entry: &TenantOverride) -> Table {
    let TenantOverride {
        max_in_flight,
        rate_limit_max_keys,
        replay_capacity,
        audit_queue_max,
        max_live_leases,
        max_pending_approvals,
        max_policy_bytes,
        max_policy_checks,
        max_sessions,
        max_streams,
    } = entry;
    let mut t = Table::default();
    t.opt("max_in_flight", max_in_flight.as_ref());
    t.opt("rate_limit_max_keys", rate_limit_max_keys.as_ref());
    t.opt("replay_capacity", replay_capacity.as_ref());
    t.opt("audit_queue_max", audit_queue_max.as_ref());
    t.opt("max_live_leases", max_live_leases.as_ref());
    t.opt("max_pending_approvals", max_pending_approvals.as_ref());
    t.opt("max_policy_bytes", max_policy_bytes.as_ref());
    t.opt("max_policy_checks", max_policy_checks.as_ref());
    t.opt("max_sessions", max_sessions.as_ref());
    t.opt("max_streams", max_streams.as_ref());
    t
}

#[cfg(test)]
#[path = "start_digest_tests.rs"]
mod tests;
