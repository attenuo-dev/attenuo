//! What leaves the server of a tenant's files (`crate::tenancy::digests`): no SHA-256 of a file
//! that holds a secret, in no form, and values that stay the same for the same files on one
//! store.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use sha2::Digest as _;
use tracing_subscriber::layer::SubscriberExt as _;

use super::*;
use crate::tenancy::routes::routes_tests::proxy_tests::Logged;
use crate::tenancy::spec;

const POLICY: &str = "permit(principal, action, resource);\n";

/// The secret files of [`Fixture::tenant_with_secrets`], as the tenant's digest names them.
const SECRET_FILES: [&str; 7] = [
    "secrets/approvals",
    "secrets/broker",
    "secrets/hmac",
    "secrets/leases",
    "secrets/sink.key",
    "secrets/token",
    "secrets/upstream",
];

/// Its other files.
const OTHER_FILES: [&str; 3] = ["policy.cedar", "sink.pem", "tenant.toml"];

impl Fixture {
    /// A fixture whose tenants may name this host, where nothing answers.
    fn with_loopback() -> Self {
        let mut f = Self::new();
        let tenancy = f.config.tenancy.as_mut().unwrap();
        tenancy.egress_allow.push("127.0.0.1/32".into());
        f
    }

    fn in_tenant(&self, tenant: &str, name: &str) -> PathBuf {
        self.root.join("tenants").join(tenant).join(name)
    }

    /// Write `text` to the file `name` of `tenant`, open to its owner only.
    fn put(&self, tenant: &str, name: &str, text: &str) {
        let path = self.in_tenant(tenant, name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// `tenant` with a secret in every field that names one, each file with its own content
    /// (the names of [`SECRET_FILES`], repeated, but for the client key).
    fn tenant_with_secrets(&self, tenant: &str, enabled: bool) {
        for name in SECRET_FILES {
            self.put(tenant, name, &format!("{}\n", name.repeat(3)));
        }
        let cert = self.in_tenant(tenant, "sink.pem");
        if !cert.exists() {
            let made = rcgen::generate_simple_self_signed(["sink.test".to_owned()]).unwrap();
            std::fs::write(&cert, made.cert.pem()).unwrap();
            let key = made.signing_key.serialize_pem();
            std::fs::write(self.root.join("sink.key"), key).unwrap();
        }
        let key = std::fs::read_to_string(self.root.join("sink.key")).unwrap();
        self.put(tenant, "secrets/sink.key", &key);
        std::fs::write(self.in_tenant(tenant, "policy.cedar"), POLICY).unwrap();
        let toml = format!(
            r#"enabled = {enabled}

[policy]
policies_path = "policy.cedar"
unknown_tools = "allow"

[[operators]]
name = "admin-op"
token_sha256 = "{operator}"
role = "admin"

[[idps]]
issuer = "https://127.0.0.1:9/idp"
jwks_url = "https://127.0.0.1:9/jwks"

[[token_brokers]]
name = "corp"
token_url = "https://127.0.0.1:9/token"
grant = "jwt_bearer"
assertion_audience = "https://127.0.0.1:9/realm"
idp = "https://127.0.0.1:9/idp"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "secrets/broker"

[[upstreams]]
name = "jira"
url = "https://127.0.0.1:9/jira"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira.read"

[[upstreams]]
name = "github"
url = "https://127.0.0.1:9/github"

[upstreams.credential]
kind = "bearer"
secret_path = "secrets/upstream"

[approvals.notify]
url = "https://127.0.0.1:9/approvals"
secret_path = "secrets/approvals"

[leases.notify]
url = "https://127.0.0.1:9/leases"
secret_path = "secrets/leases"

[[audit.export]]
name = "siem"
format = "webhook"
url = "https://127.0.0.1:9/siem"
token_path = "secrets/token"
hmac_secret_path = "secrets/hmac"
client_cert_pem_path = "sink.pem"
client_key_pem_path = "secrets/sink.key"
"#,
            operator = sha256_hex(&tenant_admin(tenant)),
        );
        std::fs::write(self.in_tenant(tenant, spec::TENANT_FILE), toml).unwrap();
    }

    /// The SHA-256 of each file of [`tenant_with_secrets`](Self::tenant_with_secrets) as it is
    /// now, `tenant.toml` first, then by name.
    fn plain(&self, tenant: &str) -> Vec<(&'static str, [u8; 32])> {
        let mut names: Vec<&str> = SECRET_FILES.into_iter().chain(OTHER_FILES).collect();
        names.sort_by_key(|n| (*n != spec::TENANT_FILE, *n));
        let sha = |name| sha2::Sha256::digest(std::fs::read(self.in_tenant(tenant, name)).unwrap());
        names.into_iter().map(|n| (n, sha(n).into())).collect()
    }
}

/// The digest of `files` in the two forms that hold the SHA-256 of a secret: with and without the
/// kind of each value.
fn over_plain(files: &[(&str, [u8; 32])]) -> [[u8; 32]; 2] {
    [("attenuo-tenant-v1", ""), ("attenuo-tenant-v2", "sha256 ")].map(|(label, kind)| {
        let mut h = sha2::Sha256::new();
        h.update(format!("{label}\n"));
        for (name, sha) in files {
            let line = format!("{}:{name} {kind}{}\n", name.len(), hex::encode(sha));
            h.update(line);
        }
        h.finalize().into()
    })
}

/// What must be nowhere outside the process, each with what it is: the SHA-256 of each secret
/// file of `tenant` as it is now, and of the secret in it, and each digest of the tenant made
/// over them; as bytes, in hex and in base64.
#[derive(Default)]
struct Forbidden(Vec<(String, Vec<u8>)>);

impl Forbidden {
    fn add(&mut self, f: &Fixture, tenant: &str) {
        let files = f.plain(tenant);
        let mut digests: Vec<(String, [u8; 32])> = Vec::new();
        for (name, sha) in files.iter().filter(|(n, _)| SECRET_FILES.contains(n)) {
            digests.push((format!("{tenant}/{name}"), *sha));
            let text = std::fs::read_to_string(f.in_tenant(tenant, name)).unwrap();
            let secret = sha2::Sha256::digest(text.trim_end()).into();
            digests.push((format!("the secret in {tenant}/{name}"), secret));
        }
        for sum in over_plain(&files) {
            digests.push((format!("the digest of {tenant}"), sum));
        }
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
        for (what, sha) in digests {
            let forms = [
                sha.to_vec(),
                hex::encode(sha).into_bytes(),
                hex::encode_upper(sha).into_bytes(),
                STANDARD_NO_PAD.encode(sha).into_bytes(),
                URL_SAFE_NO_PAD.encode(sha).into_bytes(),
                format!("{sha:?}").into_bytes(),
            ];
            self.0.extend(forms.map(|form| (what.clone(), form)));
        }
    }

    /// One pass over `text`, which can be long: the forms are found by their first bytes.
    #[track_caller]
    fn not_in(&self, outlet: &str, text: impl AsRef<[u8]>) {
        const HEAD: usize = 8;
        let text = text.as_ref();
        assert!(!text.is_empty(), "{outlet} is empty");
        let mut by_head: BTreeMap<&[u8], Vec<&(String, Vec<u8>)>> = BTreeMap::new();
        for form in &self.0 {
            by_head.entry(&form.1[..HEAD]).or_default().push(form);
        }
        for (at, head) in text.windows(HEAD).enumerate() {
            for (what, form) in by_head.get(head).into_iter().flatten() {
                assert!(!text[at..].starts_with(form), "{outlet} holds {what}");
            }
        }
    }
}

/// `tenant`'s entry of `GET /admin/tenants` or of a tenants reload.
fn entry<'a>(body: &'a Value, tenant: &str) -> &'a Value {
    let all = body["tenants"].as_array().unwrap();
    all.iter().find(|t| t["name"] == tenant).unwrap()
}

/// `tenant:<tenant>` in the set `of` of `GET /admin/cluster`.
async fn cluster_digest(s: &Server, of: &str, tenant: &str) -> String {
    let (status, body) = s.send("GET", "/admin/cluster", &platform(), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let digest = &body[of]["digests"][format!("tenant:{tenant}")];
    digest
        .as_str()
        .unwrap_or_else(|| panic!("{of}: {body}"))
        .to_owned()
}

impl Server {
    /// That the record the answer `body` names, in the chain of `chain`, holds the digest of
    /// `args`: the arguments of an admin record are kept as that digest alone.
    #[track_caller]
    fn records_as_arguments(&self, body: &Value, chain: &TenantId, tool: &str, args: Value) {
        let audit = self.state.unscoped_audit();
        let all = audit.chain_range(chain, 1, 10_000).unwrap();
        let mut found = all
            .iter()
            .filter(|e| body["audit_id"] == json!(e.record.id));
        let record = &found.next().expect("the answer's record").record;
        let call = attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, tool, args);
        assert_eq!(record.arguments_digest, call.arguments_digest(), "{tool}");
    }
}

/// Where the spans of this process go: a collector on this host that keeps what it is sent.
#[cfg(feature = "otel")]
struct Traces {
    /// `[telemetry]` of a server that sends them there.
    section: crate::telemetry::TelemetrySection,
    provider: opentelemetry_sdk::trace::SdkTracerProvider,
    got: Arc<std::sync::Mutex<Vec<u8>>>,
}

#[cfg(feature = "otel")]
impl Traces {
    async fn start() -> Self {
        use crate::telemetry::{otlp_exporter, tracer_provider, TelemetrySection};
        let got: Arc<std::sync::Mutex<Vec<u8>>> = Arc::default();
        let keep = Arc::clone(&got);
        let app = axum::Router::new().route(
            "/v1/traces",
            axum::routing::post(move |body: axum::body::Bytes| async move {
                keep.lock().unwrap().extend_from_slice(&body);
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut section = TelemetrySection {
            enabled: true,
            otlp_endpoint: format!("http://{}", listener.local_addr().unwrap()),
            ..Default::default()
        };
        section.traces.sample_ratio = 1.0;
        tokio::spawn(async move { axum::serve(listener, app).await });
        let settings = section.resolve_with(&|_| None).unwrap().unwrap();
        let here = tokio::runtime::Handle::current();
        let exporter = otlp_exporter(&settings, here.clone()).unwrap();
        let provider = tracer_provider(&settings, exporter, Arc::default(), here);
        Self {
            section,
            provider,
            got,
        }
    }

    /// All that the collector was sent, once every span that ended is.
    async fn all(&self) -> Vec<u8> {
        let provider = self.provider.clone();
        let flushed = tokio::task::spawn_blocking(move || provider.force_flush()).await;
        flushed.unwrap().unwrap();
        self.got.lock().unwrap().clone()
    }
}

/// Set in the process of its own that [`every_way_out`] runs in.
const OUTLETS: &str = "ATTENUO_TEST_OUTLETS_OF_FILE_DIGESTS";

/// [`every_way_out`], in a process of its own: a log and an exporter of a whole process, every
/// thread of it, are set once.
#[test]
fn nothing_that_leaves_the_server_holds_the_sha256_of_a_secret_file() {
    if std::env::var_os(OUTLETS).is_some() {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        let runtime = runtime.worker_threads(2).enable_all().build().unwrap();
        runtime.block_on(every_way_out());
        return;
    }
    let module = module_path!().split_once("::").unwrap().1;
    let name = "nothing_that_leaves_the_server_holds_the_sha256_of_a_secret_file";
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("{module}::{name}"), "--exact", "--nocapture"])
        .env(OUTLETS, "1")
        .env("RUST_LOG", "trace")
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "it did not run: {text}");
}

/// Every way out of the server while a tenant with a secret of each kind starts, decides, calls
/// an upstream, reloads, is refused, is retired and is refused again: the answers of the API,
/// the log of every thread at its finest level, the exported traces, the metrics, `Debug`, and
/// the whole of the store's files.
async fn every_way_out() {
    let logged = Logged::default();
    let writer = logged.clone();
    let log = crate::logging::layer(crate::logging::LogFormat::Text, false, move || {
        writer.clone()
    });
    let subscriber = tracing_subscriber::registry().with(log);
    #[cfg(feature = "otel")]
    let traces = Traces::start().await;
    #[cfg(feature = "otel")]
    let subscriber = subscriber.with(crate::telemetry::layer(&traces.provider));
    tracing::subscriber::set_global_default(subscriber).unwrap();
    #[allow(unused_mut)]
    let mut f = Fixture::with_loopback();
    #[cfg(feature = "otel")]
    f.config.telemetry.clone_from(&traces.section);
    f.tenant_with_secrets("acme", true);
    let mut forbidden = Forbidden::default();
    forbidden.add(&f, "acme");
    let s = f.start();
    assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
    let own = tenant_admin("acme");
    let policies = "/t/acme/admin/policies/reload";

    let all = |forbidden: &Forbidden, step: &str, answers: Vec<(StatusCode, Value)>| {
        for (status, body) in answers {
            forbidden.not_in(&format!("{step}: an answer {status}"), body.to_string());
        }
    };
    let reads = || async {
        let mut out = Vec::new();
        for path in ["/admin/tenants", "/admin/cluster"] {
            let (status, body) = s.send("GET", path, &platform(), "").await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            out.push((status, body));
        }
        out
    };
    let whoami = || async {
        let answer = s.send("GET", "/t/acme/admin/whoami", &own, "").await;
        let log = logged.lines("");
        let end = log[log.len().saturating_sub(20)..].join("\n");
        assert_eq!(answer.0, StatusCode::OK, "{}\n{end}", answer.1);
        answer
    };

    // As it started. Each file is listed, those with a secret as such.
    let answers = reads().await;
    let files = entry(&answers[0].1, "acme")["files"].as_array().unwrap();
    let plain = f.plain("acme");
    assert_eq!(files.len(), plain.len());
    for (file, (name, sha)) in files.iter().zip(&plain) {
        if SECRET_FILES.contains(name) {
            let value = file["hmac_sha256"].as_str().unwrap();
            assert_eq!(value.len(), 64);
            let want = json!({ "name": name, "secret": true, "hmac_sha256": value });
            assert_eq!(*file, want);
        } else {
            assert_eq!(*file, json!({ "name": name, "sha256": hex::encode(sha) }));
        }
    }
    all(&forbidden, "as it started", answers);
    // Its state is built at its first request, from the files the start checked.
    all(&forbidden, "its first request", vec![whoami().await]);

    // A decision, and requests to the upstream with a secret: a list, which nothing answers,
    // and a call of a tool that was not listed.
    let acme = crate::tenancy::guard::guard_tests::tenant(&s.state, "acme").await;
    let user = crate::tenancy::guard::guard_tests::mint_root(&s.state, &acme);
    drop(acme);
    let ask = json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read"},
        "resource": {"type": "tool", "id": "github/read", "properties": {"server": "github"}},
        "context": {"input": {}},
    });
    let path = "/t/acme/access/v1/evaluation";
    let decided = s.send("POST", path, &user, &ask.to_string()).await;
    assert_eq!(
        (decided.0, &decided.1["decision"]),
        (StatusCode::OK, &json!(true)),
        "{}",
        decided.1
    );
    let mut answers = vec![decided];
    for (method, params) in [
        ("tools/list", json!({})),
        ("tools/call", json!({ "name": "read", "arguments": {} })),
    ] {
        let ask = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let ask = ask.to_string();
        answers.push(s.send("POST", "/t/acme/mcp/github", &user, &ask).await);
    }
    assert_eq!(answers[1].0, StatusCode::BAD_GATEWAY, "{}", answers[1].1);
    all(&forbidden, "a decision and two requests", answers);

    // Its own policy reload, one that changes the policies.
    let previous = entry(&reads().await[0].1, "acme")["digest"].clone();
    std::fs::write(f.in_tenant("acme", "policy.cedar"), format!("{POLICY}//\n")).unwrap();
    forbidden.add(&f, "acme");
    let (status, body) = s.send("POST", policies, &own, "").await;
    assert_eq!(
        (status, &body["changed"]),
        (StatusCode::OK, &json!(true)),
        "{body}"
    );
    let shown = entry(&reads().await[0].1, "acme")["digest"].clone();
    assert_eq!(body["digest"], shown);
    let args = json!({
        "tenant": "acme",
        "path": "policy.cedar",
        "sha256": body["sha256"],
        "digest": shown,
        "previous_digest": previous,
        "changed": true,
        "policy_ids": body["policy_ids"],
    });
    s.records_as_arguments(&body, &tenant_id("acme"), "admin.policies.reload", args);
    all(&forbidden, "a policy reload", vec![(status, body)]);

    // A secret that changed on disk refuses the next one, once the state is built again.
    whoami().await;
    f.put("acme", "secrets/token", "another-token-of-the-sink");
    forbidden.add(&f, "acme");
    let refused = s.send("POST", policies, &own, "").await;
    assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
    all(&forbidden, "a refused policy reload", vec![refused]);
    all(&forbidden, "a secret changed on disk", reads().await);
    let body = s.reload().await;
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    let args = json!({
        "changes": body["changes"],
        "digests": { "acme": entry(&body, "acme")["digest"] },
    });
    s.records_as_arguments(&body, &TenantId::platform(), "admin.tenants.reload", args);
    all(&forbidden, "a tenants reload", vec![(StatusCode::OK, body)]);
    // The reload started the tenant's export again, with the new token, and the next one stops
    // it at once: its thread is given the time to send what the log holds and be refused.
    let waited = std::time::Instant::now();
    while logged.lines("audit_export").is_empty() {
        let log = logged.lines("").join("\n");
        assert!(
            waited.elapsed().as_secs() < 60,
            "no line of the export: {log}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let spec = s.state.tenants().others().entries["acme"].spec.clone();
    forbidden.not_in(
        "Debug",
        format!("{spec:?} {:#?}", spec.as_ref().unwrap().files),
    );

    // Its name retired and refused.
    f.tenant_with_secrets("acme", false);
    forbidden.add(&f, "acme");
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    f.tenant_with_secrets("acme", true);
    forbidden.add(&f, "acme");
    let body = s.reload().await;
    assert_eq!(body["changes"]["refused"][0]["name"], "acme", "{body}");
    all(&forbidden, "a retired name", vec![(StatusCode::OK, body)]);
    all(&forbidden, "a retired name", reads().await);

    forbidden.not_in("the metrics", s.state.metrics.render());
    #[cfg(feature = "otel")]
    {
        let sent = traces.all().await;
        for span in ["mcp.request", "attenuo.decide", "attenuo.upstream"] {
            let found = sent.windows(span.len()).any(|w| w == span.as_bytes());
            assert!(found, "no span {span} was exported");
        }
        forbidden.not_in("the exported traces", sent);
    }
    drop(s);
    // The export of the tenant's log runs on a thread of its own: its lines are here too.
    assert!(!logged.lines("audit_export").is_empty());
    forbidden.not_in("the log", logged.lines("").join("\n"));
    let mut stored = 0;
    for file in std::fs::read_dir(f.root.join("store")).unwrap() {
        let path = file.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        stored += bytes.len();
        if !bytes.is_empty() {
            forbidden.not_in(&path.display().to_string(), bytes);
        }
    }
    assert!(stored > 4096, "the store was read");
}

/// The digests of one tenant are the same in memory, on disk and in every answer, after a
/// restart and after a change of the issuer's key; and they are not the ones made over the
/// SHA-256 of its secrets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_shown_digests_outlive_a_restart_and_a_change_of_the_issuers_key() {
    let mut f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let mut seen: Vec<(Value, Value)> = Vec::new();
    for step in ["the first start", "a restart", "another issuer key"] {
        if step == "another issuer key" {
            let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
                issuer: "https://attenuo.example".into(),
                audience: "attenuo".into(),
                max_depth: 4,
                default_ttl: time::Duration::minutes(5),
            });
            let new = f.root.join("issuer-2.pem");
            std::fs::write(&new, key.private_key_pem()).unwrap();
            let old = f.config.issuer.private_key_pem_path.replace(new).unwrap();
            f.config.issuer.previous_key_paths = vec![old];
        }
        let s = f.start();
        let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
        let acme = entry(&body, "acme");
        for of in ["in_memory", "files"] {
            assert_eq!(
                cluster_digest(&s, of, "acme").await,
                acme["digest"],
                "{step}"
            );
        }
        seen.push((acme["digest"].clone(), acme["files"].clone()));
        assert_eq!(seen[0], *seen.last().unwrap(), "{step}");
    }
    for plain in over_plain(&f.plain("acme")) {
        assert_ne!(seen[0].0, hex::encode(plain));
    }
}

/// The tenant's digest is the one the API reference says how to make from the list of the files:
/// a change of its form would make every tenant differ at the next takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_digest_is_made_from_the_list_as_documented() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let s = f.start();
    let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
    let acme = entry(&body, "acme");
    let mut text = "attenuo-tenant-v2\n".to_owned();
    let mut kinds = BTreeSet::new();
    for file in acme["files"].as_array().unwrap() {
        let name = file["name"].as_str().unwrap();
        let (kind, value) = match file["secret"].as_bool() {
            Some(true) => ("hmac-sha256", &file["hmac_sha256"]),
            _ => ("sha256", &file["sha256"]),
        };
        kinds.insert(kind);
        let value = value.as_str().unwrap();
        text += &format!("{}:{name} {kind} {value}\n", name.len());
    }
    assert_eq!(kinds.len(), 2);
    assert_eq!(acme["digest"], sha256_hex(&text));
}

/// A server whose store has no usable key for what is shown of the tenants' files does not
/// start; and where the key cannot be read later, a reload that has to give the confirmation of a
/// retired name is refused: none is given that binds no files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_stores_key_no_server_starts_and_no_confirmation_is_given() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    f.tenant_with_secrets("acme", true);
    let short = "UPDATE budget_meta SET value = substr(value, 1, 32) WHERE key = 'value_key'";
    assert_eq!(past_the_guards(&f, "budget_meta", short), 1);
    let (status, body) = s
        .send("POST", "/admin/tenants/reload", &platform(), "{}")
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "tenant_names_unavailable", "{body}");
    drop(s);

    std::fs::remove_dir_all(f.root.join("tenants/acme")).unwrap();
    let error = format!("{:#}", f.try_start().map(drop).unwrap_err());
    assert!(
        error.contains("the store's key for the tenants' files"),
        "{error}"
    );
    assert!(error.contains("value_key"), "{error}");
}

/// Without that key a tenant is `unreadable` in the cluster's digests, never left out.
#[test]
fn without_the_key_a_tenant_is_unreadable_in_the_clusters_digests() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let s = f.start();
    let mut digests = crate::cluster_status::in_memory(&s.state);
    digests.set_tenants(&s.state.tenants().others(), None);
    assert_eq!(
        digests.0.get("tenant:acme").map(String::as_str),
        Some(crate::cluster_status::UNREADABLE)
    );
}

/// One content in two files, or in two tenants, is shown as different values, and one tenant is
/// shown otherwise on another store: nobody can see that two of them are the same.
#[test]
fn one_secret_is_shown_otherwise_in_each_file_tenant_and_store() {
    let f = Fixture::with_loopback();
    for tenant in ["acme", "beta"] {
        f.tenant_with_secrets(tenant, true);
        for name in SECRET_FILES.iter().filter(|n| **n != "secrets/sink.key") {
            f.put(
                tenant,
                name,
                &"one secret for all ".replace(' ', "-").repeat(3),
            );
        }
    }
    // As the files of both stores.
    let other = Fixture::with_loopback();
    let keys = [&f, &other].map(|f| f.start().state.tenant_file_key().unwrap().clone());
    let mut values = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut n = 0;
    for key in &keys {
        for tenant in ["acme", "beta"] {
            let id = tenant_id(tenant);
            let files = spec::file_digests(&f.root.join("tenants"), &id).unwrap();
            let shown = files.shown(key, &id);
            digests.insert(shown.digest());
            for file in shown.files_json() {
                if let Some(value) = file["hmac_sha256"].as_str() {
                    values.insert(value.to_owned());
                    n += 1;
                }
            }
        }
    }
    assert_eq!(
        (values.len(), n),
        (4 * SECRET_FILES.len(), 4 * SECRET_FILES.len())
    );
    assert_eq!(digests.len(), 4);
}

/// The confirmation of a retired name binds what is shown of its files, so a changed secret
/// makes another one, and it is the same after a restart, whose guard runs before the server
/// does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_confirmation_of_a_retired_name_is_the_same_after_a_restart() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    f.tenant_with_secrets("acme", true);
    s.reload().await;
    let confirm = confirm_in(&s.last_error("acme").unwrap());

    let id = tenant_id("acme");
    let audit = s.state.unscoped_audit();
    let counts = audit.tenant_name_counts(&id, s.state.now()).unwrap();
    let retired_by = s.row_record("acme").unwrap();
    let of = |files: &str| {
        let bound = attenuo_audit::ConfirmBinding {
            retired_by: &retired_by,
            files,
        };
        counts.digest(&id, bound)
    };
    let files = spec::file_digests(&f.root.join("tenants"), &id).unwrap();
    let shown = files
        .shown(s.state.tenant_file_key().unwrap(), &id)
        .digest();
    assert_eq!(confirm, of(&shown));
    for plain in over_plain(&f.plain("acme")) {
        assert_ne!(confirm, of(&hex::encode(plain)));
    }
    drop(s);

    let s = f.start();
    assert_eq!(confirm_in(&s.last_error("acme").unwrap()), confirm);
    f.put(
        "acme",
        "secrets/hmac",
        &"another key ".replace(' ', "-").repeat(4),
    );
    s.reload().await;
    assert_ne!(confirm_in(&s.last_error("acme").unwrap()), confirm);
}

/// Which of a tenant's path fields name a secret, written out: a mark that changes, or a new
/// field, is judged here too.
#[test]
fn the_fields_that_name_a_secret_are_these() {
    let client = |list: &str, id: &str| {
        format!(
            "[[{list}]]\nid = \"{id}\"\nca_pem_path = \"f\"\ntls_client_ca_pem_path = \"f\"\n\
             tls_client_crl_issuer_pem_path = \"f\"\n\
             tls_client_spiffe_bundle_ca_pem_path = \"f\"\n\
             tls_client_spiffe_bundle_bootstrap_path = \"f\"\n\
             tls_client_spiffe_bundle_state_path = \"f\"\ntls_client_crl_paths = [\"f\"]\n"
        )
    };
    let toml = format!(
        r#"
[policy]
policies_path = "f"
catalog_path = "f"
schema_path = "f"
[[idps]]
issuer = "i"
ca_pem_path = "f"
[[token_brokers]]
name = "b"
token_url = "https://b.test/token"
grant = "jwt_bearer"
assertion_audience = "https://b.test"
idp = "i"
client_id = "c"
client_auth = "client_secret_basic"
client_secret_path = "f"
ca_pem_path = "f"
[[connect.sign_in]]
name = "c"
idp = "i"
client_id = "c"
client_secret_path = "f"
[[upstream_providers]]
name = "o"
client_id = "c"
client_secret_path = "f"
ca_pem_path = "f"
[[actor_trust]]
issuer = "t"
audience = "https://t.test"
ca_pem_path = "f"
[[upstreams]]
name = "u"
url = "https://u.test/mcp"
[upstreams.credential]
kind = "bearer"
secret_path = "f"
[approvals.notify]
url = "https://n.test"
secret_path = "f"
[leases.notify]
url = "https://n.test"
secret_path = "f"
[[audit.export]]
name = "s"
format = "webhook"
url = "https://s.test"
token_path = "f"
hmac_secret_path = "f"
ca_pem_path = "f"
client_cert_pem_path = "f"
client_key_pem_path = "f"
{}{}"#,
        client("agents", "a"),
        client("peps", "p"),
    );
    let paths = toml.lines().filter(|l| {
        let key = l.split(" = ").next().unwrap();
        key.ends_with("_path") || key.ends_with("_paths")
    });
    let marks: BTreeMap<String, &str> = spec::path_marks_for_tests(&toml::from_str(&toml).unwrap());
    assert_eq!(marks.len(), paths.count(), "{marks:?}");
    let of = |mark: &str| -> Vec<&str> {
        let marked = marks.iter().filter(|(_, m)| **m == mark);
        marked.map(|(field, _)| field.as_str()).collect()
    };
    assert_eq!(
        of("secret"),
        [
            "[[audit.export]] `s` token_path",
            "[[connect.sign_in]] `c` client_secret_path",
            "[[token_brokers]] `b` client_secret_path",
            "[[upstream_providers]] `o` client_secret_path",
            "[[upstreams]] `u` credential secret_path",
            "[approvals.notify] secret_path",
            "[leases.notify] secret_path",
        ]
    );
    assert_eq!(
        of("secret of a sink"),
        [
            "[[audit.export]] `s` client_key_pem_path",
            "[[audit.export]] `s` hmac_secret_path",
        ]
    );
    assert_eq!(
        of("written"),
        [
            "[[agents]] `a` tls_client_spiffe_bundle_state_path",
            "[[peps]] `p` tls_client_spiffe_bundle_state_path",
        ]
    );
}

/// A file two fields name holds a secret when either says so (one PEM file with a client
/// certificate and its key), and the files that are shown to the tenant's admins cannot be one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_two_fields_name_is_a_secret_when_either_says_so() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    let both = [
        std::fs::read_to_string(f.in_tenant("acme", "sink.pem")).unwrap(),
        std::fs::read_to_string(f.in_tenant("acme", "secrets/sink.key")).unwrap(),
    ];
    f.put("acme", "both.pem", &both.concat());
    let one = text
        .replace("\"sink.pem\"", "\"both.pem\"")
        .replace("\"secrets/sink.key\"", "\"both.pem\"");
    std::fs::write(&toml, one).unwrap();
    let s = f.start();
    let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
    let files = entry(&body, "acme")["files"].as_array().unwrap();
    let both = files.iter().find(|f| f["name"] == "both.pem").unwrap();
    assert_eq!(both["secret"], true, "{both}");

    for key in ["policies_path", "catalog_path", "schema_path"] {
        let shared = text.replace(
            "policies_path = \"policy.cedar\"",
            &format!("{key} = \"secrets/token\""),
        );
        std::fs::write(&toml, shared).unwrap();
        let body = s.reload().await;
        let why = body["changes"]["refused"][0]["reason"].as_str().unwrap();
        // The policy file may be no other file at all.
        let want = match key {
            "policies_path" => "is the file of [policy] policies_path too".to_owned(),
            _ => format!("[policy] {key} names a file that another key names as a secret"),
        };
        assert!(why.contains(&want), "{why}");
    }
}

/// `tenant.toml` is shown as a secret file when a key in it names it as one.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_file_that_a_key_names_as_a_secret_is_shown_as_one() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    f.put(
        "acme",
        spec::TENANT_FILE,
        &text.replace("\"secrets/leases\"", "\"tenant.toml\""),
    );
    let s = f.start();
    let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
    let files = entry(&body, "acme")["files"].as_array().unwrap();
    assert_eq!(files[0]["name"], spec::TENANT_FILE, "{body}");
    assert_eq!(files[0]["secret"], true);
    assert!(files[0].get("sha256").is_none(), "{}", files[0]);
    assert_eq!(
        files
            .iter()
            .filter(|f| f["name"] == files[0]["name"])
            .count(),
        1
    );
}

#[cfg(unix)]
impl Fixture {
    /// Make `at`, a directory of a tenant, a mounted volume as Kubernetes writes it: its files
    /// in a directory named `stamp`, `..data` linked to that, and each name linked through
    /// `..data`.
    fn mount(at: &std::path::Path, stamp: &str) {
        use std::os::unix::fs::symlink;
        let files = std::fs::read_dir(at).unwrap().map(|e| e.unwrap());
        let names: Vec<_> = files.map(|e| e.file_name()).collect();
        std::fs::create_dir(at.join(stamp)).unwrap();
        for name in names {
            std::fs::rename(at.join(&name), at.join(stamp).join(&name)).unwrap();
            symlink(PathBuf::from("..data").join(&name), at.join(&name)).unwrap();
        }
        symlink(stamp, at.join("..data")).unwrap();
    }

    /// Write the volume at `at` again, in a new directory named `stamp`, with `change` made to
    /// its files, and take the old one away.
    fn write_again(at: &std::path::Path, stamp: &str, change: impl FnOnce(&std::path::Path)) {
        let old = std::fs::canonicalize(at.join("..data")).unwrap();
        let new = at.join(stamp);
        std::fs::create_dir(&new).unwrap();
        for file in std::fs::read_dir(&old).unwrap() {
            let file = file.unwrap();
            // With its mode.
            std::fs::copy(file.path(), new.join(file.file_name())).unwrap();
        }
        change(&new);
        std::os::unix::fs::symlink(stamp, at.join("..data_tmp")).unwrap();
        std::fs::rename(at.join("..data_tmp"), at.join("..data")).unwrap();
        std::fs::remove_dir_all(old).unwrap();
    }

    /// [`tenant_with_secrets`](Self::tenant_with_secrets) with its policy file in a directory of
    /// its own, `policy`.
    fn tenant_of_volumes(&self, tenant: &str) {
        self.tenant_with_secrets(tenant, true);
        self.put(tenant, "policy/policy.cedar", POLICY);
        std::fs::remove_file(self.in_tenant(tenant, "policy.cedar")).unwrap();
        let toml = self.in_tenant(tenant, spec::TENANT_FILE);
        let text = std::fs::read_to_string(&toml).unwrap();
        let text = text.replace("\"policy.cedar\"", "\"policy/policy.cedar\"");
        std::fs::write(&toml, text).unwrap();
    }
}

#[cfg(unix)]
const STAMPS: [&str; 5] = [
    "..2026_12_24_00_00_00.1",
    "..2026_12_25_00_00_00.2",
    "..2026_12_26_00_00_00.3",
    "..2026_12_27_00_00_00.4",
    "..2026_12_28_00_00_00.5",
];

/// The same files are the same digests in a plain directory and in two mounted volumes whose
/// directories have other names: a file goes by the name `tenant.toml` writes.
#[cfg(unix)]
#[test]
fn the_same_files_in_two_mounted_volumes_are_shown_alike() {
    let f = Fixture::with_loopback();
    f.tenant_of_volumes("acme");
    let id = tenant_id("acme");
    let digests = |parent: &str| spec::file_digests(&f.root.join(parent), &id).unwrap();
    let plain = digests("tenants");
    let names: Vec<&str> = plain.iter().map(|f| f.name.as_str()).collect();
    let mut want = vec!["tenant.toml", "policy/policy.cedar"];
    want.extend(SECRET_FILES);
    want.push("sink.pem");
    assert_eq!(names, want);
    for (parent, stamp) in [("pod-1", STAMPS[0]), ("pod-2", STAMPS[1])] {
        let to = f.root.join(parent).join("acme");
        for dir in ["policy", "secrets"] {
            std::fs::create_dir_all(to.join(dir)).unwrap();
        }
        for name in &names {
            std::fs::copy(f.in_tenant("acme", name), to.join(name)).unwrap();
        }
        for dir in ["policy", "secrets"] {
            Fixture::mount(&to.join(dir), stamp);
        }
        assert_eq!(digests(parent), plain, "{parent}");
    }
}

/// A mounted volume that is written again in a new directory with the same content is no change:
/// not for a tenants reload, a tenant's policy reload, the cluster's digests or a confirmation.
/// Another content is one. What is built after a tenants reload is built from where the files
/// are now.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_written_again_with_the_same_files_is_no_change() {
    let f = Fixture::with_loopback();
    f.tenant_of_volumes("acme");
    let [policy, secrets] = ["policy", "secrets"].map(|d| f.in_tenant("acme", d));
    Fixture::mount(&policy, STAMPS[0]);
    Fixture::mount(&secrets, STAMPS[0]);
    let s = f.start();
    let own = tenant_admin("acme");
    let reload_policies = "/t/acme/admin/policies/reload";
    let shown = || async {
        let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
        let acme = entry(&body, "acme").clone();
        for of in ["in_memory", "files"] {
            assert_eq!(cluster_digest(&s, of, "acme").await, acme["digest"], "{of}");
        }
        ["digest", "files", "loaded_at"].map(|key| acme[key].clone())
    };
    // Where the spec in force has the tenant's policies and a secret.
    let places = || {
        let others = s.state.tenants().others();
        let file = &others.entries["acme"].spec.as_ref().unwrap().file;
        let secret = file.approvals.notify.as_ref().unwrap().secret_path.clone();
        [file.policy.policies_path.clone(), secret].map(Option::unwrap)
    };
    let at = |stamp: &str| {
        [
            policy.join(stamp).join("policy.cedar"),
            secrets.join(stamp).join("approvals"),
        ]
    };
    let first = shown().await;
    assert_eq!(places(), at(STAMPS[0]));

    // Before its state is built: the reload finds nothing changed, and the build works.
    Fixture::write_again(&policy, STAMPS[1], |_| {});
    Fixture::write_again(&secrets, STAMPS[1], |_| {});
    assert_eq!(shown().await, first, "before the reload");
    let body = s.reload().await;
    assert_eq!(body["changes"]["unchanged"], json!(["acme"]), "{body}");
    assert_eq!(body["changes"]["changed"], json!([]), "{body}");
    assert_eq!(shown().await, first, "after the reload");
    assert_eq!(places(), at(STAMPS[1]));
    // The volume of the secrets alone.
    Fixture::write_again(&secrets, STAMPS[0], |_| {});
    let body = s.reload().await;
    assert_eq!(body["changes"]["unchanged"], json!(["acme"]), "{body}");
    assert_eq!(
        places(),
        [&at(STAMPS[1])[0], &at(STAMPS[0])[1]].map(Clone::clone)
    );
    let (status, body) = s.send("GET", "/t/acme/admin/policies", &own, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["path"], "policy/policy.cedar");

    // The tenant's own policy reload: the same, then with another policy file.
    Fixture::write_again(&policy, STAMPS[2], |_| {});
    Fixture::write_again(&secrets, STAMPS[2], |_| {});
    let (status, body) = s.send("POST", reload_policies, &own, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], false, "{body}");
    assert_eq!(body["path"], "policy/policy.cedar");
    assert_eq!(shown().await, first);
    let other = |dir: &std::path::Path| {
        std::fs::write(dir.join("policy.cedar"), format!("{POLICY}// other\n")).unwrap();
    };
    Fixture::write_again(&policy, STAMPS[3], other);
    let (status, body) = s.send("POST", reload_policies, &own, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    let second = shown().await;
    assert_ne!(second[0], first[0]);
    assert_eq!(
        places(),
        [&at(STAMPS[3])[0], &at(STAMPS[2])[1]].map(Clone::clone)
    );
    // Its state is built again.
    let (status, body) = s.send("GET", "/t/acme/admin/policies", &own, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Another secret: a difference on disk, refused to the policy reload, a change to the
    // tenants reload.
    let other = |dir: &std::path::Path| {
        std::fs::write(dir.join("token"), "another-token-of-the-sink").unwrap();
    };
    Fixture::write_again(&secrets, STAMPS[3], other);
    assert_eq!(cluster_digest(&s, "in_memory", "acme").await, second[0]);
    assert_ne!(cluster_digest(&s, "files", "acme").await, second[0]);
    let (status, body) = s.send("POST", reload_policies, &own, "").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = s.reload().await;
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    let third = shown().await;
    assert_ne!(third[0], second[0]);

    // The confirmation of its name, once retired.
    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(&toml, text.replace("enabled = true", "enabled = false")).unwrap();
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    std::fs::write(&toml, text).unwrap();
    s.reload().await;
    let confirm = confirm_in(&s.last_error("acme").unwrap());
    Fixture::write_again(&secrets, STAMPS[4], |_| {});
    s.reload().await;
    assert_eq!(confirm_in(&s.last_error("acme").unwrap()), confirm);
}

/// A name that leads to a secret now, with the same bytes as before, is a change: the file is shown
/// otherwise.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_becomes_a_secret_is_a_change() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let certificate = f.in_tenant("acme", "sink.pem");
    let text = std::fs::read_to_string(&certificate).unwrap();
    f.put("acme", "secrets/leases", &text);
    let s = f.start();
    let before = s.state.tenants().others().entries["acme"].spec.clone();
    std::fs::remove_file(&certificate).unwrap();
    std::os::unix::fs::symlink("secrets/leases", &certificate).unwrap();
    let body = s.reload().await;
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    let now = s.state.tenants().others().entries["acme"].spec.clone();
    let of = |spec: &Option<Arc<spec::TenantSpec>>| {
        let files = &spec.as_ref().unwrap().files;
        files.get("sink.pem").unwrap().secret
    };
    assert_eq!([of(&before), of(&now)], [false, true]);
}

/// A file with two names, one of them a link, is listed under each, so the list is the same as
/// that of two files with one content. Both names are a secret's when one field says so, and
/// neither can be the catalog.
#[cfg(unix)]
#[test]
fn a_file_with_two_names_is_listed_under_each() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let id = tenant_id("acme");
    let digests = || spec::file_digests(&f.root.join("tenants"), &id).unwrap();
    let [first, second] = ["secrets/hmac", "secrets/token"].map(|n| f.in_tenant("acme", n));
    std::fs::copy(&first, &second).unwrap();
    let two_files = digests();
    assert_eq!(
        two_files.iter().count(),
        SECRET_FILES.len() + OTHER_FILES.len()
    );
    std::fs::remove_file(&second).unwrap();
    std::os::unix::fs::symlink(&first, &second).unwrap();
    assert_eq!(digests(), two_files);

    // The certificate is no secret's file, until its name leads to the key's.
    let cert = f.in_tenant("acme", "sink.pem");
    let both = [
        std::fs::read_to_string(&cert).unwrap(),
        std::fs::read_to_string(f.in_tenant("acme", "secrets/sink.key")).unwrap(),
    ];
    assert!(!digests().get("sink.pem").unwrap().secret);
    f.put("acme", "secrets/sink.key", &both.concat());
    std::fs::remove_file(&cert).unwrap();
    std::os::unix::fs::symlink("secrets/sink.key", &cert).unwrap();
    let files = digests();
    for name in ["sink.pem", "secrets/sink.key"] {
        assert!(files.get(name).unwrap().secret, "{name}");
    }
    let s = f.start();
    assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
    drop(s);
    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    let text = text.replace("[policy]\n", "[policy]\ncatalog_path = \"catalog.toml\"\n");
    std::fs::write(&toml, text).unwrap();
    std::os::unix::fs::symlink("secrets/token", f.in_tenant("acme", "catalog.toml")).unwrap();
    let why = f.start().last_error("acme").unwrap();
    assert!(
        why.contains("[policy] catalog_path names a file that another key names as a secret"),
        "{why}"
    );
}

/// The token of a tenant's export sink holds at least 16 bytes: a shorter one refuses the
/// tenant, with neither it nor its length in the reason. The server's own sinks take any
/// length, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_export_token_has_at_least_16_bytes() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let token = "0123456789abcdef";
    f.put("acme", "secrets/token", &format!("{}\n", &token[..15]));
    let s = f.start();
    assert!(!s.serves("acme"));
    let why = s.last_error("acme").unwrap();
    assert!(
        why.contains("the token must be at least 16 bytes in a tenant's file"),
        "{why}"
    );
    // The reason names the file by its path, and the name of a temporary directory can hold
    // any two digits, so the length is looked for in what follows the path.
    let said = why.rsplit("secrets/token").next().unwrap();
    assert!(!why.contains(&token[..15]) && !said.contains("15"), "{why}");
    f.put("acme", "secrets/token", token);
    let body = s.reload().await;
    assert_eq!(body["changes"]["added"], json!(["acme"]), "{body}");

    // What the workers start with has the same rule, whatever the load did.
    f.put("acme", "secrets/token", &token[..15]);
    let mut sinks = {
        let others = s.state.tenants().others();
        others.entries["acme"].spec.as_ref().unwrap().file.clone()
    }
    .audit
    .export;
    let egress = s.state.tenancy().unwrap().egress().clone();
    let of_tenant =
        crate::audit_export::Prepared::for_tenant(&sinks, tenant_id("acme"), egress).unwrap_err();
    assert!(
        of_tenant.to_string().contains("at least 16 bytes"),
        "{of_tenant}"
    );
    sinks[0].hmac_secret_path = None;
    crate::audit_export::Prepared::from_config(&sinks, |_| None).unwrap();
}

// The same files at another place than the last load recorded.
#[cfg(unix)]
#[path = "volume_tests.rs"]
mod volume_tests;
