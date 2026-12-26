//! What a deployment has on disk and around it: the config, the tenants and their keys, the
//! store, an identity provider and an MCP server. Every secret is made at run time.

use std::path::PathBuf;
use std::process::Output;

use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{json, Value};

use crate::common::{attenuo, sha256_hex};
use crate::server::{self, Server};

/// The credential of the platform's operator.
pub const ADMIN: &str = "tenancy-test-platform-credential";

/// Asks for an approval in front of `delete_repo`, and allows everything else.
const POLICY: &str = "@id(\"allow\")\npermit (principal, action, resource);\n\
    @id(\"ask\")\n@obligation(\"approval\")\n\
    forbid (principal, action, resource) when { resource.name == \"delete_repo\" && \
    !context.approval.present };\n";

/// An identity provider with one Ed25519 key.
pub struct Idp {
    issuer: String,
    key: Ed25519KeyPair,
    _server: Spawned,
}

impl Idp {
    async fn start() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "idp-1",
            "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        }]});
        let app = Router::new().route("/jwks", get(move || async move { Json(jwks) }));
        let server = spawn_router(app).await.unwrap();
        Self {
            issuer: server.url("").trim_end_matches('/').to_owned(),
            key,
            _server: server,
        }
    }

    /// A new ID token of `user`, for the client `coder`.
    pub fn id_token(&self, user: &str) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let signed = format!(
            "{}.{}",
            part(json!({"alg": "EdDSA", "typ": "JWT", "kid": "idp-1"})),
            part(json!({
                "iss": self.issuer, "aud": "coder", "sub": user, "iat": now, "exp": now + 300,
                "jti": uuid::Uuid::new_v4().to_string(),
            }))
        );
        let sig = URL_SAFE_NO_PAD.encode(self.key.sign(signed.as_bytes()));
        format!("{signed}.{sig}")
    }
}

/// Where the records are.
pub enum Store {
    Sqlite,
    #[cfg(feature = "postgres")]
    Postgres(Box<postgres::Schema>),
}

pub struct Site {
    dir: tempfile::TempDir,
    store: Store,
    tenancy: bool,
    /// The `[tenancy.imports]` lines.
    pins: String,
    /// More lines of the `[issuer]` section.
    pub issuer_lines: String,
    pub default_admin: String,
    pub idp: Idp,
    pub upstream: FakeMcpServer,
    upstream_task: Spawned,
}

fn made(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

impl Site {
    pub async fn new(store: Store) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["tenants", "keys"] {
            std::fs::create_dir(dir.path().join(d)).unwrap();
        }
        std::fs::write(dir.path().join("policy.cedar"), POLICY).unwrap();
        let upstream = FakeMcpServer::new(&["read_file", "delete_repo"]);
        Self {
            dir,
            store,
            tenancy: false,
            pins: String::new(),
            issuer_lines: String::new(),
            default_admin: made("default-admin"),
            idp: Idp::start().await,
            upstream_task: upstream.spawn().await.unwrap(),
            upstream,
        }
    }

    pub fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.at(name).display().to_string()
    }

    pub fn config_path(&self) -> PathBuf {
        self.at("attenuo.toml")
    }

    /// The secret of the agent `coder` of `tenant`.
    pub fn secret(&self, tenant: &str) -> String {
        format!("{tenant}-coder-{}", self.default_admin)
    }

    /// The token of `tenant`'s own admin.
    pub fn admin(&self, tenant: &str) -> String {
        format!("{tenant}-admin-{}", self.default_admin)
    }

    /// From the next start on, tenancy is on, or off again.
    pub fn tenancy(&mut self, on: bool) {
        self.tenancy = on;
    }

    /// From the next start on, the store is `schema`.
    #[cfg(feature = "postgres")]
    pub fn move_to(&mut self, schema: postgres::Schema) {
        self.store = Store::Postgres(Box::new(schema));
    }

    /// Add the lines `tenant import` printed to the config.
    pub fn pin(&mut self, lines: &Value) {
        for l in lines.as_array().unwrap() {
            self.pins += l.as_str().unwrap();
            self.pins.push('\n');
        }
    }

    /// The sections that the default tenant's config and a tenant's file share.
    fn sections(&self, tenant: &str, policy: &str) -> String {
        format!(
            "[policy]\npolicies_path = {policy:?}\n\
             [policy.catalog.github.read_file]\nreadonly = true\n\
             [policy.catalog.github.delete_repo]\ndestructive = true\n\
             [[idps]]\nissuer = {issuer:?}\njwks_url = \"{issuer}/jwks\"\n\
             allowed_algs = [\"EdDSA\"]\n\
             [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{secret}\"\n\
             [[root_grants]]\nissuer = {issuer:?}\nagent = \"coder\"\n\
             capabilities = [\"github:*\"]\n\
             [[upstreams]]\nname = \"github\"\nurl = {url:?}\n",
            issuer = self.idp.issuer,
            secret = sha256_hex(&self.secret(tenant)),
            url = self.upstream_task.url("/mcp"),
        )
    }

    /// DPoP is off: with it a node that took over serves nothing for some seconds, until no
    /// proof made before it started can be used again.
    pub fn write_config(&self) {
        let mut text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\n\
             private_key_pem_path = {key:?}\n{lines}\
             [token]\ndpop = \"off\"\n\
             [audit]\n{db}checkpoint_every = 1\n\
             [[admin.operators]]\nname = \"platform\"\nrole = \"admin\"\nscope = \"platform\"\n\
             token_sha256 = \"{platform}\"\n\
             [[admin.operators]]\nname = \"ops\"\nrole = \"admin\"\ntenant = \"default\"\n\
             token_sha256 = \"{default}\"\n{sections}",
            key = self.text("issuer.pem"),
            lines = self.issuer_lines,
            db = match self.store {
                Store::Sqlite => format!("sqlite_path = {:?}\n", self.text("audit.sqlite")),
                #[cfg(feature = "postgres")]
                Store::Postgres(_) => String::new(),
            },
            platform = sha256_hex(ADMIN),
            default = sha256_hex(&self.default_admin),
            sections = self.sections("default", &self.text("policy.cedar")),
        );
        #[cfg(feature = "postgres")]
        if let Store::Postgres(s) = &self.store {
            text += &s.section();
        }
        if self.tenancy {
            text += &format!(
                "[tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
                 egress_allow = [\"127.0.0.0/8\"]\n{}",
                self.text("tenants"),
                self.text("keys"),
                self.pins,
            );
        }
        std::fs::write(self.config_path(), text).unwrap();
    }

    /// Write the directory of the tenant `name`.
    pub fn write_tenant(&self, name: &str) {
        let dir = self.at("tenants").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("policy.cedar"), POLICY).unwrap();
        let text = format!(
            "{}[[operators]]\nname = \"{name}-admin\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n",
            self.sections(name, "policy.cedar"),
            sha256_hex(&self.admin(name)),
        );
        std::fs::write(dir.join("tenant.toml"), text).unwrap();
    }

    /// Start the server, and wait until it leads.
    pub async fn start(&self) -> Server {
        self.write_config();
        let log = self.at("server.log");
        Server::start(&self.config_path(), None, &log)
            .await
            .leads()
            .await
    }

    /// The first start with tenancy on. On Postgres the files differ from those of the last
    /// leader, so the operator accepts them once, with the value the server gives.
    pub async fn first_start_with_tenancy(&self) -> Server {
        #[cfg(feature = "postgres")]
        if let Store::Postgres(_) = &self.store {
            self.write_config();
            let (config, log) = (self.config_path(), self.at("server.log"));
            let mut server = Server::start(&config, None, &log).await;
            let accept = server.refused_takeover().await;
            server.stop().await;
            return Server::start(&config, Some(&accept), &log)
                .await
                .leads()
                .await;
        }
        self.start().await
    }

    /// Start the server, which must refuse to: what it said.
    pub async fn refused_start(&self) -> String {
        self.write_config();
        server::refused(&self.config_path(), &self.at("refused.log")).await
    }

    /// Run `attenuo --json <args>` on the store, with no server: its answer, with the exit
    /// status `code`.
    pub fn offline(&self, args: &[&str], code: i32) -> Value {
        self.write_config();
        let mut c = attenuo();
        c.arg("--json").args(args);
        match &self.store {
            Store::Sqlite => {
                c.arg("--db").arg(self.at("audit.sqlite"));
            }
            #[cfg(feature = "postgres")]
            Store::Postgres(s) => {
                c.args(s.owner_flags());
            }
        }
        let out: Output = tokio::task::block_in_place(|| c.output().unwrap());
        assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Change who asked in the second record of `chain`, past the store's own guard, as
    /// somebody with the store's file or a superuser's login can. The column and the record's
    /// JSON both change, so the row agrees with itself and only its hash tells. What it said
    /// before.
    pub fn change_a_record(&self, chain: &str) -> String {
        self.set_subject(chain, "mallory")
    }

    pub fn put_the_record_back(&self, chain: &str, subject: String) {
        assert_eq!(self.set_subject(chain, &subject), "mallory");
    }

    fn set_subject(&self, chain: &str, subject: &str) -> String {
        match &self.store {
            Store::Sqlite => {
                let db = rusqlite::Connection::open(self.at("audit.sqlite")).unwrap();
                let one = |sql: &str| -> String { db.query_row(sql, [], |r| r.get(0)).unwrap() };
                let old = one(&format!(
                    "SELECT originating_subject FROM tenant_audit \
                     WHERE tenant = '{chain}' AND seq = 2"
                ));
                let guard = one("SELECT sql FROM sqlite_master WHERE type = 'trigger' \
                                 AND name = 'tenant_audit_no_update'");
                db.execute_batch(&format!(
                    "BEGIN; DROP TRIGGER tenant_audit_no_update; \
                     UPDATE tenant_audit SET {} \
                     WHERE tenant = '{chain}' AND seq = 2; {guard}; COMMIT; \
                     PRAGMA wal_checkpoint(TRUNCATE)",
                    another_subject(&old, subject)
                ))
                .unwrap();
                old
            }
            #[cfg(feature = "postgres")]
            Store::Postgres(s) => s.set_subject(chain, subject),
        }
    }
}

/// The `SET` list that puts `new` in the place of the subject `old` in a row of the audit log.
fn another_subject(old: &str, new: &str) -> String {
    let member = |s: &str| format!("\"originating_subject\":\"{s}\"");
    let (from, to) = (member(old), member(new));
    format!("originating_subject = '{new}', record_json = replace(record_json, '{from}', '{to}')")
}

/// Another deployment, without tenancy, on a SQLite file of its own: used and stopped, with no
/// live lease and no open approval.
pub struct Source {
    pub db: PathBuf,
    pub jwks: PathBuf,
    /// A token it issued, and its admin's credential.
    pub token: String,
    pub admin: String,
    _site: Box<Site>,
}

impl Source {
    pub async fn used(target: &Site) -> Self {
        let site = Box::new(Site::new(Store::Sqlite).await);
        let server = site.start().await;
        let token = server.token(&site, "", "sam", "default").await;
        let call = server.call(&token, "", "read_file").await;
        assert!(call["result"].is_object(), "{call}");
        server.revoke_user("sam", &site.default_admin);
        let (_, keys) = server.get("/.well-known/jwks.json", "").await;
        let jwks = target.at("source.jwks.json");
        std::fs::write(&jwks, keys.to_string()).unwrap();
        server.stop().await;
        Self {
            db: site.at("audit.sqlite"),
            jwks,
            token,
            admin: site.default_admin.clone(),
            _site: site,
        }
    }
}

#[cfg(feature = "postgres")]
pub mod postgres {
    use std::path::{Path, PathBuf};

    use attenuo_audit::{Fence, PasswordSource, PostgresConfig, PostgresLeaseStore};

    use super::attenuo;

    const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";

    /// A schema as `roles.sql` makes it, migrated by a login of `attenuo_migrate`, for a server
    /// on a login of `attenuo_runtime`. The schema and the logins are dropped at the end.
    pub struct Schema {
        name: String,
        admin: PostgresLeaseStore,
        owner: (String, PathBuf),
        runtime: (String, PathBuf),
        logins: Vec<String>,
        dir: tempfile::TempDir,
    }

    fn fresh(prefix: &str) -> String {
        format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
    }

    impl Schema {
        /// `None`, after saying why, when `test` cannot run here.
        pub fn new(test: &str) -> Option<Self> {
            let Ok(url) = std::env::var(URL_ENV) else {
                let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
                assert!(
                    !required,
                    "ATTENUO_REQUIRE_POSTGRES=1 but {URL_ENV} is not set"
                );
                eprintln!("{test}: skipped, {URL_ENV} is not set");
                return None;
            };
            if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
                eprintln!(
                    "{test}: skipped, it makes login roles; set \
                     ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
                );
                return None;
            }
            // Threads of its own: the store runs a runtime for each connection.
            std::thread::scope(|s| s.spawn(|| Some(Self::made(&url))).join().unwrap())
        }

        fn made(url: &str) -> Self {
            let mut superuser = PostgresConfig::new(url.to_owned());
            if std::env::var_os("PGPASSWORD").is_some() {
                superuser.password = PasswordSource::Env("PGPASSWORD".into());
            }
            superuser.schema = fresh("pgprobe");
            PostgresLeaseStore::migrate(&superuser).unwrap();
            let admin = PostgresLeaseStore::open(&superuser, &Fence::new()).unwrap();
            let name = fresh("pgtenancy");
            let dir = tempfile::tempdir().unwrap();
            let mut s = Self {
                owner: Default::default(),
                runtime: Default::default(),
                logins: vec![superuser.schema.clone()],
                name,
                admin,
                dir,
            };
            let roles = attenuo_audit::postgres::roles_sql(&s.name).unwrap();
            s.admin.execute_batch(&roles).unwrap();
            s.owner = s.login(url, "attenuo_migrate");
            s.runtime = s.login(url, "attenuo_runtime");
            let mut c = attenuo();
            let out = c.args(["store", "migrate"]).args(s.owner_flags()).output();
            let out = out.unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            s
        }

        /// A login in `group`: its URL, and the file of its password.
        fn login(&mut self, url: &str, group: &str) -> (String, PathBuf) {
            let (name, password) = (fresh("tenancytest"), fresh("pw"));
            self.admin
                .execute_batch(&format!(
                    "CREATE ROLE {name} LOGIN PASSWORD '{password}' IN ROLE {group}"
                ))
                .unwrap();
            let file = self.dir.path().join(&name);
            private(&file, &password);
            let host = url.split_once('@').map_or(url, |(_, h)| h);
            let host = host.strip_prefix("postgres://").unwrap_or(host);
            let url = format!("postgres://{name}@{host}");
            self.logins.push(name);
            (url, file)
        }

        /// The connection flags of the CLI, as the schema's owner.
        pub fn owner_flags(&self) -> Vec<String> {
            let file = self.owner.1.display().to_string();
            ["--url", &self.owner.0, "--schema", &self.name]
                .into_iter()
                .chain(["--password-file", &file])
                .map(str::to_owned)
                .collect()
        }

        /// `[store]` of a server's config, on the runtime login.
        pub fn section(&self) -> String {
            format!(
                "[store]\nbackend = \"postgres\"\nurl = {:?}\npassword_file = {:?}\n\
                 schema = {:?}\nnode_name = \"node-a\"\ntls = \"disable\"\npool_size = 4\n\
                 replication = \"storage\"\nrollback_reference = \"none_attested\"\n",
                self.runtime.0,
                self.runtime.1.display().to_string(),
                self.name
            )
        }

        pub fn set_subject(&self, chain: &str, subject: &str) -> String {
            let table = format!("{}.tenant_audit", self.name);
            let row = format!("tenant = '{chain}' AND seq = 2");
            tokio::task::block_in_place(|| {
                self.admin.with_raw_tx(|tx| {
                    tx.batch("SET LOCAL attenuo.scope = 'platform'")?;
                    let old = tx.value_text(&format!(
                        "SELECT originating_subject FROM {table} WHERE {row}"
                    ))?;
                    tx.batch(&format!(
                        "ALTER TABLE {table} DISABLE TRIGGER tenant_audit_no_update; \
                         UPDATE {table} SET {} WHERE {row}; \
                         ALTER TABLE {table} ENABLE TRIGGER tenant_audit_no_update",
                        super::another_subject(&old, subject)
                    ))?;
                    Ok(old)
                })
            })
            .unwrap()
        }
    }

    impl Drop for Schema {
        fn drop(&mut self) {
            let probe = self.logins.remove(0);
            let drop_all = || {
                let _ = self
                    .admin
                    .execute_batch(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.name));
                for r in &self.logins {
                    let _ = self
                        .admin
                        .execute_batch(&format!("DROP OWNED BY {r} CASCADE; DROP ROLE {r}"));
                }
                let _ = self
                    .admin
                    .execute_batch(&format!("DROP SCHEMA IF EXISTS {probe} CASCADE"));
            };
            std::thread::scope(|s| s.spawn(drop_all).join().unwrap());
        }
    }

    fn private(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
