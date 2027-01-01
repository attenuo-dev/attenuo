//! `[issuer.pkcs11]` (ADR-0041) with a real module: SoftHSM, a token in software, through the
//! dynamic loader. The server runs as a child process, since a process loads one module and the
//! module reads its own configuration from the environment.
//!
//! Tokens and audit checkpoints are signed by the token's key and verify with the published
//! JWKS, from many requests at once; a keys reload uses the module that is loaded, puts another
//! key in force and refuses another module; a key that was in a file keeps its `kid` when it is
//! imported; a start is refused for a module, a PIN, a key or a kid that is not right. What a
//! real token cannot be made to do (hang, lose its sessions, give odd attributes) is tested
//! with one in memory (`external_signer::pkcs11`).
//!
//! It needs `libsofthsm2.so`, `softhsm2-util` and `pkcs11-tool` (Debian and Ubuntu:
//! `apt-get install softhsm2 opensc`). Without them each test prints why and passes, unless
//! `ATTENUO_REQUIRE_SOFTHSM=1`. No key or PIN is written in this file: each is made when the
//! test runs.
#![cfg(all(feature = "pkcs11", target_os = "linux"))]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::Digest as _;

const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_SOFTHSM";
const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";
const TOKEN: &str = "attenuo-test";
const KEY: &str = "issuer";

/// The deploying guide's commands that make a key's DER, its `kid` and its public file from the
/// hex of its `EC_POINT` in `$HEX`.
const KID: &str = r#"
printf '302a300506032b6570032100%s' "$HEX" | tr a-f A-F | basenc -d --base16 > issuer-2026.der
openssl dgst -sha256 -binary issuer-2026.der | head -c 16 | base64 | tr '+/' '-_' | tr -d '='
openssl pkey -pubin -inform DER -in issuer-2026.der -out issuer-2026.pub
"#;

/// The guide's commands that write a key file the server made, `issuer.pem`, without its
/// public half, for the tools that do not read it otherwise.
const CONVERT: &str = r#"
umask 077
{ printf '302E020100300506032B6570' | basenc -d --base16
  sed '/^-/d' issuer.pem | base64 -d | tail -c +13 | head -c 36
} | openssl pkey -inform DER -out issuer-v1.pem
"#;

fn random() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Whether SoftHSM and the tools are here; prints what is missing.
fn softhsm() -> bool {
    let on_path = |tool: &str| {
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path).any(|dir| dir.join(tool).is_file())
    };
    let missing = if !Path::new(MODULE).is_file() {
        MODULE
    } else if !on_path("softhsm2-util") {
        "softhsm2-util"
    } else if !on_path("pkcs11-tool") {
        "pkcs11-tool"
    } else {
        return true;
    };
    let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
    assert!(!required, "{REQUIRE_ENV}=1 but there is no {missing}");
    eprintln!("skip: no {missing} (install softhsm2 and opensc)");
    false
}

fn succeeded(out: Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    text
}

/// A token of SoftHSM in a directory of its own, a PIN file, and a config that names them.
struct Hsm {
    dir: tempfile::TempDir,
    pin: String,
    admin: String,
}

/// What a config varies.
struct Opts<'a> {
    module: PathBuf,
    sha256: String,
    key: &'a str,
    kids: Vec<String>,
    /// More keys of `[issuer]`.
    issuer: String,
}

impl Hsm {
    /// A new token, with no key.
    fn new() -> Self {
        let hsm = Self {
            dir: tempfile::tempdir().unwrap(),
            pin: random(),
            admin: random(),
        };
        std::fs::create_dir(hsm.path("tokens")).unwrap();
        std::fs::write(
            hsm.path("softhsm2.conf"),
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                hsm.path("tokens").display()
            ),
        )
        .unwrap();
        hsm.write_secret("pin", &format!("{}\n", hsm.pin));
        let so_pin = random();
        let mut init = hsm.tool("softhsm2-util");
        init.args(["--init-token", "--free", "--label", TOKEN])
            .args(["--pin", &hsm.pin, "--so-pin", &so_pin]);
        succeeded(init.output().unwrap());
        hsm
    }

    /// A token with one key pair, `issuer`, made in it.
    fn with_key() -> Self {
        let hsm = Self::new();
        hsm.generate(KEY, "01", &["EC:edwards25519"]);
        hsm
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write_secret(&self, name: &str, text: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn tool(&self, name: &str) -> Command {
        let mut cmd = Command::new(name);
        cmd.env("SOFTHSM2_CONF", self.path("softhsm2.conf"));
        cmd
    }

    /// Make a key pair in the token: `--key-type` and what follows it.
    fn generate(&self, label: &str, id: &str, kind: &[&str]) {
        let mut make = self.tool("pkcs11-tool");
        make.args(["--module", MODULE, "--token-label", TOKEN, "--login"])
            .args(["--pin", &self.pin, "--keypairgen"])
            .args(["--label", label, "--id", id, "--key-type"])
            .args(kind);
        succeeded(make.output().unwrap());
    }

    /// The hex of the public key `id`, as an operator reads it from the token.
    fn point(&self, id: &str) -> String {
        let mut list = self.tool("pkcs11-tool");
        list.args(["--module", MODULE, "--token-label", TOKEN, "--list-objects"])
            .args(["--type", "pubkey", "--id", id]);
        let text = succeeded(list.output().unwrap());
        let point = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("EC_POINT:"));
        let point = point
            .unwrap_or_else(|| panic!("no EC_POINT: {text}"))
            .trim();
        point.strip_prefix("0420").unwrap_or(point).to_owned()
    }

    /// Run commands of the guide here, with `$HEX`; what they print.
    fn shell(&self, commands: &str, hex: &str) -> String {
        let mut sh = Command::new("sh");
        sh.arg("-ec").arg(commands).env("HEX", hex);
        succeeded(sh.current_dir(self.dir.path()).output().unwrap())
    }

    /// The module as installed.
    fn opts<'a>(&self, kids: Vec<String>) -> Opts<'a> {
        Opts {
            module: MODULE.into(),
            sha256: sha256(Path::new(MODULE)),
            key: KEY,
            kids,
            issuer: String::new(),
        }
    }

    /// Write the config `o` asks for.
    fn configure(&self, o: &Opts) {
        let section = format!(
            "[issuer.pkcs11]\nmodule_path = \"{}\"\nmodule_sha256 = \"{}\"\nslot_label = \
             \"{TOKEN}\"\nkey_label = \"{}\"\nmechanism = \"eddsa\"\ntoken_signing = \"direct\"\n\
             pin_path = \"{}\"\nexpected_kids = {}\n",
            o.module.display(),
            o.sha256,
            o.key,
            self.path("pin").display(),
            serde_json::to_string(&o.kids).unwrap(),
        );
        self.write_config(&o.issuer, &section);
    }

    fn write_config(&self, issuer: &str, section: &str) {
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n\n[issuer]\nissuer = \
             \"https://attenuo.test\"\n{issuer}\n{section}\n[audit]\nsqlite_path = \
             \"{}\"\ncheckpoint_every = 2\n\n[admin]\ntoken = \"{}\"\n\n[dev]\nallow_root_mint \
             = true\n",
            self.path("audit.sqlite").display(),
            self.admin
        );
        std::fs::write(self.path("attenuo.toml"), text).unwrap();
    }

    fn server(&self) -> Command {
        let mut cmd = self.tool(env!("CARGO_BIN_EXE_attenuo-server"));
        cmd.arg("--config")
            .arg(self.path("attenuo.toml"))
            .env_remove("ATTENUO_ADMIN_TOKEN")
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        cmd
    }

    /// Start the server, which must refuse, and give what it printed.
    fn refused(&self) -> String {
        let mut server = self.server();
        server.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = server.spawn().unwrap();
        // What it prints until then is far less than a pipe holds.
        let ended = (0..600).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            child.try_wait().unwrap().is_some()
        });
        if !ended {
            child.kill().unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(ended && !out.status.success(), "the server started");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!text.contains(&self.pin), "the PIN is printed: {text}");
        text
    }

    /// The kid of the key `key`, as an operator learns it: from the refusal of an empty list.
    fn kid(&self, key: &str) -> String {
        self.configure(&Opts {
            key,
            ..self.opts(Vec::new())
        });
        let text = self.refused();
        let kid = text.split("has the kid `").nth(1);
        let kid = kid.unwrap_or_else(|| panic!("no kid: {text}"));
        assert!(text.contains("expected_kids is empty"), "{text}");
        kid[..22].to_owned()
    }

    fn start(&self) -> Server {
        let mut child = self
            .server()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = Arc::new(Mutex::new(String::new()));
        let (send, listening) = mpsc::channel();
        let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let readers: [Box<dyn std::io::Read + Send>; 2] = [Box::new(out), Box::new(err)];
        for reader in readers {
            let (lines, send) = (Arc::clone(&lines), send.clone());
            std::thread::spawn(move || {
                for line in BufReader::new(reader).lines().map_while(Result::ok) {
                    if line.contains("listening") {
                        let _ = send.send(line.clone());
                    }
                    let mut lines = lines.lock().unwrap();
                    lines.push_str(&line);
                    lines.push('\n');
                }
            });
        }
        drop(send);
        let line = listening.recv_timeout(Duration::from_secs(30));
        let line = line.unwrap_or_else(|_| panic!("no start:\n{}", lines.lock().unwrap()));
        let port: String = line
            .split("127.0.0.1:")
            .nth(1)
            .unwrap_or_else(|| panic!("no address: {line}"))
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        Server {
            child,
            lines,
            base: format!("http://127.0.0.1:{port}"),
            admin: self.admin.clone(),
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .no_proxy()
                .build()
                .unwrap(),
        }
    }
}

fn sha256(path: &Path) -> String {
    hex::encode(sha2::Sha256::digest(std::fs::read(path).unwrap()))
}

/// A copy of the module with another digest: the byte at its end is no part of the library.
fn another_module(hsm: &Hsm, name: &str) -> (PathBuf, String) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut bytes = std::fs::read(MODULE).unwrap();
    bytes.push(1);
    let path = hsm.path(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let digest = sha256(&path);
    (path, digest)
}

struct Server {
    child: Child,
    lines: Arc<Mutex<String>>,
    base: String,
    admin: String,
    client: reqwest::Client,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    async fn send(&self, request: reqwest::RequestBuilder) -> (StatusCode, Value) {
        let response = request.bearer_auth(&self.admin).send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.send(self.client.get(format!("{}{path}", self.base)))
            .await
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = self.client.post(format!("{}{path}", self.base));
        self.send(request.json(&body)).await
    }

    async fn token(&self) -> String {
        let body = json!({"subject": "alice", "issuer": "https://idp.test",
                          "agent": "planner", "capabilities": ["github:*"]});
        let (status, v) = self.post("/admin/root-token", body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    /// The published keys, by kid.
    async fn keys(&self) -> Vec<(String, Vec<u8>)> {
        let (status, jwks) = self.get("/.well-known/jwks.json").await;
        assert_eq!(status, StatusCode::OK);
        let text = |k: &Value, name: &str| k[name].as_str().unwrap().to_owned();
        let keys = jwks["keys"].as_array().unwrap().iter();
        keys.map(|k| {
            (
                text(k, "kid"),
                URL_SAFE_NO_PAD.decode(text(k, "x")).unwrap(),
            )
        })
        .collect()
    }

    /// Check the token's signature against the published key it names, and give its kid.
    async fn verify(&self, token: &str) -> String {
        let (input, signature) = token.rsplit_once('.').unwrap();
        let header = URL_SAFE_NO_PAD
            .decode(input.split('.').next().unwrap())
            .unwrap();
        let header: Value = serde_json::from_slice(&header).unwrap();
        let kid = header["kid"].as_str().unwrap().to_owned();
        let keys = self.keys().await;
        let (_, key) = keys.iter().find(|(k, _)| *k == kid).expect("a known kid");
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key)
            .verify(
                input.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .expect("the token verifies");
        kid
    }

    /// The audit log is signed and verifies: every checkpoint by a published key.
    async fn audit_verifies(&self) {
        let (status, v) = self.get("/admin/audit/verify").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
        let (status, v) = self.get("/admin/audit/checkpoint").await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }

    fn log(&self) -> String {
        self.lines.lock().unwrap().clone()
    }

    /// End the server as an operator does; it must end well, with the module still loaded.
    fn stop(mut self) -> String {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.unwrap().success());
        for _ in 0..300 {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}: {}", self.log());
                return self.log();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the server did not end: {}", self.log());
    }
}

/// The commands above are the deploying guide's, and its known answer is right.
#[test]
fn the_guides_commands_are_the_ones_tested() {
    let guide = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/guides/deploying.md"
    );
    let guide = std::fs::read_to_string(guide).unwrap();
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect()
    };
    let of_guide = lines(&guide).join("\n");
    for commands in [KID, CONVERT] {
        let commands = lines(commands).join("\n");
        assert!(of_guide.contains(&commands), "not in the guide: {commands}");
    }
    // The public key of the first test vector of RFC 8032.
    let key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let raw: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
    let kid = attenuo_token::Issuer::public_key_id(raw);
    assert!(guide.contains(&format!("`HEX=\"{key}\"`")) && guide.contains(&format!("`{kid}`")));
}

/// Tokens and checkpoints from the HSM's key, forty requests at once on four sessions, and an
/// end of the process with the module loaded. Nothing printed holds the PIN.
#[tokio::test]
async fn the_hsm_signs_tokens_and_the_audit_log() {
    if !softhsm() {
        return;
    }
    let hsm = Hsm::with_key();
    let kid = hsm.kid(KEY);
    hsm.configure(&hsm.opts(vec![kid.clone()]));
    let server = Arc::new(hsm.start());
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let server = Arc::clone(&server);
        all.spawn(async move { server.token().await });
    }
    for token in all.join_all().await {
        assert_eq!(server.verify(&token).await, kid);
    }
    server.audit_verifies().await;
    let server = Arc::into_inner(server).unwrap();
    let log = server.stop();
    assert!(log.contains("the issuer key is held by an HSM"), "{log}");
    assert!(!log.contains(&hsm.pin), "the PIN is in the log: {log}");
    assert!(!log.contains("a copy may exist"), "made in the HSM: {log}");
}

/// A keys reload opens the module that is loaded again and logs in beside the signer in force,
/// which goes on; it refuses another module and changes nothing; and it rotates to another key
/// of the token, with the old one's public file. Without that file the next start is refused,
/// since the log holds its checkpoints.
#[tokio::test]
async fn a_reload_rotates_the_key_and_refuses_another_module() {
    if !softhsm() {
        return;
    }
    let hsm = Hsm::with_key();
    hsm.generate("next", "02", &["EC:edwards25519"]);
    let (first, next) = (hsm.kid(KEY), hsm.kid("next"));
    assert_ne!(first, next);
    let in_force = hsm.opts(vec![first.clone()]);
    hsm.configure(&in_force);
    let server = hsm.start();
    let old = server.token().await;
    let reload = || server.post("/admin/keys/reload", json!({}));
    for _ in 0..3 {
        let (status, v) = reload().await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["signing_kid"], *first, "{v}");
        assert_eq!(server.verify(&server.token().await).await, first);
    }
    let (module, sha256) = another_module(&hsm, "new.so");
    hsm.configure(&Opts {
        module,
        sha256,
        ..hsm.opts(vec![first.clone()])
    });
    let (status, v) = reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_signer_failed", "{v}");
    let text = v.to_string();
    assert!(text.contains("[issuer.pkcs11] module_path"), "{text}");
    assert!(text.contains("restart the server"), "{text}");
    assert_eq!(server.verify(&server.token().await).await, first);

    // As the guide says: the new key is published while the old one signs.
    let public_file = |id: &str, kid: &str, name: &str| {
        assert_eq!(hsm.shell(KID, &hsm.point(id)).trim(), kid);
        std::fs::rename(hsm.path("issuer-2026.pub"), hsm.path(name)).unwrap();
        format!("previous_key_paths = [\"{}\"]", hsm.path(name).display())
    };
    hsm.configure(&Opts {
        issuer: public_file("02", &next, "next.pub"),
        ..hsm.opts(vec![first.clone()])
    });
    let (status, v) = reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(server.verify(&server.token().await).await, first);
    assert_eq!(server.keys().await.len(), 2);
    let rotated = Opts {
        key: "next",
        issuer: public_file("01", &first, "first.pub"),
        ..hsm.opts(vec![next.clone()])
    };
    hsm.configure(&rotated);
    let (status, v) = reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], *next, "{v}");
    assert_eq!(server.verify(&server.token().await).await, next);
    assert_eq!(server.verify(&old).await, first);
    server.audit_verifies().await;
    server.stop();

    hsm.configure(&Opts {
        issuer: String::new(),
        ..rotated
    });
    let text = hsm.refused();
    let list = "previous_audit_key_paths (previous_key_paths only if the tokens it signed must go on verifying)";
    for part in [
        &first,
        "[issuer.pkcs11]: the audit log holds checkpoints",
        list,
    ] {
        assert!(text.contains(part), "{text}");
    }
    assert!(
        !text.contains("[issuer.vault]") && !text.contains("Vault"),
        "{text}"
    );
}

/// An issuer moves from a key file into the HSM: the key is imported, its kid stays, and the
/// tokens of before verify with no `previous_key_paths`. The log says that a copy may exist.
#[tokio::test]
async fn a_key_moved_from_a_file_keeps_its_kid() {
    if !softhsm() {
        return;
    }
    let hsm = Hsm::new();
    let file = hsm.path("issuer.pem");
    hsm.write_config(
        &format!("private_key_pem_path = \"{}\"", file.display()),
        "",
    );
    let server = hsm.start();
    let old = server.token().await;
    let kid = server.verify(&old).await;
    server.stop();

    // As the guide does it: the server writes a form of PKCS#8 that holds the public key too,
    // which OpenSSL 3.0, and so `softhsm2-util`, does not read.
    hsm.shell(CONVERT, "");
    let mut import = hsm.tool("softhsm2-util");
    import
        .arg("--import")
        .arg(hsm.path("issuer-v1.pem"))
        .args(["--token", TOKEN, "--label", KEY, "--id", "07"])
        .args(["--pin", &hsm.pin]);
    succeeded(import.output().unwrap());
    std::fs::remove_file(&file).unwrap();
    assert_eq!(hsm.kid(KEY), kid);
    hsm.configure(&hsm.opts(vec![kid.clone()]));
    let server = hsm.start();
    assert_eq!(server.verify(&old).await, kid);
    assert_eq!(server.verify(&server.token().await).await, kid);
    server.audit_verifies().await;
    let log = server.stop();
    for attribute in ["CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL"] {
        assert!(log.contains(attribute), "{attribute}: {log}");
    }
}

/// A module that is a symbolic link is loaded; one with another digest or an open mode is not;
/// nor is a file that is no library.
#[tokio::test]
async fn the_module_must_be_the_one_that_was_named() {
    use std::os::unix::fs::PermissionsExt as _;
    if !softhsm() {
        return;
    }
    let hsm = Hsm::with_key();
    let kid = hsm.kid(KEY);
    let (module, sha256) = another_module(&hsm, "libhsm.so.5");
    let link = hsm.path("libhsm.so");
    std::os::unix::fs::symlink("libhsm.so.5", &link).unwrap();
    let linked = |sha256: &str| Opts {
        module: link.clone(),
        sha256: sha256.to_owned(),
        ..hsm.opts(vec![kid.clone()])
    };
    hsm.configure(&linked(&sha256));
    let server = hsm.start();
    assert_eq!(server.verify(&server.token().await).await, kid);
    server.stop();

    hsm.configure(&linked(&hsm.opts(Vec::new()).sha256));
    let text = hsm.refused();
    assert!(text.contains("it was not loaded") && text.contains(&sha256));
    hsm.configure(&linked(&sha256));
    std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(hsm.refused().contains("mode 0775"));
    std::fs::write(&module, b"no library").unwrap();
    std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o644)).unwrap();
    hsm.configure(&linked(&self::sha256(&module)));
    let text = hsm.refused();
    assert!(text.contains("the module could not be loaded"), "{text}");
}

/// A wrong PIN, a key that can leave the HSM, a key of another type, a key that is not there,
/// a kid that is not expected and a token that is not there each stop the start by name.
#[tokio::test]
async fn a_start_is_refused_for_what_is_wrong() {
    if !softhsm() {
        return;
    }
    let hsm = Hsm::with_key();
    let kid = hsm.kid(KEY);
    hsm.generate("leaks", "05", &["EC:edwards25519", "--extractable"]);
    hsm.generate("p256", "06", &["EC:prime256v1"]);
    let refused = |key: &str, kids: Vec<String>, why: &str| {
        hsm.configure(&Opts {
            key,
            ..hsm.opts(kids)
        });
        let text = hsm.refused();
        assert!(
            text.contains(SECTION) && text.contains(why),
            "{why}: {text}"
        );
    };
    const SECTION: &str = "[issuer.pkcs11]";
    refused("leaks", vec![kid.clone()], "CKA_EXTRACTABLE is true");
    refused("p256", vec![kid.clone()], "CKA_KEY_TYPE is CKK_EC;");
    refused(
        "none",
        vec![kid.clone()],
        "no private key with key_label `none`",
    );
    let other = attenuo_token::Issuer::public_key_id([7; 32]);
    refused(KEY, vec![other], "not trusted to sign");
    let wrong = random();
    hsm.write_secret("pin", &wrong);
    refused(KEY, vec![kid.clone()], "C_Login answered CKR_PIN_INCORRECT");
    assert!(
        !hsm.refused().contains(&wrong),
        "the wrong PIN is not shown"
    );
    std::fs::remove_dir_all(hsm.path("tokens")).unwrap();
    std::fs::create_dir(hsm.path("tokens")).unwrap();
    refused(KEY, vec![kid], "no token has slot_label `attenuo-test`");
}

/// The retired key of an HSM for the audit log only: it verifies the log and no token, at a reload
/// and at a start, and neither lets go of it while the log needs it.
#[tokio::test]
async fn a_retired_key_is_kept_for_the_audit_log_only() {
    const TOKENS: &str = "previous_key_paths";
    const LOG: &str = "previous_audit_key_paths";
    if !softhsm() {
        return;
    }
    let hsm = Hsm::with_key();
    hsm.generate("next", "02", &["EC:edwards25519"]);
    let (first, next) = (hsm.kid(KEY), hsm.kid("next"));
    for (id, name) in [("01", "first.pub"), ("02", "next.pub")] {
        hsm.shell(KID, &hsm.point(id));
        std::fs::rename(hsm.path("issuer-2026.pub"), hsm.path(name)).unwrap();
    }
    let list = |key: &str, files: &[&str]| {
        let files: Vec<_> = files.iter().map(|f| hsm.path(f)).collect();
        format!("{key} = {files:?}\n")
    };
    let to = |issuer: String| Opts {
        key: "next",
        issuer,
        ..hsm.opts(vec![next.clone()])
    };
    hsm.configure(&hsm.opts(vec![first.clone()]));
    let server = hsm.start();
    let old = server.token().await;
    let reload = |issuer: String| {
        hsm.configure(&to(issuer));
        server.post("/admin/keys/reload", json!({}))
    };

    let (_, v) = reload(list(LOG, &["first.pub"])).await;
    assert_eq!(v["code"], "keys_reload_drops_current", "{v}");
    let (status, v) = reload(list(TOKENS, &["first.pub"])).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, v) = reload(list(TOKENS, &["first.pub"]) + &list(LOG, &["first.pub"])).await;
    assert_eq!(v["code"], "key_duplicate", "{v}");
    // The key that signs may be in the list, where it adds nothing.
    let moved = list(LOG, &["first.pub", "next.pub"]);
    let (status, v) = reload(moved.clone()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["audit_only_kids"], json!([first]), "{v}");
    published(&server, &old, &next, &first).await;
    let (_, v) = reload(String::new()).await;
    assert_eq!(v["code"], "keys_reload_drops_audit_key", "{v}");
    published(&server, &old, &next, &first).await;
    server.stop();

    assert!(hsm.refused().contains(&first));
    hsm.configure(&to(moved));
    let server = hsm.start();
    published(&server, &old, &next, &first).await;
}

/// `signs` is in the JWKS, alone, and signs the log. `log_only` verifies the log, and not the token
/// `old`, which it signed.
async fn published(server: &Server, old: &str, signs: &str, log_only: &str) {
    let get = |path: &str| {
        let request = server.client.get(format!("{}{path}", server.base)).send();
        async move {
            let v: Value = request.await.unwrap().json().await.unwrap();
            let keys = v["keys"].as_array().unwrap().clone();
            let kids = keys.iter().map(|k| k["kid"].as_str().unwrap().to_owned());
            kids.collect::<Vec<_>>()
        }
    };
    assert_eq!(get("/.well-known/jwks.json").await, [signs]);
    assert_eq!(
        get("/.well-known/attenuo-audit-keys.json").await,
        [signs, log_only]
    );
    let renew = server.client.post(format!("{}/token/renew", server.base));
    let renewed = renew.bearer_auth(old).json(&json!({})).send().await;
    assert_eq!(renewed.unwrap().status(), StatusCode::UNAUTHORIZED);
    server.audit_verifies().await;
}
