//! The time limits of the file reads of `POST /admin/tls/reload` and of the cluster report
//! ([`crate::reload_reads`]), with reads that a test holds: [`hold`] makes the reads of one
//! name wait before they begin, as on a mount that does not answer.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::State;
use axum::{Extension, Json};
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::cluster_status::{in_memory, on_disk, REPORT_READ_LIMIT, UNCHECKED};
use crate::config::{Config, ServerTlsSection};
use crate::error::ApiError;
use crate::reload_reads::{MAX_UNENDED, READ_LIMIT};
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The state's address (tests run side by side), the text the names of the held reads contain,
/// and the end of the hold.
type InForce = (usize, String, Arc<watch::Sender<Hold>>);

/// The holds in force.
static HOLDS: Mutex<Vec<InForce>> = Mutex::new(Vec::new());

#[derive(Debug, Default, Clone, Copy)]
struct Hold {
    /// How many reads were held.
    began: usize,
    over: bool,
}

/// Holds the reads of one name until it is dropped.
pub(crate) struct Held(Arc<watch::Sender<Hold>>);

impl Held {
    /// Wait until `n` reads were held.
    pub(crate) async fn began(&self, n: usize) {
        let mut hold = self.0.subscribe();
        hold.wait_for(|h| h.began >= n).await.unwrap();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HOLDS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, _, hold)| !Arc::ptr_eq(hold, &self.0));
        self.0.send_modify(|h| h.over = true);
    }
}

/// From now on, hold the reads of `state` whose name contains `name`.
pub(crate) fn hold(state: &AppState, name: &str) -> Held {
    let hold = Arc::new(watch::Sender::new(Hold::default()));
    HOLDS.lock().unwrap_or_else(PoisonError::into_inner).push((
        std::ptr::from_ref(state) as usize,
        name.to_owned(),
        Arc::clone(&hold),
    ));
    Held(hold)
}

/// What a read of `what` waits for before it begins: the end of a hold on it, if any.
pub(crate) fn held(state: &AppState, what: &str) -> impl Future<Output = ()> + Send + 'static {
    let state = std::ptr::from_ref(state) as usize;
    let hold = HOLDS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|(s, name, _)| *s == state && what.contains(name))
        .map(|(_, _, hold)| Arc::clone(hold));
    async move {
        if let Some(hold) = hold {
            hold.send_modify(|h| h.began += 1);
            let _ = hold.subscribe().wait_for(|h| h.over).await;
        }
    }
}

/// A CA of a test, with its certificate.
pub(crate) type Ca = (rcgen::Certificate, rcgen::Issuer<'static, rcgen::KeyPair>);

pub(crate) fn new_ca() -> Ca {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    (cert, rcgen::Issuer::new(params, key))
}

/// A server with TLS on its listeners, policies, key files and one agent, from a config file.
struct Server {
    dir: tempfile::TempDir,
    ca: Ca,
    /// Which listeners have TLS: [`MAIN`], [`CONSOLE`] and [`SCIM`], in this order.
    listeners: &'static [&'static str],
    admin: String,
    config: Config,
    state: Arc<AppState>,
}

const MAIN: &str = "server";
const CONSOLE: &str = "console";
const SCIM: &str = "scim";

impl Server {
    /// With TLS on the main listener and the console's.
    fn start() -> Self {
        Self::start_with("")
    }

    /// [`start`](Self::start) with `more` at the end of the config file.
    fn start_with(more: &str) -> Self {
        Self::build(&[MAIN, CONSOLE], more)
    }

    /// With the identity provider's listener (`[admin_ui.scim]`), and TLS on `listeners`.
    fn start_with_scim(listeners: &'static [&'static str]) -> Self {
        let secrets = tempfile::tempdir().unwrap();
        let secret = secret_file(secrets.path());
        Self::build(
            listeners,
            &format!(
                "{}[admin_ui.scim]\nlisten = \"127.0.0.1:0\"\nname = \"idp\"\n\
                 join_claim = \"oid\"\nunknown_accounts = \"refuse\"\n\
                 [[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n",
                sign_in(&secret),
                crate::operators::token_sha256_hex(&uuid::Uuid::new_v4().to_string()),
            ),
        )
    }

    fn build(listeners: &'static [&'static str], more: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        let ca = new_ca();
        std::fs::write(at("ca.pem"), ca.0.pem()).unwrap();
        std::fs::write(at("policies.cedar"), "").unwrap();
        for name in listeners {
            write_certificate(dir.path(), &ca, name);
        }
        let admin = uuid::Uuid::new_v4().simple().to_string();
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://localhost:8443\"\n\
             [admin]\ntoken = \"{admin}\"\n\
             [policy]\npolicies_path = {:?}\n\
             [issuer]\nprivate_key_pem_path = {:?}\n\
             [[agents]]\nid = \"a\"\njwks_url = \"https://127.0.0.1:1/jwks\"\nca_pem_path = {:?}\n\
             {more}",
            at("policies.cedar"),
            at("k.pem"),
            at("ca.pem"),
        );
        std::fs::write(at("attenuo.toml"), text).unwrap();
        let mut config = Config::load(&dir.path().join("attenuo.toml")).unwrap();
        let section = |name: &str| {
            listeners.contains(&name).then(|| ServerTlsSection {
                cert_pem_path: dir.path().join(format!("{name}.crt")),
                key_pem_path: dir.path().join(format!("{name}.key")),
                client_certificates: crate::config::ClientCertificates::Off,
                key_exchange: crate::config::KeyExchange::default(),
            })
        };
        config.server.tls = section(MAIN);
        config.admin_ui.enabled = true;
        config.admin_ui.listen = "127.0.0.1:0".parse().unwrap();
        config.admin_ui.tls = section(CONSOLE);
        if let Some(scim) = &mut config.admin_ui.scim {
            scim.tls = section(SCIM);
        }
        let clock = attenuo_core::clock::system_clock();
        let state = Arc::new(AppState::from_config_with_clock(&config, clock).unwrap());
        Self {
            dir,
            ca,
            listeners,
            admin,
            config,
            state,
        }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    /// New certificates and keys for every listener, on disk.
    fn renew(&self) {
        for name in self.listeners {
            write_certificate(self.dir.path(), &self.ca, name);
        }
    }

    /// What each listener with TLS has in force.
    fn tls(&self) -> Vec<&Arc<crate::tls::ServerTls>> {
        let s = &self.state;
        let tls: Vec<_> = [&s.main_tls, &s.console_tls, &s.scim_tls]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(tls.len(), self.listeners.len());
        tls
    }

    /// The first certificates in force.
    fn in_force(&self) -> Vec<String> {
        let tls = self.tls().into_iter();
        tls.map(|t| t.current().leaf_sha256_hex()).collect()
    }

    /// The first certificates of the files.
    fn on_disk(&self) -> Vec<String> {
        let read = |t: &Arc<crate::tls::ServerTls>| t.read_new(self.state.now()).unwrap();
        let tls = self.tls().into_iter();
        tls.map(|t| read(t).leaf_sha256_hex()).collect()
    }

    /// Whether no reload holds a lock.
    fn unlocked(&self) -> bool {
        self.tls().iter().all(|t| t.reloading.try_lock().is_ok())
    }

    /// The decisions of the records of TLS reloads, oldest first.
    fn records(&self) -> Vec<String> {
        self.state
            .unscoped_audit()
            .with_connection(|c| {
                let sql = "SELECT decision FROM audit WHERE tool = 'admin.tls.reload' ORDER BY seq";
                let mut read = c.prepare(sql)?;
                let rows = read.query_map([], |r| r.get::<_, String>(0))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap()
    }

    /// How many TLS reloads were counted, `ok` and `failed`.
    fn counted(&self) -> [u64; 2] {
        let text = self.state.metrics.render();
        ["ok", "failed"].map(|result| {
            let line = format!("attenuo_tls_certificate_reloads_total{{result=\"{result}\"}} ");
            let value = text.lines().find_map(|l| l.strip_prefix(line.as_str()));
            value.unwrap().parse().unwrap()
        })
    }
}

/// A new client secret in `dir`; its path.
fn secret_file(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("secret");
    std::fs::write(&path, uuid::Uuid::new_v4().simple().to_string()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    path
}

/// Console sign-in with this client secret, as the text of a config file.
fn sign_in(secret: &std::path::Path) -> String {
    format!(
        "[admin_ui]\nenabled = true\nlisten = \"127.0.0.1:0\"\n\
         [admin_ui.oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"console\"\n\
         client_secret_file = {:?}\nredirect_uri = \"https://localhost:9/admin/ui/callback\"\n\
         [[admin_ui.oidc.roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nscope = \"platform\"\n\
         role = \"admin\"\n",
        secret.display().to_string()
    )
}

/// A new key and a certificate of `ca` for `localhost`, as `<name>.crt` and `<name>.key` in `dir`.
pub(crate) fn write_certificate(dir: &std::path::Path, ca: &Ca, name: &str) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let cert = params.signed_by(&key, &ca.1).unwrap();
    std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).unwrap();
    let path = dir.join(format!("{name}.key"));
    std::fs::write(&path, key.serialize_pem()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// `answer`, which must come: a wait without a limit fails the test, it does not hang it.
pub(crate) async fn ends<T>(answer: impl Future<Output = T>) -> T {
    let answer = tokio::time::timeout(Duration::from_secs(60), answer).await;
    answer.expect("it does not wait for ever")
}

async fn reload_tls(state: &Arc<AppState>) -> Result<Json<Value>, ApiError> {
    let tenant = TenantCtx::of(Arc::clone(state.tenants().default_tenant()));
    let who = Extension(crate::takeover::who());
    ends(crate::routes::tls_reload::reload_tls(
        State(Arc::clone(state)),
        tenant,
        who,
    ))
    .await
}

/// `GET /admin/cluster`'s answer.
async fn cluster(state: &Arc<AppState>) -> Value {
    let answer = crate::cluster_status::cluster_status(State(Arc::clone(state)));
    ends(answer).await.unwrap().0
}

/// TLS files that are not read in time end the reload with `tls_file_unreadable`, recorded and
/// counted as any refusal: a new connection still gets the old certificate, and the next
/// reload is not held up. Reads that never end are bounded: past the bound a reload is refused
/// at once. Once the files answer, a reload puts them in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_reload_whose_files_are_late_is_refused_and_frees_its_locks() {
    let server = Server::start();
    let router = crate::router(
        Arc::clone(&server.state),
        server.config.upstreams.clone(),
        &server.config,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (config, state) = (server.config.clone(), Arc::clone(&server.state));
    let running = tokio::spawn(async move {
        let stopped = async move {
            let _ = stopped.await;
        };
        crate::run(&config, state, router, listener, stopped).await
    });
    // The first certificate a new connection gets.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server.ca.0.der().clone()).unwrap();
    let provider = crate::client_cert::provider();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let served = async || {
        use sha2::Digest as _;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = "localhost".try_into().unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
        hex::encode(sha2::Sha256::digest(leaf))
    };
    let client = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(server.ca.0.pem().as_bytes()).unwrap())
        .resolve("localhost", addr)
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/admin/tls/reload", addr.port());
    let reload = async || {
        let sent = client.post(&url).bearer_auth(&server.admin).send();
        // It must answer: its reads have a limit.
        let answer = tokio::time::timeout(Duration::from_secs(20), sent).await;
        let answer = answer.expect("the reload answers").unwrap();
        let status = answer.status().as_u16();
        (status, answer.json::<Value>().await.unwrap())
    };

    let old = server.in_force();
    server.renew();
    let held = hold(&server.state, "the files of [server.tls]");
    let short = Duration::from_millis(50);
    let reads = &server.state.reload_reads;
    reads.set_limit("the files of [server.tls]", short);
    for n in 1..=MAX_UNENDED + 1 {
        let (status, body) = reload().await;
        assert_eq!(status, 422, "{body}");
        let text = body.to_string();
        assert!(text.contains("tls_file_unreadable"), "{text}");
        assert!(
            text.contains("[server.tls] cert_pem_path and key_pem_path: "),
            "{text}"
        );
        let why = if n <= MAX_UNENDED {
            "not done within 0.05 s"
        } else {
            "8 earlier reads have not ended"
        };
        assert!(text.contains(why), "{n}: {text}");
        assert!(!text.contains(&server.dir.path().display().to_string()));
        assert_eq!(served().await, old[0]);
        assert_eq!(server.records(), vec!["deny"; n]);
        assert_eq!(server.counted(), [0, n as u64]);
        assert!(server.unlocked());
    }
    assert_eq!(server.in_force(), old);

    drop(held);
    reads.set_limit("no such read", Duration::ZERO);
    let end = std::time::Instant::now() + Duration::from_secs(20);
    let (status, body) = loop {
        let (status, body) = reload().await;
        // The reads let go need a moment to end.
        if status == 200 || std::time::Instant::now() > end {
            break (status, body);
        }
    };
    assert_eq!(status, 200, "{body}");
    assert_ne!(server.in_force(), old);
    assert_eq!(server.in_force(), server.on_disk());
    assert_eq!(served().await, server.in_force()[0]);
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}

/// The files of both listeners have one limit together: what the main listener's took is not
/// given to the console's again. All or nothing: the main listener's new files, read in time,
/// are not put in force either.
#[tokio::test(start_paused = true)]
async fn both_listeners_files_have_one_limit() {
    let server = Server::start();
    let old = server.in_force();
    server.renew();
    let main = hold(&server.state, "the files of [server.tls]");
    let console = hold(&server.state, "the files of [admin_ui.tls]");
    let first = READ_LIMIT * 3 / 5;
    let release = async {
        tokio::time::sleep(first).await;
        drop(main);
    };
    let start = Instant::now();
    let (refused, ()) = tokio::join!(reload_tls(&server.state), release);
    let took = start.elapsed();
    let refused = refused.unwrap_err();
    assert_eq!(refused.stable_code(), "tls_file_unreadable");
    assert!(
        refused
            .detail
            .contains("[admin_ui.tls] cert_pem_path and key_pem_path: ")
            && refused.detail.contains("not done within 10 s"),
        "{}",
        refused.detail
    );
    assert!(
        took >= READ_LIMIT && took < READ_LIMIT + Duration::from_secs(1),
        "{took:?}"
    );
    assert_eq!(server.in_force(), old);
    assert_eq!(server.records(), ["deny"]);
    assert!(server.unlocked());
    drop(console);
}

/// The same with the identity provider's listener as the third: its files have what the two before
/// them left of the one limit.
#[tokio::test(start_paused = true)]
async fn the_files_of_three_listeners_have_one_limit() {
    let server = Server::start_with_scim(&[MAIN, CONSOLE, SCIM]);
    let old = server.in_force();
    server.renew();
    let main = hold(&server.state, "the files of [server.tls]");
    let console = hold(&server.state, "the files of [admin_ui.tls]");
    let scim = hold(&server.state, "the files of [admin_ui.scim.tls]");
    let release = async {
        tokio::time::sleep(READ_LIMIT * 2 / 5).await;
        drop(main);
        tokio::time::sleep(READ_LIMIT * 2 / 5).await;
        drop(console);
    };
    let start = Instant::now();
    let (refused, ()) = tokio::join!(reload_tls(&server.state), release);
    let took = start.elapsed();
    let refused = refused.unwrap_err();
    assert_eq!(refused.stable_code(), "tls_file_unreadable");
    let late = "[admin_ui.scim.tls] cert_pem_path and key_pem_path: ";
    assert!(
        refused.detail.contains(late) && refused.detail.contains("not done within 10 s"),
        "{}",
        refused.detail
    );
    assert!(
        took >= READ_LIMIT && took < READ_LIMIT + Duration::from_secs(1),
        "{took:?}"
    );
    assert_eq!(server.in_force(), old);
    assert_eq!(server.records(), ["deny"]);
    assert_eq!(server.counted(), [0, 1]);
    assert!(server.unlocked());
    drop(scim);
    // Once the files answer, one reload puts all three in force.
    let _answer = reload_tls(&server.state).await.unwrap();
    assert_eq!(server.in_force(), server.on_disk());
    assert!(server
        .in_force()
        .iter()
        .zip(&old)
        .all(|(new, old)| new != old));
}

/// Only the file of the identity provider's listener is bad: the reload is refused and names its
/// section, and the good new files of the two others are not put in force.
#[tokio::test]
async fn a_bad_file_of_the_providers_listener_changes_no_certificate() {
    let server = Server::start_with_scim(&[MAIN, CONSOLE, SCIM]);
    let old = server.in_force();
    server.renew();
    let good = std::fs::read(server.path("scim.crt")).unwrap();
    std::fs::write(server.path("scim.crt"), "no certificate").unwrap();
    let refused = reload_tls(&server.state).await.unwrap_err();
    assert_eq!(refused.stable_code(), "tls_file_invalid");
    assert!(
        refused.detail.contains("[admin_ui.scim.tls] cert_pem_path"),
        "{}",
        refused.detail
    );
    assert_eq!(server.in_force(), old);
    assert_eq!(server.records(), ["deny"]);
    assert_eq!(server.counted(), [0, 1]);
    assert!(server.unlocked());
    std::fs::write(server.path("scim.crt"), good).unwrap();
    let _answer = reload_tls(&server.state).await.unwrap();
    assert_eq!(server.in_force(), server.on_disk());
    assert!(server
        .in_force()
        .iter()
        .zip(&old)
        .all(|(new, old)| new != old));
}

/// One reload at a time also when only the identity provider's listener has TLS, so that its own
/// lock is the only one: the second reload waits, and reads the files once the first has ended.
#[tokio::test(start_paused = true)]
async fn a_second_reload_waits_for_the_lock_of_the_providers_listener() {
    let server = Server::start_with_scim(&[SCIM]);
    let old = server.in_force();
    server.renew();
    let held = hold(&server.state, "the files of [admin_ui.scim.tls]");
    let reload = || {
        let state = Arc::clone(&server.state);
        tokio::spawn(async move { reload_tls(&state).await.map(|_| ()) })
    };
    let first = reload();
    ends(held.began(1)).await;
    assert!(!server.unlocked());
    let second = reload();
    let both = tokio::time::timeout(READ_LIMIT / 5, held.began(2)).await;
    assert!(both.is_err(), "the second one reads beside the first");
    assert!(!second.is_finished());
    drop(held);
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert_eq!(server.records(), ["allow", "allow"]);
    assert_eq!(server.in_force(), server.on_disk());
    assert_ne!(server.in_force(), old);
    assert!(server.unlocked());
}

/// A client that goes away while the files are read ends the reload: the locks are free, and
/// what the read gives later changes nothing and is not recorded.
#[tokio::test]
async fn a_tls_reload_whose_client_leaves_during_the_read_changes_nothing() {
    let server = Server::start();
    let old = server.in_force();
    server.renew();
    let held = hold(&server.state, "the files of [server.tls]");
    tokio::select! {
        answer = reload_tls(&server.state) => panic!("{answer:?}"),
        () = async {
            held.began(1).await;
            assert!(!server.unlocked(), "the locks are held while the files are read");
        } => {}
    }
    assert!(server.unlocked(), "the reload's locks went with its client");
    drop(held);
    // The read ends, and whatever it could still start has its time.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(server.in_force(), old);
    assert_eq!(server.records(), Vec::<String>::new());
    assert_eq!(server.counted(), [0, 0]);
    // The next reload is not held up by it.
    let _answer = reload_tls(&server.state).await.unwrap();
    assert_eq!(server.in_force(), server.on_disk());
}

/// A client that goes away during the record ends nothing: the record is written and the new
/// certificates are put in force, under the locks to the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_reload_whose_client_leaves_during_the_record_ends_whole() {
    let server = Server::start();
    let old = server.in_force();
    server.renew();
    // The audit store is busy until `release`: the reload waits in its record.
    let (busy, is_busy) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let state = Arc::clone(&server.state);
    let holder = std::thread::spawn(move || {
        let hold = state.unscoped_audit().with_connection(|_| {
            busy.send(()).unwrap();
            let _ = released.recv();
            Ok(())
        });
        hold.unwrap();
    });
    is_busy.recv().unwrap();
    // Long enough for the read of small files on a busy machine.
    let left = tokio::time::timeout(Duration::from_secs(3), reload_tls(&server.state)).await;
    assert!(left.is_err(), "the reload waits for its record");
    assert!(!server.unlocked(), "the locks are held until the swap");
    assert_eq!(server.in_force(), old);
    drop(release);
    holder.join().unwrap();
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !server.unlocked() {
        assert!(std::time::Instant::now() < end, "the reload did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.records(), ["allow"]);
    assert_eq!(server.in_force(), server.on_disk());
    assert_ne!(server.in_force(), old);
    assert_eq!(server.counted(), [1, 0]);
}

/// A takeover whose TLS files do not answer ends with its TLS step, refused, after the limit
/// of that read: it does not use up the takeover's own time.
#[tokio::test(start_paused = true)]
async fn a_takeover_whose_tls_files_are_late_ends_with_its_tls_step() {
    let server = Server::start();
    let old = server.in_force();
    server.renew();
    let held = hold(&server.state, "the files of [server.tls]");
    let start = Instant::now();
    let refused = ends(crate::takeover::reload_files(&server.state)).await;
    let took = start.elapsed();
    let why = refused.unwrap_err();
    assert!(
        why.contains("tls") && why.contains("not done within 10 s"),
        "{why}"
    );
    assert!(
        took >= READ_LIMIT && took < READ_LIMIT + Duration::from_secs(5),
        "{took:?}"
    );
    assert_eq!(server.in_force(), old);
    assert!(server.unlocked());
    drop(held);
}

/// `GET /admin/cluster` answers when the read of one set does not end: that set is
/// `unchecked` and named in `unread`, and every other set is read. The config file's read is
/// that of every set it gives.
#[tokio::test(start_paused = true)]
async fn a_set_not_read_in_time_is_unchecked_and_the_others_are_read() {
    let server = Server::start();
    let memory = in_memory(&server.state).0;
    let whole = cluster(&server.state).await;
    assert_eq!(whole["files"]["digests"], json!(memory), "{whole}");
    assert!(whole["files"].get("unread").is_none(), "{whole}");
    let certificate = whole["files"]["tls_certificate"].clone();
    assert_eq!(certificate, json!(server.in_force()[0]));

    for (name, late) in [
        ("cluster report: policies", &["policies"][..]),
        ("cluster report: config", &["agents", "keys", "operators"]),
        ("cluster report: keys", &["keys"]),
        ("cluster report: agents", &["agents"]),
        ("cluster report: [server.tls]", &["tls_certificate"]),
    ] {
        let held = hold(&server.state, name);
        let start = Instant::now();
        let answer = cluster(&server.state).await;
        let took = start.elapsed();
        drop(held);
        assert!(
            took >= REPORT_READ_LIMIT && took < REPORT_READ_LIMIT + Duration::from_secs(1),
            "{name}: {took:?}"
        );
        let files = &answer["files"];
        let mut want: BTreeMap<String, String> = memory.clone();
        for set in late {
            if let Some(digest) = want.get_mut(*set) {
                UNCHECKED.clone_into(digest);
            }
        }
        assert_eq!(files["digests"], json!(want), "{name}: {answer}");
        let unread: BTreeMap<&str, Value> = late
            .iter()
            .map(|set| (*set, json!({"error": "not done within 5 s"})))
            .collect();
        assert_eq!(files["unread"], json!(unread), "{name}: {answer}");
        let want = if late == ["tls_certificate"] {
            json!(UNCHECKED)
        } else {
            certificate.clone()
        };
        assert_eq!(files["tls_certificate"], want, "{name}: {answer}");
    }
}

/// With console sign-in the config file gives `console_roles` too: `unchecked` when that file
/// is not read in time, not the digest in memory.
#[tokio::test(start_paused = true)]
async fn the_console_roles_of_a_late_config_file_are_unchecked() {
    let secrets = tempfile::tempdir().unwrap();
    let server = Server::start_with(&sign_in(&secret_file(secrets.path())));
    let whole = cluster(&server.state).await;
    let digest = |answer: &Value| answer["files"]["digests"]["console_roles"].clone();
    assert_eq!(
        digest(&whole),
        json!(in_memory(&server.state).0["console_roles"])
    );
    let _held = hold(&server.state, "cluster report: config");
    let late = cluster(&server.state).await;
    assert_eq!(digest(&late), json!(UNCHECKED), "{late}");
    let unread = late["files"]["unread"].as_object().unwrap();
    assert!(unread.contains_key("console_roles"), "{late}");
}

/// A config file that changes while a CA file of an agent hangs gives the reports no new
/// reads of that file: they are counted by the files they read.
#[tokio::test(start_paused = true)]
async fn a_changing_config_file_gives_no_more_reads_of_a_stuck_file() {
    let server = Server::start();
    let config = server.path("attenuo.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let held = hold(&server.state, "cluster report: agents");
    let mut why = Vec::new();
    for n in 0..=MAX_UNENDED {
        std::fs::write(&config, format!("{text}\n# {n}\n")).unwrap();
        let answer = cluster(&server.state).await;
        why.push(answer["files"]["unread"]["agents"]["error"].clone());
    }
    assert_eq!(why[0], json!("not done within 5 s"));
    assert_eq!(why[MAX_UNENDED], json!("8 earlier reads have not ended"));
    // Another CA file is another read: a config file that names a good one is read.
    std::fs::copy(server.path("ca.pem"), server.path("other.pem")).unwrap();
    drop(held);
    let _held = hold(&server.state, "no such read");
    std::fs::write(&config, text.replace("ca.pem", "other.pem")).unwrap();
    let answer = cluster(&server.state).await;
    assert!(answer["files"].get("unread").is_none(), "{answer}");
}

/// The sets are read side by side: a report on a server where nothing answers takes the limit
/// of one read, and one more for the files the config file names, never one for each set.
#[tokio::test(start_paused = true)]
async fn a_report_takes_at_most_two_limits() {
    let server = Server::start();
    let all = hold(&server.state, "cluster report: ");
    let start = Instant::now();
    let disk = ends(on_disk(&server.state)).await.unwrap();
    assert_eq!(disk.unread.len(), 5, "{:?}", disk.unread);
    let took = start.elapsed();
    assert!(
        took < REPORT_READ_LIMIT + Duration::from_secs(1),
        "{took:?}"
    );
    drop(all);

    let server = Server::start();
    let config = hold(&server.state, "cluster report: config");
    let rest = ["policies", "keys", "agents", "[server.tls]"]
        .map(|n| hold(&server.state, &format!("cluster report: {n}")));
    let release = async {
        tokio::time::sleep(REPORT_READ_LIMIT * 9 / 10).await;
        drop(config);
    };
    let start = Instant::now();
    let (disk, ()) = tokio::join!(ends(on_disk(&server.state)), release);
    let took = start.elapsed();
    let unread = disk.unwrap().unread;
    assert_eq!(
        unread.keys().copied().collect::<Vec<_>>(),
        ["agents", "keys", "policies", "tls_certificate"]
    );
    assert!(took < REPORT_READ_LIMIT * 2, "{took:?}");
    drop(rest);
}

/// Gives every reader that waits for a writer of this FIFO its end of file when dropped, so a
/// test that fails does not wait for their threads.
#[cfg(unix)]
struct EndOfFile(std::path::PathBuf);

#[cfg(unix)]
impl Drop for EndOfFile {
    fn drop(&mut self) {
        crate::test_end_fifo_reads(&self.0);
    }
}

/// A test that has put a file back where its FIFO was does not wait for a reader of it.
#[cfg(unix)]
#[test]
fn ending_the_reads_of_a_file_that_is_no_fifo_returns_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "put back").unwrap();
    let start = std::time::Instant::now();
    crate::test_end_fifo_reads(&file);
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "put back");
}

/// Reports that run again and again behind a file that does not answer (a FIFO with no writer:
/// each read holds a thread) leave a bounded number of reads, and do not keep a reload of the
/// same set from reading its file. Once the file answers, a report reads it.
#[cfg(unix)]
#[tokio::test]
async fn reports_behind_a_stuck_file_do_not_pile_up() {
    let server = Server::start();
    let policies = server.path("policies.cedar");
    let fifo = server.path("fifo");
    crate::test_mkfifo(&fifo);
    let _end_of_file = EndOfFile(fifo.clone());
    std::fs::remove_file(&policies).unwrap();
    std::os::unix::fs::symlink(&fifo, &policies).unwrap();
    let reads = &server.state.reload_reads;
    reads.set_limit("cluster report: policies", Duration::from_millis(20));
    let mut why = Vec::new();
    for _ in 0..MAX_UNENDED + 2 {
        let answer = cluster(&server.state).await;
        assert_eq!(answer["files"]["digests"]["policies"], json!(UNCHECKED));
        assert_ne!(answer["files"]["digests"]["agents"], json!(UNCHECKED));
        why.push(answer["files"]["unread"]["policies"]["error"].clone());
    }
    assert_eq!(why[..MAX_UNENDED], vec![json!("not done within 0.02 s"); 8]);
    assert_eq!(
        why[MAX_UNENDED..],
        vec![json!("8 earlier reads have not ended"); 2]
    );

    std::fs::remove_file(&policies).unwrap();
    std::fs::write(&policies, "forbid(principal, action, resource);").unwrap();
    let tenant = TenantCtx::of(Arc::clone(server.state.tenants().default_tenant()));
    let who = Extension(crate::takeover::who());
    let state = State(Arc::clone(&server.state));
    let reloaded = crate::routes::admin::reload_policies(state, tenant, who).await;
    assert_eq!(reloaded.map(|_| ()).map_err(|e| e.detail), Ok(()));

    drop(EndOfFile(fifo.clone()));
    reads.set_limit("no such read", Duration::ZERO);
    let end = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let answer = cluster(&server.state).await;
        if answer["files"].get("unread").is_none() {
            let (files, memory) = (&answer["files"], &answer["in_memory"]);
            assert_eq!(files["digests"], memory["digests"], "{answer}");
            break;
        }
        assert!(std::time::Instant::now() < end, "{answer}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
