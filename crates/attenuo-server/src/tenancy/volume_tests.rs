//! A tenant's files at another place than its last load recorded, as when a mounted volume is
//! written again (`spec::read_checked`): what is built takes the files where their names lead now,
//! when they are the same files, and nothing else.

use std::cell::Cell;
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::Path;
use std::rc::Rc;

use super::*;
use crate::tenancy::beneath::{both_ways, meanwhile};
use crate::tenancy::files::{checked_file, with_checked};
use crate::tenancy::spec::{read_checked, NotAsChecked, TenantSpec};

const POLICIES: &str = "/t/acme/admin/policies";

/// The two volumes of [`Fixture::tenant_of_volumes`].
const VOLUMES: [&str; 2] = ["policy", "secrets"];

/// In the refusal of files at another place that are other ones.
const OTHERS: &str = "not the files that were checked";

/// In the refusal of files of which one changed, also `tenant.toml`.
const CHANGED: &str = "the tenant's files changed since the tenants reload checked them";

/// Those of [`SECRET_FILES`] that no load reads as a secret, but the export sink.
const OF_SINK: [&str; 2] = ["secrets/hmac", "secrets/sink.key"];

impl Fixture {
    /// [`tenant_of_volumes`](Self::tenant_of_volumes) with its files in volumes written at
    /// `STAMPS[0]`.
    fn mounted(&self, tenant: &str) {
        self.tenant_of_volumes(tenant);
        for volume in VOLUMES {
            Self::mount(&self.in_tenant(tenant, volume), STAMPS[0]);
        }
    }

    /// Both volumes of `acme` written again at `stamp`.
    fn both_again(&self, stamp: &str) {
        for volume in VOLUMES {
            Self::write_again(&self.in_tenant("acme", volume), stamp, |_| {});
        }
    }

    /// Make the directory `to` with the files of `from`, each with its mode.
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir(to).unwrap();
        for file in std::fs::read_dir(from).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
        }
    }

    fn tenants(&self) -> PathBuf {
        self.root.join("tenants")
    }

    /// `text` with `more` at the end of the `tenant.toml` of `acme`.
    fn append(&self, more: &str) {
        let toml = self.in_tenant("acme", spec::TENANT_FILE);
        let text = std::fs::read_to_string(&toml).unwrap();
        std::fs::write(&toml, format!("{text}{more}")).unwrap();
    }
}

impl Server {
    /// The spec in force of `tenant`.
    fn spec(&self, tenant: &str) -> Arc<TenantSpec> {
        let others = self.state.tenants().others();
        others.entries[tenant].spec.clone().unwrap()
    }

    /// `files_moved` of `tenant` in `GET /admin/tenants`, and that `GET /admin/cluster` names
    /// the tenant exactly when it is true.
    /// It is left out when it names none.
    async fn moved(&self, tenant: &str) -> Value {
        let (_, body) = self.send("GET", "/admin/tenants", &platform(), "").await;
        let moved = entry(&body, tenant)["files_moved"].clone();
        let (_, body) = self.send("GET", "/admin/cluster", &platform(), "").await;
        let named = body["files"]["tenants_moved"].as_array();
        assert!(named.is_none_or(|names| !names.is_empty()), "{body}");
        let named = named.is_some_and(|names| names.contains(&json!(tenant)));
        assert_eq!(named, moved == json!(true), "{moved}: {body}");
        moved
    }

    async fn policies(&self, tenant: &str) -> StatusCode {
        let path = format!("/t/{tenant}/admin/policies");
        self.send("GET", &path, &tenant_admin(tenant), "").await.0
    }
}

/// Why `spec` gives no files.
fn refusal(f: &Fixture, spec: &TenantSpec) -> NotAsChecked {
    match read_checked(&f.tenants(), spec) {
        Ok(_) => panic!("the files were given"),
        Err(why) => why,
    }
}

/// The text of [`refusal`].
fn refused(f: &Fixture, spec: &TenantSpec) -> String {
    refusal(f, spec).to_string()
}

/// Run `f` with `hook` called before each file that is read on this thread.
fn before_each_file<R>(hook: impl Fn(&str) + 'static, f: impl FnOnce() -> R) -> R {
    spec::BEFORE_FILE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    let done = f();
    spec::BEFORE_FILE.with(|h| *h.borrow_mut() = None);
    done
}

/// The volumes are written again before the first request that names the tenant: its state is built
/// from the files at their new places, with the same policies and keys. The places in force and what
/// is shown stay until a tenants reload, which finds no change, and each build until then looks for
/// the files again. The status says so until that reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_is_built_from_files_at_another_place() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    f.tenant("beta", true);
    let s = f.start();
    let (spec, jwks) = (s.spec("acme"), "/t/acme/.well-known/jwks.json");
    assert_eq!(s.moved("acme").await, json!(false));
    f.both_again(STAMPS[1]);
    let (_, shown) = s.send("GET", "/admin/tenants", &platform(), "").await;
    let acme = entry(&shown, "acme");
    assert_eq!(acme["files_moved"], true, "{acme}");
    assert_eq!(entry(&shown, "beta")["files_moved"], false);
    assert!(!acme.to_string().contains(STAMPS[1]), "{acme}");
    assert!(!acme.to_string().contains(&*f.root.to_string_lossy()));

    let own = tenant_admin("acme");
    let (status, policies) = s.send("GET", POLICIES, &own, "").await;
    assert_eq!(status, StatusCode::OK, "{policies}");
    assert_eq!(policies["path"], "policy/policy.cedar");
    assert_eq!(
        policies["sha256"],
        hex::encode(sha2::Sha256::digest(POLICY))
    );
    let (status, keys) = s.send("GET", jwks, "", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.state.metrics.tenant_builds_failed(), 0);
    assert!(
        Arc::ptr_eq(&s.spec("acme"), &spec),
        "nothing is put in force"
    );
    assert_eq!(s.moved("acme").await, true);

    // The secrets are those of the files, and the places of another swap are found as well.
    f.both_again(STAMPS[2]);
    let files = read_checked(&f.tenants(), &spec).unwrap();
    let secret = spec.file.approvals.notify.as_ref().unwrap();
    let secret = secret.secret_path.as_deref().unwrap();
    assert!(secret.starts_with(f.in_tenant("acme", "secrets").join(STAMPS[0])));
    with_checked(Arc::new(files), || {
        let (_, text) =
            crate::upstream_credentials::read_secret("s", "secret", None, Some(secret), &|_| None)
                .unwrap();
        assert_eq!(*text, format!("{}\n", "secrets/approvals".repeat(3)));
    });
    let (id, keyring) = (tenant_id("acme"), s.state.tenants());
    let (of, tenant_keys) = keyring.routable(&id).unwrap();
    let build = move |app: &AppState| {
        crate::tenancy::runtime::read_and_build(app, &of, &tenant_keys).map(drop)
    };
    s.state.blocking(build).await.unwrap();

    let body = s.reload().await;
    assert_eq!(
        body["changes"]["unchanged"],
        json!(["acme", "beta"]),
        "{body}"
    );
    let after = entry(&body, "acme");
    let mut policies_after = s.send("GET", POLICIES, &own, "").await.1;
    policies_after["loaded_at"] = policies["loaded_at"].clone();
    assert_eq!(policies_after, policies);
    for key in ["digest", "files", "loaded_at"] {
        assert_eq!(after[key], acme[key], "{key}");
    }
    assert!(after.get("files_moved").is_none(), "{after}");
    assert_eq!(s.moved("acme").await, false);
    assert!(!Arc::ptr_eq(&s.spec("acme"), &spec));
    assert_eq!(s.send("GET", jwks, "", "").await.1, keys);
}

/// Files at another place that are not the ones of the last load are refused, each for its own
/// reason, and no other use of the tenants changes: the spec in force, the tenant's notifiers and
/// another tenant's routes. With the same files again, the tenant is built.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_files_at_another_place_are_refused() {
    type Change = fn(&Path);
    let cases: [(&str, Change, &str); 9] = [
        (
            "policy",
            |new| std::fs::write(new.join("policy.cedar"), format!("{POLICY}\n")).unwrap(),
            OTHERS,
        ),
        (
            "secrets",
            |new| std::fs::write(new.join("token"), "another-token-of-16").unwrap(),
            OTHERS,
        ),
        (
            "secrets",
            |new| mode(&new.join("token"), 0o644),
            "`secrets/token`: the file has mode 0644",
        ),
        (
            "secrets",
            |new| mode(&new.join("leases"), 0o660),
            "`secrets/leases`: the file has mode 0660",
        ),
        (
            "secrets",
            |new| std::fs::remove_file(new.join("hmac")).unwrap(),
            "secret_path `secrets/hmac` cannot be resolved",
        ),
        (
            "secrets",
            |new| {
                let outside = new.ancestors().nth(4).unwrap().join("outside");
                std::fs::rename(new.join("token"), &outside).unwrap();
                symlink(outside, new.join("token")).unwrap();
            },
            "`secrets/token` resolves outside the tenant's directory",
        ),
        (
            "secrets",
            |new| {
                let outside = new.ancestors().nth(4).unwrap().join("outside");
                std::fs::rename(new, &outside).unwrap();
                symlink(outside, new).unwrap();
            },
            "resolves outside the tenant's directory",
        ),
        (
            "secrets",
            |new| {
                std::fs::hard_link(new.join("token"), new.join("another-name")).unwrap();
            },
            "`secrets/token` has more than one name",
        ),
        (
            "policy",
            |new| {
                std::fs::remove_file(new.join("policy.cedar")).unwrap();
                symlink("../../sink.pem", new.join("policy.cedar")).unwrap();
            },
            "is the file of [policy] policies_path too",
        ),
    ];
    for (n, (volume, change, want)) in cases.into_iter().enumerate() {
        let f = Fixture::with_loopback();
        f.mounted("acme");
        f.tenant("beta", true);
        let s = f.start();
        let spec = s.spec("acme");
        let workers = s.state.tenants().workers_of("acme").unwrap();
        let (at, kept) = (f.in_tenant("acme", volume), f.root.join("kept"));
        Fixture::copy(&at.join(STAMPS[0]), &kept);
        Fixture::write_again(&at, STAMPS[1], change);
        let why = refusal(&f, &spec);
        assert!(why.to_string().contains(want), "{n}: {why}");
        // What decides whether a guard reload keeps what it knows of the tenant's policies.
        let others = matches!(why, NotAsChecked::OtherFiles(_));
        assert_eq!(others, want == OTHERS, "{n}: {why}");
        assert_eq!(s.policies("acme").await, StatusCode::NOT_FOUND, "{n}");
        assert_eq!(s.policies("beta").await, StatusCode::OK, "{n}");
        assert_eq!(s.state.metrics.tenant_builds_failed(), 1, "{n}");
        assert!(Arc::ptr_eq(&s.spec("acme"), &spec), "{n}");
        let now = s.state.tenants().workers_of("acme").unwrap();
        assert!(Arc::ptr_eq(&now, &workers), "{n}");
        // As they were, at a third place.
        Fixture::write_again(&at, STAMPS[2], |new| {
            std::fs::remove_dir_all(new).unwrap();
            Fixture::copy(&kept, new);
        });
        read_checked(&f.tenants(), &spec).unwrap_or_else(|e| panic!("{n}: {e}"));
        s.reload().await;
        assert_eq!(s.policies("acme").await, StatusCode::OK, "{n}");
    }
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Only the owner of a secret file is another one at its new place: refused. (Where this process may
/// give a file away.)
#[test]
fn a_secret_file_of_another_owner_is_refused_at_another_place() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let spec = f.start().spec("acme");
    Fixture::write_again(&f.in_tenant("acme", "secrets"), STAMPS[1], |new| {
        std::os::unix::fs::chown(new.join("token"), Some(4242), None).unwrap();
    });
    let why = refused(&f, &spec);
    assert!(
        why.contains("`secrets/token`: the file is owned by uid 4242"),
        "{why}"
    );
}

/// The mode that counts is that of the file when its bytes were read: one that was open to others
/// then, and is not any more when all are read, is refused.
#[test]
fn a_secret_file_at_another_place_is_judged_as_it_was_read() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let spec = f.start().spec("acme");
    let secrets = f.in_tenant("acme", "secrets");
    Fixture::write_again(&secrets, STAMPS[1], |new| {
        mode(&new.join("approvals"), 0o644);
    });
    let (file, strict) = (secrets.join("approvals"), Rc::new(Cell::new(false)));
    let (read, made) = (Cell::new(false), Rc::clone(&strict));
    let hook = move |name: &str| {
        // Before the file that comes after it.
        if read.replace(read.get() || name == "secrets/approvals") {
            mode(&file, 0o600);
            made.set(true);
        }
    };
    let why = before_each_file(hook, || refused(&f, &spec));
    assert!(strict.get());
    assert!(
        why.contains("`secrets/approvals`: the file has mode 0644"),
        "{why}"
    );
    read_checked(&f.tenants(), &spec).unwrap();
}

/// A secret file open to others is refused at another place exactly when a load refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_at_another_place_judges_the_secret_files_that_a_load_judges() {
    for name in SECRET_FILES {
        let f = Fixture::with_loopback();
        f.mounted("acme");
        let s = f.start();
        let spec = s.spec("acme");
        Fixture::write_again(&f.in_tenant("acme", "secrets"), STAMPS[1], |new| {
            mode(&new.join(name.strip_prefix("secrets/").unwrap()), 0o644);
        });
        let built = read_checked(&f.tenants(), &spec).map(drop);
        s.reload().await;
        let loaded = s.last_error("acme").map_or(Ok(()), Err);
        let taken = OF_SINK.contains(&name);
        assert_eq!(built.is_ok(), taken, "{name}: {built:?}");
        assert_eq!(loaded.is_ok(), taken, "{name}: {loaded:?}");
    }
}

/// The HMAC key and the client key of an export sink are for the sink to judge, at another place
/// too: with one of them open to others the tenant is served, before and after its volumes are
/// written again, and the sink is left out as after a load, by the owner and mode that its file has
/// now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sink_that_may_not_read_its_file_is_left_out_at_another_place_too() {
    for name in OF_SINK {
        let f = Fixture::with_loopback();
        f.mounted("acme");
        let file = f.in_tenant("acme", name);
        mode(&file, 0o644);
        let s = f.start();
        assert!(s.serves("acme"), "{name}: {:?}", s.last_error("acme"));
        let without_sink = ([Some(false), Some(false)], false);
        assert_eq!(running(&s), without_sink, "{name}");
        f.both_again(STAMPS[1]);
        assert_eq!(s.policies("acme").await, StatusCode::OK, "{name}");
        assert_eq!(s.state.metrics.tenant_builds_failed(), 0, "{name}");

        let spec = s.spec("acme");
        let export = &spec.file.audit.export[0];
        let recorded = match name {
            "secrets/hmac" => &export.hmac_secret_path,
            _ => &export.client_key_pem_path,
        };
        let files = read_checked(&f.tenants(), &spec).unwrap();
        let why = with_checked(Arc::new(files), || {
            crate::tls::read_file(recorded.as_deref().unwrap(), 4096, true).unwrap_err()
        });
        assert!(why.contains("the file has mode 0644"), "{name}: {why}");
        start_again(&s).await;
        assert_eq!(running(&s), without_sink, "{name}");
        mode(&file, 0o600);
        start_again(&s).await;
        assert_eq!(running(&s), ([Some(false), Some(false)], true), "{name}");
    }
}

/// With two export sinks of which one may not read its file, neither runs, before and after the
/// volumes are written again, and the tenant is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_sink_that_may_not_read_its_file_keeps_the_others_from_running() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    f.append(
        "\n[[audit.export]]\nname = \"second\"\nformat = \"webhook\"\n\
         url = \"https://127.0.0.1:9/second\"\ntoken_path = \"secrets/token\"\n",
    );
    mode(&f.in_tenant("acme", "secrets/hmac"), 0o644);
    let s = f.start();
    let neither = ([Some(false), Some(false)], false);
    assert_eq!(running(&s), neither);
    f.both_again(STAMPS[1]);
    assert_eq!(s.policies("acme").await, StatusCode::OK);
    start_again(&s).await;
    assert_eq!(running(&s), neither);
    mode(&f.in_tenant("acme", "secrets/hmac"), 0o600);
    start_again(&s).await;
    assert_eq!(running(&s), ([Some(false), Some(false)], true));
}

/// A state that is built already goes on when the volumes are written again with other files, and is
/// not built from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_built_state_goes_on_after_a_swap() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let s = f.start();
    assert_eq!(s.policies("acme").await, StatusCode::OK);
    let policy = f.in_tenant("acme", "policy");
    Fixture::write_again(&policy, STAMPS[1], |new| {
        std::fs::write(new.join("policy.cedar"), "not a policy").unwrap();
    });
    let (status, body) = s.send("GET", POLICIES, &tenant_admin("acme"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sha256"], hex::encode(sha2::Sha256::digest(POLICY)));
    assert_eq!(s.moved("acme").await, true);
}

/// The names have to hold a secret exactly where they did: a file that was a secret by a link to
/// one, and is a file of its own now with the same bytes, is refused at another place too; and so
/// is one that has become a secret.
#[test]
fn a_file_that_is_a_secret_no_more_is_refused_at_another_place() {
    for was_secret in [true, false] {
        let f = Fixture::with_loopback();
        f.tenant_of_volumes("acme");
        let certificate = f.in_tenant("acme", "sink.pem");
        let text = std::fs::read_to_string(&certificate).unwrap();
        f.put("acme", "secrets/leases", &text);
        let link = || {
            std::fs::remove_file(&certificate).unwrap();
            symlink("secrets/leases", &certificate).unwrap();
        };
        let file = || {
            std::fs::remove_file(&certificate).unwrap();
            std::fs::write(&certificate, &text).unwrap();
        };
        if was_secret {
            link();
        }
        let secrets = f.in_tenant("acme", "secrets");
        Fixture::mount(&secrets, STAMPS[0]);
        let s = f.start();
        let spec = s.spec("acme");
        assert_eq!(spec.files.get("sink.pem").unwrap().secret, was_secret);
        Fixture::write_again(&secrets, STAMPS[1], |_| {});
        read_checked(&f.tenants(), &spec).unwrap();
        if was_secret {
            file();
        } else {
            link();
        }
        let why = refused(&f, &spec);
        assert!(why.contains(OTHERS), "{was_secret}: {why}");
    }
}

/// One file that two names led to when the tenant was loaded can still be one at its new place. When
/// it is two now, one could be open to others where the other is not, so they are refused. Two that
/// have become one are the same files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_with_two_names_is_one_file_at_another_place_too() {
    let f = Fixture::with_loopback();
    f.tenant_of_volumes("acme");
    let [hmac, token] = ["secrets/hmac", "secrets/token"].map(|n| f.in_tenant("acme", n));
    std::fs::copy(&hmac, &token).unwrap();
    let secrets = f.in_tenant("acme", "secrets");
    let one = |new: &Path| {
        std::fs::remove_file(new.join("token")).unwrap();
        symlink("hmac", new.join("token")).unwrap();
    };
    let two = |new: &Path| {
        std::fs::remove_file(new.join("token")).unwrap();
        std::fs::copy(new.join("hmac"), new.join("token")).unwrap();
    };
    Fixture::mount(&secrets, STAMPS[0]);
    let s = f.start();
    let spec_of_two = s.spec("acme");
    Fixture::write_again(&secrets, STAMPS[1], one);
    // It is a secret of a load by one of its names, whatever the other is.
    let file = secrets.join("hmac");
    mode(&file, 0o644);
    let why = refused(&f, &spec_of_two);
    assert!(why.contains("the file has mode 0644"), "{why}");
    mode(&file, 0o600);
    let files = read_checked(&f.tenants(), &spec_of_two).unwrap();
    let export = &spec_of_two.file.audit.export[0];
    with_checked(Arc::new(files), || {
        for path in [&export.token_path, &export.hmac_secret_path] {
            let read = crate::tls::read_file(path.as_deref().unwrap(), 4096, true).unwrap();
            assert_eq!(read, format!("{}\n", "secrets/hmac".repeat(3)).as_bytes());
        }
    });
    s.reload().await;
    let spec_of_one = s.spec("acme");
    assert!(!Arc::ptr_eq(&spec_of_one, &spec_of_two));
    Fixture::write_again(&secrets, STAMPS[2], one);
    read_checked(&f.tenants(), &spec_of_one).unwrap();
    Fixture::write_again(&secrets, STAMPS[3], two);
    let why = refusal(&f, &spec_of_one);
    assert!(matches!(why, NotAsChecked::OtherFiles(_)), "{why}");
    assert!(why.to_string().contains(OTHERS), "{why}");
}

/// A volume that is written again while its files are read is refused, with the old directory still
/// there: the places were found in one pass, and the files are of all of them or of none. That is so
/// when the files were at another place before, and when they were not. The next read gives them.
#[test]
fn a_swap_in_the_middle_of_the_reads_is_refused() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let spec = f.start().spec("acme");
    let secrets = f.in_tenant("acme", "secrets");
    for (before, [next, during]) in [[STAMPS[1], STAMPS[2]], [STAMPS[3], STAMPS[4]]]
        .into_iter()
        .enumerate()
    {
        if before == 1 {
            Fixture::write_again(&secrets, next, |_| {});
        }
        let (at, seen) = (secrets.clone(), Rc::new(Cell::new(0)));
        let count = Rc::clone(&seen);
        let swap = move |name: &str| {
            count.set(count.get() + 1);
            if name == "secrets/leases" {
                // The old directory stays, so that every file is still read there.
                let old = std::fs::canonicalize(at.join("..data")).unwrap();
                let kept = at.join("kept");
                Fixture::copy(&old, &kept);
                Fixture::write_again(&at, during, |_| {});
                std::fs::rename(&kept, &old).unwrap();
            }
        };
        let why = before_each_file(swap, || refused(&f, &spec));
        assert!(why.contains("changed while the tenant was loaded"), "{why}");
        assert_eq!(seen.get(), 9, "every file was read, once");
        read_checked(&f.tenants(), &spec).unwrap();
    }
}

/// The directory of a volume that was written again is exchanged with a link, at any step of the
/// read for a build and for one or more steps. The link leads to a directory outside the tenant's that holds the same volume:
/// the same names and bytes at the same places, so that only the mode of a file tells it from the
/// tenant's. The files are the tenant's own or the read is refused.
#[test]
fn files_at_another_place_are_never_from_outside() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let spec = f.start().spec("acme");
    f.both_again(STAMPS[1]);
    let (at, outside) = (f.in_tenant("acme", "secrets"), f.root.join("outside"));
    std::fs::create_dir(&outside).unwrap();
    Fixture::copy(&at.join(STAMPS[1]), &outside.join(STAMPS[1]));
    symlink(STAMPS[1], outside.join("..data")).unwrap();
    let secrets = SECRET_FILES.map(|name| name.strip_prefix("secrets/").unwrap());
    for name in secrets {
        symlink(Path::new("..data").join(name), outside.join(name)).unwrap();
        mode(&outside.join(name), 0o400);
    }
    let kept = f.in_tenant("acme", "kept");
    let away = {
        let (at, kept) = (at.clone(), kept.clone());
        move || {
            std::fs::rename(&at, &kept).unwrap();
            symlink(&outside, &at).unwrap();
        }
    };
    let back = {
        let (at, kept) = (at.clone(), kept.clone());
        move || {
            std::fs::remove_file(&at).unwrap();
            std::fs::rename(&kept, &at).unwrap();
        }
    };
    // Whether the files were given, each with the mode of the tenant's own.
    let given = || {
        let Ok(files) = read_checked(&f.tenants(), &spec) else {
            return false;
        };
        with_checked(Arc::new(files), || {
            for name in secrets {
                let recorded = at.join(STAMPS[0]).join(name);
                let (_, _, mode) = checked_file(&recorded, 4096).unwrap().unwrap();
                assert_eq!(mode & 0o777, 0o600, "{name} is from outside");
            }
        });
        true
    };
    both_ways(|| {
        let steps = Rc::new(Cell::new(0));
        let count = Rc::clone(&steps);
        assert!(meanwhile::during(
            move |_| count.set(count.get() + 1),
            given
        ));
        let (steps, mut refused) = (steps.get(), 0);
        for stays in [usize::MAX, 1, 2, 5] {
            for n in 0..steps {
                let (out, again, mut step) = (away.clone(), back.clone(), 0);
                let exchange = move |_: meanwhile::At<'_>| {
                    if step == n {
                        out();
                    } else if step > n && step - n == stays {
                        again();
                    }
                    step += 1;
                };
                refused += usize::from(!meanwhile::during(exchange, given));
                if kept.exists() {
                    back();
                }
            }
        }
        assert!(steps > 10 && refused > steps / 2, "{refused} of {steps}");
    });
    away();
    let why = refused(&f, &spec);
    assert!(
        why.contains("resolves outside the tenant's directory"),
        "{why}"
    );
}

/// Another `tenant.toml` is refused before a file is read when a path of it leads elsewhere: with
/// one file more, one less, or the same ones. The status does not call that a move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_tenant_file_is_refused_before_its_files_are_read() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let s = f.start();
    let spec = s.spec("acme");
    f.both_again(STAMPS[1]);
    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(f.in_tenant("acme", "ca.pem"), "a file more").unwrap();
    for other in [
        format!("{text}ca_pem_path = \"ca.pem\"\n"),
        text.replace("hmac_secret_path = \"secrets/hmac\"\n", ""),
        format!("{text}# the same files\n"),
    ] {
        assert_ne!(other, text);
        std::fs::write(&toml, other).unwrap();
        let unread = |name: &str| panic!("`{name}` is read");
        let why = before_each_file(unread, || refusal(&f, &spec));
        assert!(matches!(why, NotAsChecked::OtherFiles(_)), "{why}");
        assert!(why.to_string().contains(CHANGED), "{why}");
        assert_eq!(s.moved("acme").await, Value::Null);
    }
    std::fs::write(&toml, text).unwrap();
    assert_eq!(s.moved("acme").await, true);
    read_checked(&f.tenants(), &spec).unwrap();
}

/// In a directory without links nothing leads elsewhere: the files are given as before, a changed
/// one is refused with the message for that, and the mode of a secret file is left to what reads
/// it. A file put in the place of another with the same bytes is the same file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_directory_is_read_as_before() {
    let f = Fixture::with_loopback();
    f.tenant_with_secrets("acme", true);
    let s = f.start();
    let spec = s.spec("acme");
    let token = f.in_tenant("acme", "secrets/token");
    let text = std::fs::read_to_string(&token).unwrap();
    std::fs::copy(&token, f.in_tenant("acme", "new")).unwrap();
    std::fs::rename(f.in_tenant("acme", "new"), &token).unwrap();
    assert_eq!(s.moved("acme").await, false);
    assert!(read_checked(&f.tenants(), &spec).is_ok());
    mode(&token, 0o644);
    assert!(read_checked(&f.tenants(), &spec).is_ok());
    mode(&token, 0o600);
    std::fs::write(&token, "another-token-of-16").unwrap();
    let why = read_checked(&f.tenants(), &spec).err().unwrap();
    assert!(matches!(why, NotAsChecked::OtherFiles(_)), "{why}");
    assert!(
        why.to_string()
            .contains("changed since the tenants reload checked them"),
        "{why}"
    );
    assert_eq!(s.moved("acme").await, false);
    std::fs::write(&token, text).unwrap();
    assert_eq!(s.policies("acme").await, StatusCode::OK);
}

/// A file the server writes has no digest, so it has to be at the place that was loaded: with its
/// directory elsewhere the files are refused until a tenants reload, and the status says so, also
/// when no other file moved. With its directory where it was, the state is built after a swap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_the_server_writes_is_never_taken_elsewhere() {
    let mut f = Fixture::with_loopback();
    crate::tenancy::routes::routes_tests::listener_with_client_certificates(
        &mut f.config,
        f._tmp.path(),
    );
    f.mounted("acme");
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let uri = rcgen::string::Ia5String::try_from("spiffe://example.org").unwrap();
    ca.subject_alt_names = vec![rcgen::SanType::URI(uri)];
    let ca = ca
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let x5c = base64::engine::general_purpose::STANDARD.encode(ca.der());
    let bundle = json!({
        "keys": [{"use": "x509-svid", "kty": "EC", "x5c": [x5c]}],
        "spiffe_sequence": 1,
    });
    f.put("acme", "bootstrap.json", &bundle.to_string());
    for dir in ["state-1", "state-2"] {
        std::fs::create_dir(f.in_tenant("acme", dir)).unwrap();
    }
    let state = f.in_tenant("acme", "state");
    symlink("state-1", &state).unwrap();
    f.append(
        "[[agents]]\nid = \"spiffe\"\n\
         tls_client_spiffe_bundle_url = \"https://mcp.example.com/bundle\"\n\
         tls_client_auth_san_uri = \"spiffe://example.org/ns/agents/sa/spiffe\"\n\
         tls_client_spiffe_bundle_profile = \"https_spiffe\"\n\
         tls_client_spiffe_bundle_endpoint_spiffe_id = \"spiffe://example.org/spire/server\"\n\
         tls_client_spiffe_bundle_bootstrap_path = \"bootstrap.json\"\n\
         tls_client_spiffe_bundle_state_path = \"state/state.json\"\n",
    );
    let mut s = f.start();
    // The requests here come as over the TLS listener.
    s.app = s.app.layer(axum::Extension(crate::listen::ServedOverTls));
    assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
    let spec = s.spec("acme");
    let lead_to = |dir: &str| {
        std::fs::remove_file(&state).unwrap();
        symlink(dir, &state).unwrap();
    };
    let is_refused = || {
        let why = refusal(&f, &spec);
        assert!(matches!(why, NotAsChecked::OtherFiles(_)), "{why}");
        let why = why.to_string();
        assert!(why.contains("a file that the server writes"), "{why}");
    };
    assert_eq!(s.moved("acme").await, false);
    lead_to("state-2");
    is_refused();
    assert_eq!(s.moved("acme").await, true);
    lead_to("state-1");
    assert_eq!(s.moved("acme").await, false);
    f.both_again(STAMPS[1]);
    read_checked(&f.tenants(), &spec).unwrap();
    assert_eq!(s.policies("acme").await, StatusCode::OK);
    assert_eq!(s.state.metrics.tenant_builds_failed(), 0);
    lead_to("state-2");
    is_refused();
    assert_eq!(s.moved("acme").await, true);
    s.reload().await;
    read_checked(&f.tenants(), &s.spec("acme")).unwrap();
    assert_eq!(s.moved("acme").await, false);
}

/// A guard reload checks a tenant whose volumes were written again from the files at their new
/// places, and names it as not checked when they are others. The tenant's own policy reload does not
/// put the places in force when nothing changed, and its state is built all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_reload_and_a_policy_reload_after_a_swap() {
    let mut f = Fixture::with_loopback();
    let guard = f.root.join("guard.cedar");
    let forbid = |tenant: &str| {
        let when = format!("context.attenuo_tenant == \"{tenant}\"");
        format!("@id(\"{tenant}\") forbid(principal, action, resource) when {{ {when} }};\n")
    };
    std::fs::write(&guard, forbid("one")).unwrap();
    f.config.tenancy.as_mut().unwrap().guard_policies = Some(guard.clone());
    f.mounted("acme");
    let s = f.start();
    let spec = s.spec("acme");
    f.both_again(STAMPS[1]);
    std::fs::write(&guard, forbid("two")).unwrap();
    let who = platform();
    let reload = || s.send("POST", "/admin/guard/reload", &who, "");
    let (status, body) = reload().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], true, "{body}");
    assert_eq!(s.policies("acme").await, StatusCode::OK);

    let own = tenant_admin("acme");
    f.both_again(STAMPS[2]);
    let (status, body) = s
        .send("POST", "/t/acme/admin/policies/reload", &own, "")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], false, "{body}");
    assert!(Arc::ptr_eq(&s.spec("acme"), &spec));
    assert_eq!(s.moved("acme").await, true);
    std::fs::write(&guard, forbid("three")).unwrap();
    assert_eq!(reload().await.1["complete"], true);
    assert_eq!(s.policies("acme").await, StatusCode::OK);

    let policy = f.in_tenant("acme", "policy");
    Fixture::write_again(&policy, STAMPS[3], |new| {
        std::fs::write(new.join("policy.cedar"), format!("{POLICY}\n")).unwrap();
    });
    let (status, body) = reload().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    assert_eq!(body["stopped"], json!([]), "{body}");
    let why = body["not_checked"].to_string();
    assert!(why.contains("acme") && why.contains(OTHERS), "{why}");
}

/// A tenant's own policy reload that finds another policy file loads all of the tenant's files, so
/// it puts the new places of all of them in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_reload_with_another_policy_file_puts_the_places_in_force() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let s = f.start();
    assert_eq!(s.policies("acme").await, StatusCode::OK);
    f.both_again(STAMPS[1]);
    Fixture::write_again(&f.in_tenant("acme", "policy"), STAMPS[2], |new| {
        std::fs::write(new.join("policy.cedar"), format!("{POLICY}\n")).unwrap();
    });
    assert_eq!(s.moved("acme").await, true);
    let own = tenant_admin("acme");
    let reload = "/t/acme/admin/policies/reload";
    let (status, body) = s.send("POST", reload, &own, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    let spec = s.spec("acme");
    let secret = spec.file.approvals.notify.as_ref().unwrap();
    let secret = secret.secret_path.as_deref().unwrap();
    assert!(secret.starts_with(f.in_tenant("acme", "secrets").join(STAMPS[1])));
    assert_eq!(s.moved("acme").await, false);
}

/// Whether the two notifiers of `acme` are held, and whether its export sink runs.
fn running(s: &Server) -> ([Option<bool>; 2], bool) {
    let workers = s.state.tenants().workers_of("acme").expect("workers");
    let notifiers = [
        workers.approval_notifier().map(|n| n.is_held()),
        workers.lease_notifier().map(|n| n.is_held()),
    ];
    (notifiers, workers.audit_export().is_some())
}

/// Start the notifiers and export sinks of `acme` anew.
async fn start_again(s: &Server) {
    let gone = s.state.tenants().workers_lock().remove("acme");
    drop(gone.expect("workers"));
    s.state.blocking(crate::tenancy::forget_unserved).await;
}

/// The notifiers and export sinks start from the files at their new places.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notifiers_and_sinks_start_after_a_swap() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let s = f.start();
    f.both_again(STAMPS[1]);
    let all = ([Some(false), Some(false)], true);
    assert_eq!(running(&s), all);
    start_again(&s).await;
    assert_eq!(running(&s), all);
}

/// Where the files are is told for a tenant that is loaded and disabled too, and is null when a
/// name leads to no file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_of_a_disabled_tenant_and_of_a_missing_file() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    f.mounted("off");
    let toml = f.in_tenant("off", spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    let text = text.replacen("enabled = true", "enabled = false", 1);
    std::fs::write(&toml, text).unwrap();
    let s = f.start();
    assert!(!s.serves("off"));
    assert_eq!(s.moved("off").await, false);
    Fixture::write_again(&f.in_tenant("off", "secrets"), STAMPS[1], |_| {});
    assert_eq!(s.moved("off").await, true);
    assert_eq!(s.moved("acme").await, false);
    Fixture::write_again(&f.in_tenant("acme", "secrets"), STAMPS[1], |new| {
        std::fs::remove_file(new.join("hmac")).unwrap();
    });
    assert_eq!(s.moved("acme").await, Value::Null);
}

/// Where the files are is not known while they do not answer: `GET /admin/tenants` answers all the
/// same, with null.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_does_not_wait_for_files_that_do_not_answer() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let s = f.start();
    f.both_again(STAMPS[1]);
    assert_eq!(s.moved("acme").await, true);
    let what = "the places of the tenants' files";
    let limit = Duration::from_millis(20);
    s.state.reload_reads.set_limits(&[(what, limit)]);
    let held = crate::read_limits_tests::hold(&s.state, what);
    let (status, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry(&body, "acme")["files_moved"], Value::Null);
    assert_eq!(entry(&body, "acme")["loaded"], true);
    drop(held);
    s.state.reload_reads.set_limits(&[]);
    assert_eq!(s.moved("acme").await, true);
}

/// Make `tenant.toml` of `tenant` `len` bytes long, with a comment at its end.
fn grow(f: &Fixture, tenant: &str, len: u64) {
    let toml = f.in_tenant(tenant, spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    let room = usize::try_from(len).unwrap() - text.len() - 2;
    std::fs::write(&toml, format!("{text}#{}\n", "x".repeat(room))).unwrap();
}

/// A `tenant.toml` that became larger than [`spec::LOOK_BYTES`] is not read for the list: only its
/// own tenant is not told, and so with five of them, each listed before the others. One that was
/// loaded so large is not told either: its tenant is served, and the cluster report reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_tenant_file_keeps_no_other_tenant_from_the_status() {
    let f = Fixture::with_loopback();
    let large = ["a1", "a2", "a3", "a4", "a5"];
    for tenant in large {
        f.tenant(tenant, true);
    }
    f.mounted("acme");
    for (tenant, len) in [
        ("loaded-large", spec::LOOK_BYTES + 1),
        ("loaded-largest-told", spec::LOOK_BYTES),
    ] {
        f.tenant(tenant, true);
        grow(&f, tenant, len);
    }
    let s = f.start();
    assert_eq!(s.policies("loaded-large").await, StatusCode::OK);
    let id = TenantId::parse("loaded-large").unwrap();
    assert!(spec::files_state(&f.tenants(), &id).unwrap().enabled);
    assert_eq!(s.moved("a1").await, false);
    f.both_again(STAMPS[1]);
    for grown in [&large[..1], &large[..]] {
        for tenant in grown {
            f.tenant(tenant, true);
            grow(&f, tenant, 31 << 19);
        }
        let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
        for tenant in large {
            let want = if grown.contains(&tenant) {
                Value::Null
            } else {
                json!(false)
            };
            assert_eq!(entry(&body, tenant)["files_moved"], want, "{tenant}");
        }
        assert_eq!(entry(&body, "acme")["files_moved"], true);
        assert_eq!(entry(&body, "loaded-large")["files_moved"], Value::Null);
        assert_eq!(entry(&body, "loaded-largest-told")["files_moved"], false);
    }
}

/// A `tenant.toml` that grows between the look at its size and the read is refused by the read and
/// not told. So it is when its paths are not followed in time, those the server writes too.
#[test]
fn the_look_at_one_tenant_is_bounded() {
    use crate::tenancy::paths::{TenantDir, AFTER_SIZE};
    let f = Fixture::with_loopback();
    f.mounted("acme");
    let spec = f.start().spec("acme");
    f.both_again(STAMPS[1]);
    let now = || spec::moved_now(&f.tenants(), &spec);
    assert_eq!(now(), Some(true));
    let none = Duration::ZERO;
    assert_eq!(spec::moved_within(&f.tenants(), &spec, none), None);
    let open = || TenantDir::open(&f.tenants(), TenantId::parse("acme").unwrap()).unwrap();
    let (mut dir, state) = (open(), Path::new("bundle.json"));
    dir.written_file("state", state).unwrap();
    dir.until(std::time::Instant::now());
    let late = dir.written_file("state", state).unwrap_err();
    assert!(late.contains("too long"), "{late}");

    let toml = f.in_tenant("acme", spec::TENANT_FILE);
    let text = std::fs::read(&toml).unwrap();
    let (at, grown) = (toml.clone(), [&text[..], &vec![b'#'; 31 << 19]].concat());
    let grows = move || std::fs::write(&at, &grown).unwrap();
    AFTER_SIZE.with(|h| *h.borrow_mut() = Some(Box::new(grows)));
    let told = now();
    std::fs::write(&toml, &text).unwrap();
    let dir = open();
    let read = dir.read_file_of(&dir.root().join(spec::TENANT_FILE), spec::LOOK_BYTES);
    AFTER_SIZE.with(|h| *h.borrow_mut() = None);
    assert_eq!(told, None);
    assert_eq!(read.map(|_| ()).unwrap_err(), "grew while it was read");
    std::fs::write(&toml, text).unwrap();
    assert_eq!(now(), Some(true));
}

/// A tenant whose files do not answer costs the status of those after it, not of those before it,
/// and none of those after it is looked at once the list was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tenants_looked_at_in_time_are_told() {
    let f = Fixture::with_loopback();
    f.mounted("acme");
    f.tenant("beta", true);
    f.tenant("gamma", true);
    let s = f.start();
    f.both_again(STAMPS[1]);
    let what = "the places of the tenants' files";
    let of = |tenant: &str| format!("{what}, for their list: {tenant}");
    let limit = Duration::from_secs(2);
    s.state.reload_reads.set_limits(&[(what, limit)]);
    let beta = crate::read_limits_tests::hold(&s.state, &of("beta"));
    let (_, body) = s.send("GET", "/admin/tenants", &platform(), "").await;
    beta.began(1).await;
    for (tenant, want) in [
        ("acme", json!(true)),
        ("beta", Value::Null),
        ("gamma", Value::Null),
    ] {
        assert_eq!(entry(&body, tenant)["files_moved"], want, "{tenant}");
    }
    let gamma = crate::read_limits_tests::hold(&s.state, &of("gamma"));
    drop(beta);
    let began = std::time::Instant::now();
    while s
        .state
        .reload_reads
        .unended(&format!("{what}, for their list"))
        > 0
    {
        assert!(began.elapsed().as_secs() < 30, "gamma is looked at");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(gamma);
}
