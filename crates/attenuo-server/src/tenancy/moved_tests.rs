//! A tenant's directory whose tree changes at any moment of a read or a write: what the server
//! reads is the tenant's own or nothing, and what it writes goes into the tenant's own
//! directory or nowhere. A directory of the tenant is exchanged with a link that leads to one
//! outside which holds files of the same names, each good for its key, so that only the place
//! of a file tells it from the tenant's.

use std::collections::BTreeSet;
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use attenuo_core::TenantId;

use super::*;
use crate::tenancy::beneath::{both_ways, meanwhile};
use crate::tenancy::files::{checked, with_checked, CheckedFiles};
use crate::tenancy::{egress, spec};

/// The mark of a file outside the tenant's directory.
const OUTSIDE: &str = "from-outside";

fn write_secret(at: &Path, text: &str) {
    std::fs::write(at, text).unwrap();
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn alpha() -> TenantId {
    TenantId::parse("alpha").unwrap()
}

/// A directory of the tenant, and the link that takes its place.
#[derive(Clone)]
struct Moved {
    dir: PathBuf,
    outside: PathBuf,
}

impl Moved {
    /// The directory `name` of `tenant`, and a new directory beside the tenants' one.
    fn new(f: &Fixture, tenant: &Path, name: &str) -> Self {
        let outside = tenant
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .join("outside");
        assert!(outside.starts_with(std::fs::canonicalize(f._tmp.path()).unwrap()));
        std::fs::create_dir(tenant.join(name)).unwrap();
        std::fs::create_dir(&outside).unwrap();
        Self {
            dir: tenant.join(name),
            outside,
        }
    }

    fn kept(&self) -> PathBuf {
        self.dir.with_extension("kept")
    }

    fn away(&self) {
        std::fs::rename(&self.dir, self.kept()).unwrap();
        symlink(&self.outside, &self.dir).unwrap();
    }

    fn back(&self) {
        std::fs::remove_file(&self.dir).unwrap();
        std::fs::rename(self.kept(), &self.dir).unwrap();
    }

    fn is_away(&self) -> bool {
        self.kept().exists()
    }

    /// The names in the directory outside.
    fn names_outside(&self) -> BTreeSet<String> {
        std::fs::read_dir(&self.outside)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Do `f` once for each step it takes beneath the tenant's directory, with the directory
    /// away from that step on, and once more for each with the directory back one step later.
    /// Gives how many steps there are, and what `f` gave when nothing moved.
    fn at_every_step<R>(&self, mut f: impl FnMut(bool) -> R) -> (Steps, R) {
        let count = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
        let counted = Arc::clone(&count);
        let unmoved = meanwhile::during(
            move |at| {
                counted.0.fetch_add(1, Ordering::SeqCst);
                if matches!(at, meanwhile::At::Walk(_)) {
                    counted.1.fetch_add(1, Ordering::SeqCst);
                }
            },
            || f(false),
        );
        let steps = count.0.load(Ordering::SeqCst);
        let walks = count.1.load(Ordering::SeqCst);
        for back in [false, true] {
            for at in 0..steps {
                let (moved, mut step) = (self.clone(), 0);
                meanwhile::during(
                    move |_| {
                        if step == at {
                            moved.away();
                        } else if back && step == at + 1 {
                            moved.back();
                        }
                        step += 1;
                    },
                    || f(true),
                );
                if self.is_away() {
                    self.back();
                }
            }
        }
        (Steps { all: steps, walks }, unmoved)
    }
}

/// The steps of [`Moved::at_every_step`].
struct Steps {
    all: usize,
    /// Of them, the names looked at to open a place: none where one call opens it.
    walks: usize,
}

/// `alpha` with its policy file and the secret of its upstream in `d`, and files of the same
/// names outside.
fn with_files_in_d() -> (Fixture, Moved) {
    let f = Fixture::new();
    let tenant = f.tenant_dir("alpha");
    let moved = Moved::new(&f, &tenant, "d");
    std::fs::rename(
        tenant.join("policies.cedar"),
        moved.dir.join("policies.cedar"),
    )
    .unwrap();
    write_secret(
        &moved.dir.join("upstream.secret"),
        "the-value-of-the-tenant",
    );
    let text = format!("// {OUTSIDE}\n{}", policy("alpha"));
    std::fs::write(moved.outside.join("policies.cedar"), text).unwrap();
    write_secret(&moved.outside.join("upstream.secret"), OUTSIDE);
    f.edit_tenant("alpha", |t| {
        let t = t.replacen("\"policies.cedar\"", "\"d/policies.cedar\"", 1);
        format!(
            "{t}[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"d/upstream.secret\"\n"
        )
    });
    (f, moved)
}

/// The bytes kept for the two files of `d`, of which none is from outside.
fn own_bytes(files: Arc<CheckedFiles>, d: &Path) {
    with_checked(files, || {
        for name in ["policies.cedar", "upstream.secret"] {
            let bytes = checked(&d.join(name), 1 << 20).unwrap().unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(!text.contains(OUTSIDE), "{name}: {text}");
        }
    });
}

/// A load of a tenant whose directory `d` is exchanged at any step gives the tenant's own files
/// or is refused.
#[tokio::test]
async fn a_load_never_takes_a_file_from_outside() {
    let (f, moved) = with_files_in_d();
    let (_, state) = f.server();
    let t = state.tenancy().unwrap();
    let cx = t.load_context(state.now(), None);
    let own = spec::load(t.directory(), &alpha(), &cx).unwrap().files;
    both_ways(|| {
        let mut refused = 0;
        let (steps, _) = moved.at_every_step(|moves| {
            match spec::read(t.directory(), &alpha(), &cx).and_then(|r| r.check(&cx)) {
                Ok(loaded) => {
                    assert_eq!(loaded.spec.files, own);
                    own_bytes(loaded.files, &moved.dir);
                }
                Err(why) => {
                    assert!(moves, "{why}");
                    assert!(!why.contains(OUTSIDE), "{why}");
                    refused += 1;
                }
            }
        });
        let steps = steps.all;
        assert!(steps > 10 && refused > steps / 2, "{refused} of {steps}");
    });
}

/// So does the read for a build of the tenant's state, and the two digests a tenant's policy
/// reload compares.
#[tokio::test]
async fn a_build_never_takes_a_file_from_outside() {
    let (f, moved) = with_files_in_d();
    let (_, state) = f.server();
    let t = state.tenancy().unwrap();
    let cx = t.load_context(state.now(), None);
    let of_load = spec::load(t.directory(), &alpha(), &cx).unwrap();
    both_ways(|| {
        let mut refused = 0;
        let (steps, _) =
            moved.at_every_step(|moves| match spec::read_checked(t.directory(), &of_load) {
                Ok(files) => own_bytes(Arc::new(files), &moved.dir),
                Err(why) => {
                    assert!(moves, "{why}");
                    refused += 1;
                }
            });
        let steps = steps.all;
        assert!(steps > 10 && refused > steps / 2, "{refused} of {steps}");
        let (_, unmoved) = moved.at_every_step(|_| {
            if let Ok(files) = spec::file_digests(t.directory(), &alpha()) {
                assert_eq!(files, of_load.files);
                return true;
            }
            false
        });
        assert!(unmoved);
    });
}

/// The size of a tenant's policy file is that of its own file: one outside, above the bound, is
/// not measured.
#[test]
fn the_size_of_a_policy_file_is_never_of_one_outside() {
    use crate::tenancy::policy_reload::{size_of, Sized};
    let (f, moved) = with_files_in_d();
    let long = "x".repeat(100_000);
    std::fs::write(moved.outside.join("policies.cedar"), long).unwrap();
    let directory = f.config.tenancy.as_ref().unwrap().directory.clone();
    both_ways(|| {
        let (steps, unmoved) = moved.at_every_step(|_| {
            let size = size_of(
                directory.as_ref().unwrap(),
                &alpha(),
                "d/policies.cedar",
                50_000,
            );
            assert!(!matches!(size, Sized::Above(_)));
            matches!(size, Sized::Within)
        });
        assert!(steps.all > 2 && unmoved, "{} {unmoved}", steps.all);
    });
}

/// A policy file with a second name is not measured either: the other name may be outside.
#[test]
fn a_policy_file_with_a_hard_link_is_not_sized() {
    use crate::tenancy::policy_reload::{size_of, Sized};
    let (f, moved) = with_files_in_d();
    let directory = f.config.tenancy.as_ref().unwrap().directory.clone();
    let size = || {
        let directory = directory.as_ref().unwrap();
        size_of(directory, &alpha(), "d/policies.cedar", 50_000)
    };
    let (own, name) = (moved.dir.join("policies.cedar"), moved.outside.join("name"));
    std::fs::write(&own, "x".repeat(100_000)).unwrap();
    assert!(matches!(size(), Sized::Above(100_000)));
    std::fs::hard_link(&own, name).unwrap();
    assert!(matches!(size(), Sized::Within));
}

/// How the names of a file change between two steps of a read of it.
#[derive(Debug, Clone, Copy)]
enum Names {
    /// The name in the tenant's directory goes away: what is open has one name, elsewhere.
    Gone,
    /// The name is of another file.
    Other,
    /// The name is a link to the file, which is elsewhere.
    Link,
    /// It gets a second name.
    Second,
}

/// Do `f` with the names of `at` changed just before look number `look` at them (0: before the
/// first). But for [`Names::Second`], the file open before the first look is a file of `outside`
/// whose second name is `at`. Gives what `f` gave and how many looks it took.
fn names_change<R>(
    at: &Path,
    outside: &Path,
    change: Names,
    look: usize,
    f: impl FnOnce() -> R,
) -> (R, usize) {
    let (kept, second) = (at.with_extension("own"), outside.join("second"));
    std::fs::rename(at, &kept).unwrap();
    if look == 0 && !matches!(change, Names::Second) {
        write_secret(&second, OUTSIDE);
        std::fs::hard_link(&second, at).unwrap();
    } else {
        std::fs::copy(&kept, at).unwrap();
    }
    let looks = Arc::new(AtomicUsize::new(0));
    let (counted, path, own) = (Arc::clone(&looks), at.to_path_buf(), kept.clone());
    let linked = second.clone();
    let got = meanwhile::during(
        move |step| {
            if step == meanwhile::At::Look && counted.fetch_add(1, Ordering::SeqCst) == look {
                match change {
                    Names::Gone => std::fs::remove_file(&path).unwrap(),
                    Names::Other => {
                        std::fs::copy(&own, path.with_extension("new")).unwrap();
                        std::fs::rename(path.with_extension("new"), &path).unwrap();
                    }
                    Names::Link => {
                        let _ = std::fs::remove_file(&linked);
                        std::fs::rename(&path, &linked).unwrap();
                        symlink(&linked, &path).unwrap();
                    }
                    Names::Second => std::fs::hard_link(&path, &linked).unwrap(),
                }
            }
        },
        f,
    );
    let _ = std::fs::remove_file(&second);
    std::fs::rename(&kept, at).unwrap();
    (got, looks.load(Ordering::SeqCst))
}

const EVERY_CHANGE: [(Names, usize, &str); 8] = [
    (Names::Gone, 0, "changed while it was read"),
    (Names::Other, 0, "changed while it was read"),
    (Names::Link, 0, "changed while it was read"),
    (Names::Second, 0, "more than one name"),
    (Names::Gone, 1, "changed while it was read"),
    (Names::Other, 1, "changed while it was read"),
    (Names::Link, 1, "changed while it was read"),
    (Names::Second, 1, "more than one name"),
];

/// A file whose names change after it is opened, or while it is read, is not used: at both looks
/// the name must be of the file that is open, and its only one.
#[test]
fn a_file_whose_names_change_while_it_is_read_is_refused() {
    let (f, moved) = with_files_in_d();
    let directory = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .directory
        .clone()
        .unwrap();
    let dir = crate::tenancy::paths::TenantDir::open(&directory, alpha()).unwrap();
    let at = std::fs::canonicalize(moved.dir.join("upstream.secret")).unwrap();
    both_ways(|| {
        for (change, look, said) in EVERY_CHANGE {
            let (read, looks) =
                names_change(&at, &moved.outside, change, look, || dir.read_file(&at));
            let why = read.err().unwrap();
            assert!(why.contains(said), "{change:?} {look}: {why}");
            assert_eq!(looks, look + 1, "{change:?}");
        }
        // Unchanged it is read, with two looks.
        let looks = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&looks);
        let hook = move |step: meanwhile::At<'_>| {
            counted.fetch_add(usize::from(step == meanwhile::At::Look), Ordering::SeqCst);
        };
        assert!(meanwhile::during(hook, || dir.read_file(&at)).is_ok());
        assert_eq!(looks.load(Ordering::SeqCst), 2);
    });
}

/// The same when a policy file is measured: a change is told, and one with a second name is left
/// to the load, which refuses it.
#[test]
fn a_policy_file_whose_names_change_while_it_is_sized_is_told() {
    use crate::tenancy::policy_reload::{size_of, Sized};
    let (f, moved) = with_files_in_d();
    let directory = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .directory
        .clone()
        .unwrap();
    let at = moved.dir.join("policies.cedar");
    std::fs::write(&at, "x".repeat(100_000)).unwrap();
    for (change, look, _) in EVERY_CHANGE {
        let (size, looks) = names_change(&at, &moved.outside, change, look, || {
            size_of(&directory, &alpha(), "d/policies.cedar", 50_000)
        });
        let told = match change {
            Names::Second => matches!(size, Sized::Within),
            Names::Gone | Names::Other | Names::Link => matches!(size, Sized::Changed),
        };
        assert!(told, "{change:?} {look}");
        assert_eq!(looks, look + 1, "{change:?}");
    }
}

/// The same when a source reads its state file.
#[tokio::test]
async fn a_state_file_whose_names_change_while_it_is_read_is_refused() {
    let (f, moved) = with_a_state_file_in_kept(true);
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let place = source.inner.endpoint.as_ref().unwrap().state_place.clone();
    let at = moved.dir.join("state.json");
    write_secret(&at, "{}");
    for (change, look, said) in EVERY_CHANGE {
        let (read, looks) = names_change(&at, &moved.outside, change, look, || place.read());
        // The server writes the file too, so one that was replaced is read again as it is then.
        let again = match change {
            Names::Gone => {
                assert!(read.unwrap().is_none(), "{look}");
                0
            }
            Names::Other => {
                assert_eq!(*read.unwrap().unwrap().bytes, b"{}", "{look}");
                2
            }
            Names::Link => {
                assert!(read.err().unwrap().contains("not a regular file"), "{look}");
                0
            }
            Names::Second => {
                assert!(read.err().unwrap().contains(said), "{look}");
                0
            }
        };
        assert_eq!(looks, look + 1 + again, "{change:?}");
    }
    assert!(place.read().unwrap().is_some());
    // One that is replaced at every look is given up at the third read.
    let (looks, path) = (Arc::new(AtomicUsize::new(0)), at.clone());
    let counted = Arc::clone(&looks);
    let hook = move |step: meanwhile::At<'_>| {
        if step == meanwhile::At::Look {
            counted.fetch_add(1, Ordering::SeqCst);
            std::fs::copy(&path, path.with_extension("new")).unwrap();
            std::fs::rename(path.with_extension("new"), &path).unwrap();
        }
    };
    let why = meanwhile::during(hook, || place.read()).err().unwrap();
    assert!(why.contains("changed while it was read"), "{why}");
    assert_eq!(looks.load(Ordering::SeqCst), 3);
}

/// A state file that is in its place, but whose directory cannot be flushed, is told so: by a
/// warning of its own, and not as one that was not written. A tenant's and the platform's.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_state_file_whose_directory_cannot_be_flushed_is_told() {
    use crate::client_spiffe_endpoint::StatePlace;
    use crate::tenancy::beneath::Placed;
    if rustix::process::geteuid().is_root() {
        return; // Root reads any directory.
    }
    let (f, moved) = with_a_state_file_in_kept(false);
    let logged = proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&moved.dir, mode).unwrap();
    };
    mode(0o300);
    let sequence = fetched(&state, &source).await;
    let platform = StatePlace::Path(moved.dir.join("platform.json")).write(b"{}");
    mode(0o700);
    assert_eq!(sequence, Some(7));
    assert!(moved.dir.join("state.json").exists());
    assert_eq!(logged.lines("could not be flushed to disk").len(), 1);
    assert!(logged.lines(NOT_WRITTEN).is_empty());
    assert!(matches!(platform, Ok(Placed::NotFlushed(_))));
    assert!(moved.dir.join("platform.json").exists());
}

/// With `[tenancy] allow_unprotected_hardlinks` a start and each tenants reload log what they run
/// on: a warning for a setting that is off, a note for one that cannot be read, nothing for 1.
#[tokio::test]
async fn a_start_and_a_reload_log_the_ground_they_run_on() {
    use crate::tenancy::hardlinks::fake::{off, system_says, unread};
    let mut f = Fixture::new();
    f.config
        .tenancy
        .as_mut()
        .unwrap()
        .allow_unprotected_hardlinks = true;
    for (said, level) in [
        (off(), Some("WARN")),
        (unread(), Some("INFO")),
        (Some(Ok("1\n".to_owned())), None),
    ] {
        let _said = system_says(said);
        let logged = proxy_tests::Logged::default();
        let _guard = tracing::subscriber::set_default(logged.subscriber());
        let lines = || logged.lines("[tenancy] allow_unprotected_hardlinks is true");
        let (_, state) = f.server();
        let at_start = lines();
        assert_eq!(at_start.len(), usize::from(level.is_some()), "{at_start:?}");
        reload(&state).await;
        let lines = lines();
        assert_eq!(lines.len(), 2 * at_start.len(), "{lines:?}");
        assert!(
            lines.iter().all(|l| l.contains(level.unwrap())),
            "{lines:?}"
        );
    }
}

/// A start logs what it warns of.
#[test]
fn a_start_logs_its_warnings() {
    let f = Fixture::new();
    let directory = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .directory
        .clone()
        .unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o775)).unwrap();
    let logged = proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let _server = f.server();
    let named = format!("can change {},", directory.display());
    assert_eq!(logged.lines(&named).len(), 1);
}

/// `alpha` with a bundle source whose state file is `kept/state.json`, a stale one when
/// `stale`, and none otherwise.
fn with_a_state_file_in_kept(stale: bool) -> (Fixture, Moved) {
    let (f, tenant) = with_a_stale_state_file();
    let moved = Moved::new(&f, &tenant, "kept");
    let at = moved.dir.join("state.json");
    std::fs::rename(tenant.join("state.json"), &at).unwrap();
    if !stale {
        std::fs::remove_file(&at).unwrap();
    }
    f.edit_tenant("alpha", |t| {
        t.replacen("\"state.json\"", "\"kept/state.json\"", 1)
    });
    (f, moved)
}

/// The source of `alpha`'s agent `spiffe`, whose endpoint now answers with a bundle of
/// `sequence`.
async fn source_at(state: &Arc<AppState>, sequence: u64) -> crate::client_spiffe::BundleSource {
    use base64::Engine as _;
    let root = SiteCa::new("the next root", None);
    let x5c = base64::engine::general_purpose::STANDARD.encode(&root.der);
    let doc = json!({
        "keys": [{"use": "x509-svid", "kty": "EC", "x5c": [x5c]}],
        "spiffe_sequence": sequence,
    });
    let alpha = tenant(state, "alpha").await;
    let source = alpha.clients.snapshot().bundle_source_for_tests("spiffe");
    source.set_fake(Arc::new(move || {
        let doc = doc.clone();
        Box::pin(async move { Ok(doc) })
    }));
    source
}

/// Fetch the bundle of `source`, and see its write ended.
async fn fetched(state: &AppState, source: &crate::client_spiffe::BundleSource) -> Option<u64> {
    let now = state.now().unix_timestamp();
    let bundle = source.bundle(now, |_| true).await.unwrap();
    // Waits for the writer of the fetch; writes again only what is not written yet.
    crate::client_spiffe::persist(&source.inner).await;
    bundle.sequence
}

const NOT_WRITTEN: &str = "SPIFFE bundle could not be written to the state file";

/// The directory of a state file is exchanged after the tenant's state was built from it: a
/// bundle fetched later is in force, and is written nowhere until the directory is back.
#[tokio::test]
async fn a_state_file_is_written_into_the_tenants_directory_or_not_at_all() {
    let (f, moved) = with_a_state_file_in_kept(false);
    let logged = proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let own = moved.dir.join("state.json");
    assert!(!own.exists());

    moved.away();
    assert_eq!(fetched(&state, &source).await, Some(7));
    assert!(!logged.lines(NOT_WRITTEN).is_empty());
    assert_eq!(moved.names_outside(), BTreeSet::new());
    // Also over a file that is there.
    std::fs::write(moved.outside.join("state.json"), OUTSIDE).unwrap();
    crate::client_spiffe::persist(&source.inner).await;
    assert_eq!(
        std::fs::read_to_string(moved.outside.join("state.json")).unwrap(),
        OUTSIDE
    );
    assert_eq!(moved.names_outside().len(), 1);

    moved.back();
    let failed = logged.lines(NOT_WRITTEN).len();
    crate::client_spiffe::persist(&source.inner).await;
    assert_eq!(logged.lines(NOT_WRITTEN).len(), failed);
    let kept: Value = serde_json::from_slice(&std::fs::read(&own).unwrap()).unwrap();
    assert_eq!(kept["bundle"]["spiffe_sequence"], 7);
    let mode = std::fs::metadata(&own).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // A later load reads what was written.
    reload(&state).await;
    assert!(state.tenants().routable(&alpha()).is_some());
}

/// The same at any step of the write itself: once the directory is open, the write ends in it,
/// wherever its name leads by then.
#[tokio::test]
async fn a_state_file_write_ends_in_the_directory_it_opened() {
    let (f, moved) = with_a_state_file_in_kept(false);
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let place = source.inner.endpoint.as_ref().unwrap().state_place.clone();
    both_ways(|| {
        let mut ended = 0;
        let (steps, unmoved) = moved.at_every_step(|_| {
            let done = place.write(b"{}").is_ok();
            assert_eq!(moved.names_outside(), BTreeSet::new());
            ended += usize::from(done);
            done
        });
        // The directory opened, the temporary file made and renamed: exchanged at one of the last
        // two, with or without a way back, the write still ends. It does too when the directory is
        // back before the walk that opens it looks at its name.
        let Steps { all, walks } = steps;
        assert!(
            all - walks == 3 && unmoved && ended == 1 + 2 * 2 + walks,
            "{all} {walks} {ended}"
        );
        let names: Vec<_> = std::fs::read_dir(&moved.dir).unwrap().collect();
        assert_eq!(names.len(), 1, "no temporary file is left: {names:?}");
    });
}

/// A link that takes the place of the state file is replaced by the file: it is not followed.
#[tokio::test]
async fn a_link_in_the_place_of_a_state_file_is_replaced() {
    let (f, moved) = with_a_state_file_in_kept(false);
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let (own, other) = (moved.dir.join("state.json"), moved.outside.join("other"));
    std::fs::write(&other, OUTSIDE).unwrap();
    symlink(&other, &own).unwrap();
    assert_eq!(fetched(&state, &source).await, Some(7));
    assert_eq!(std::fs::read_to_string(&other).unwrap(), OUTSIDE);
    assert!(std::fs::symlink_metadata(&own).unwrap().is_file());
}

/// A state file that is not used is set aside in the tenant's directory or not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_file_is_set_aside_in_the_tenants_directory_or_not_at_all() {
    let (f, moved) = with_a_state_file_in_kept(true);
    // The same file outside: it is as stale there.
    let (own, other) = (
        moved.dir.join("state.json"),
        moved.outside.join("state.json"),
    );
    std::fs::copy(&own, &other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (_, state) = f.server();
    let hooked = moved.clone();
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name == "the state files of `alpha`" {
            hooked.away();
        }
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
    tenant(&state, "alpha").await;
    state.reload_reads.all_ended().await;
    assert!(moved.is_away());
    assert_eq!(moved.names_outside(), ["state.json".to_owned()].into());
    moved.back();
    assert!(own.exists());
}

/// The same at any step of it: read, and renamed once the directory is open.
#[tokio::test]
async fn a_state_file_set_aside_stays_in_the_directory_it_was_read_in() {
    let (f, moved) = with_a_state_file_in_kept(true);
    std::fs::write(moved.outside.join("state.json"), OUTSIDE).unwrap();
    let (_, state) = f.server();
    let source = source_at(&state, 7).await;
    let place = source.inner.endpoint.as_ref().unwrap().state_place.clone();
    both_ways(|| {
        let (steps, unmoved) = moved.at_every_step(|_| {
            write_secret(&moved.dir.join("state.json"), "{}");
            if let Ok(Some(read)) = place.read() {
                assert_eq!(*read.bytes, b"{}");
            }
            let done = place.set_aside().is_ok();
            assert_eq!(moved.names_outside(), ["state.json".to_owned()].into());
            done
        });
        let Steps { all, walks } = steps;
        // The two looks at the name are of the read.
        assert!(all - walks == 6 && unmoved, "{all} {walks}");
    });
}

/// A policy file replaced between its open and the look at its place is told as a change.
#[test]
fn a_policy_file_replaced_while_it_is_sized_is_told() {
    use crate::tenancy::policy_reload::{size_of, Sized};
    let (f, moved) = with_files_in_d();
    let directory = f.config.tenancy.as_ref().unwrap().directory.clone();
    let (at, mut opened) = (moved.dir.join("policies.cedar"), 0);
    let size = meanwhile::during(
        move |step| {
            opened += usize::from(step == meanwhile::At::Open);
            if step == meanwhile::At::Open && opened == 2 {
                std::fs::copy(&at, at.with_extension("new")).unwrap();
                std::fs::rename(at.with_extension("new"), &at).unwrap();
            }
        },
        || {
            let directory = directory.as_ref().unwrap();
            size_of(directory, &alpha(), "d/policies.cedar", 50_000)
        },
    );
    assert!(matches!(size, Sized::Changed));
}

/// A state file with a second name is refused at a load: the other name may be outside.
#[tokio::test]
async fn a_state_file_with_a_hard_link_is_refused() {
    let (f, moved) = with_a_state_file_in_kept(true);
    let (_, state) = f.server();
    let t = state.tenancy().unwrap();
    let cx = t.load_context(state.now(), None);
    spec::load(t.directory(), &alpha(), &cx).unwrap();
    std::fs::hard_link(moved.dir.join("state.json"), moved.outside.join("name")).unwrap();
    let why = spec::load(t.directory(), &alpha(), &cx).err().unwrap();
    assert!(why.contains("more than one name"), "{why}");
}

/// A source of a tenant writes no state file that was not read with the tenant's files, and a
/// source of the platform writes its own through the links of its path, as an operator set them.
#[test]
fn a_tenants_state_file_is_never_taken_for_the_platforms() {
    use crate::client_spiffe_endpoint::StatePlace;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("real")).unwrap();
    symlink("real", tmp.path().join("link")).unwrap();
    let at = tmp.path().join("link/state.json");
    let allow = egress::EgressAllow::parse(&["spire.example.org".to_owned()]).unwrap();
    let egress = egress::Egress::new(allow);
    let of_tenant = crate::idp::jwks::with_egress(&egress, "alpha", || StatePlace::of(&at));
    assert!(of_tenant.is_err());
    let not_read = with_checked(Arc::default(), || StatePlace::of(&at));
    assert!(not_read.is_err());
    let _placed = StatePlace::of(&at).unwrap().write(b"{}").unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join("real/state.json")).unwrap(),
        b"{}"
    );
}
