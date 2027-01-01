//! The tests of `beneath`. Each that opens a place does it both ways on Linux ([`both_ways`]).

use super::*;
use std::os::unix::fs::symlink;

/// A directory with a tenant's directory `acme` and, beside it, `outside` with the file
/// `secret`.
struct Tree {
    _tmp: tempfile::TempDir,
    tenants: PathBuf,
}

const OUTSIDE: &str = "from outside";

impl Tree {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let tenants = std::fs::canonicalize(tmp.path()).unwrap();
        for dir in ["acme", "outside"] {
            std::fs::create_dir(tenants.join(dir)).unwrap();
        }
        std::fs::write(tenants.join("outside/secret"), OUTSIDE).unwrap();
        Self { _tmp: tmp, tenants }
    }

    fn acme(&self, at: &str) -> PathBuf {
        self.tenants.join("acme").join(at)
    }

    /// The file `at` holds its own name.
    fn file(&self, at: &str) -> &Self {
        std::fs::create_dir_all(self.acme(at).parent().unwrap()).unwrap();
        std::fs::write(self.acme(at), at).unwrap();
        self
    }

    fn link(&self, at: &str, target: impl AsRef<Path>) -> &Self {
        symlink(target, self.acme(at)).unwrap();
        self
    }

    fn root(&self) -> Root {
        Root::open(&self.tenants, "acme").unwrap()
    }

    /// Where `path` leads, with what is there.
    fn leads(&self, path: &str) -> Result<(String, Kind), String> {
        let found = self.root().resolve(Path::new(path));
        found
            .map(|(place, kind)| (place.to_str().unwrap().to_owned(), kind))
            .map_err(|e| e.to_string())
    }
}

fn text(file: std::io::Result<File>) -> std::io::Result<String> {
    file.and_then(std::io::read_to_string)
}

const OUT: &str = "it leads out of the tenant's directory";

#[test]
fn a_path_leads_where_its_links_do() {
    let t = Tree::new();
    t.file("a/b/file").file("top");
    t.link("rel", "a/b/file")
        .link("a/up", "../top")
        .link("a/b/far", "../../a/./b//file")
        .link("abs", t.acme("a/b/file"))
        .link("absdir", t.acme("a"))
        .link("a/b/absup", t.acme("top"))
        .link("whole", t.acme(""))
        .link("chain", "rel")
        .link("dir", "a/b");
    for (path, place) in [
        ("top", "top"),
        ("./a//b/./file", "a/b/file"),
        ("rel", "a/b/file"),
        ("a/up", "top"),
        ("a/b/far", "a/b/file"),
        ("abs", "a/b/file"),
        ("absdir/b/file", "a/b/file"),
        ("a/b/absup", "top"),
        ("a/b/../../top", "top"),
        ("whole/whole/top", "top"),
        ("chain", "a/b/file"),
        ("dir/file", "a/b/file"),
        ("dir/../up", "top"),
    ] {
        assert_eq!(t.leads(path), Ok((place.into(), Kind::File)), "{path}");
        both_ways(|| {
            let root = t.root();
            assert_eq!(text(root.open_file(Path::new(place))).unwrap(), place);
        });
    }
    for (path, place) in [("dir", "a/b"), ("whole", ""), ("", ""), ("a/..", "")] {
        assert_eq!(t.leads(path), Ok((place.into(), Kind::Dir)), "{path}");
        both_ways(|| {
            t.root().open_dir(Path::new(place)).unwrap();
        });
    }
}

#[test]
fn a_path_that_leads_out_is_refused() {
    let t = Tree::new();
    t.file("a/file");
    let twin = t.tenants.join("acme2");
    std::fs::create_dir(&twin).unwrap();
    std::fs::write(twin.join("file"), OUTSIDE).unwrap();
    t.link("a/file2", "../../outside/secret")
        .link("abs", t.tenants.join("outside/secret"))
        .link("absdir", t.tenants.join("outside"))
        .link("reldir", "../outside")
        .link("twin", twin.join("file"))
        .link("back", "../acme/a/file")
        .link("absback", t.acme("../acme/a/file"))
        .link("absout", t.acme("../outside/secret"))
        .link("slash", "/")
        .link("first", "abs");
    for path in [
        "a/file2",
        "abs",
        "absdir/secret",
        "reldir/secret",
        "twin",
        "back",
        "absback",
        "absout",
        "slash",
        "first",
        "..",
        "a/../../outside/secret",
    ] {
        assert_eq!(t.leads(path), Err(OUT.into()), "{path}");
    }
}

/// `..` goes back to the directory the walk came from, wherever that directory is by then.
#[test]
fn dot_dot_goes_back_by_the_open_directory() {
    let t = Tree::new();
    t.file("a/b/file").file("a/top");
    t.link("up", "a/b/../top");
    let (from, to) = (t.acme("a/b"), t.tenants.join("outside/b"));
    std::fs::write(t.tenants.join("outside/top"), OUTSIDE).unwrap();
    let moved = move |at: meanwhile::At<'_>| {
        if at == meanwhile::At::Resolve(OsStr::new("..")) {
            std::fs::rename(&from, &to).unwrap();
        }
    };
    let root = t.root();
    let found = meanwhile::during(moved, || root.resolve(Path::new("up")));
    assert!(!t.acme("a/b").exists(), "it was moved");
    assert_eq!(found.unwrap().0, Path::new("a/top"));
}

#[test]
fn links_depth_and_names_are_bounded() {
    let t = Tree::new();
    t.file("file").link("l1", "file");
    for n in 2..=MAX_LINKS + 1 {
        t.link(&format!("l{n}"), format!("l{}", n - 1));
    }
    t.link("round", "round").link("a", "b").link("b", "a");
    let last = |n: usize| t.leads(&format!("l{n}"));
    assert_eq!(last(MAX_LINKS), Ok(("file".into(), Kind::File)));
    let looped = std::io::Error::from(Errno::LOOP).to_string();
    assert_eq!(last(MAX_LINKS + 1), Err(looped.clone()));
    assert_eq!(t.leads("round"), Err(looped.clone()));
    assert_eq!(t.leads("a/file"), Err(looped));

    let deep = |n: usize| format!("{}deep", "d/".repeat(n));
    t.file(&deep(MAX_DEPTH)).file(&deep(MAX_DEPTH + 1));
    assert_eq!(
        t.leads(&deep(MAX_DEPTH)),
        Ok((deep(MAX_DEPTH), Kind::File)),
        "as deep as a place may be"
    );
    let e = t.leads(&deep(MAX_DEPTH + 1)).unwrap_err();
    assert_eq!(e, "it is more than 32 directories deep");

    // Each time the link is met its target is walked again: 401 names, and the two of the path.
    // A target has at most 1023 bytes on macOS.
    t.link("long", format!("{}d", "d/../".repeat(200)));
    let long = |n: usize| t.leads(&format!("{}file", "long/../".repeat(n)));
    assert_eq!(long(10), Ok(("file".into(), Kind::File)));
    let e = long(11).unwrap_err();
    assert_eq!(e, "it leads through more than 4096 names");
    // A path as long as a tenant's file may be is refused at the bound, not once it is taken in.
    let e = t.leads(&"d/".repeat(8 << 20)).unwrap_err();
    assert_eq!(e, "it leads through more than 4096 names");
}

/// A Kubernetes Secret volume: each file is a link through `..data`, itself a link to the
/// directory of the moment. A rotation makes a new directory and renames a new `..data` over
/// the old one.
#[test]
fn a_mounted_secret_volume_resolves_before_and_after_its_rotation() {
    let t = Tree::new();
    t.file("vol/..2026_1/key").link("vol/..data", "..2026_1");
    t.link("vol/key", "..data/key");
    let place = |n: u8| (format!("vol/..2026_{n}/key"), Kind::File);
    assert_eq!(t.leads("vol/key"), Ok(place(1)));
    t.file("vol/..2026_2/key").link("vol/..tmp", "..2026_2");
    std::fs::rename(t.acme("vol/..tmp"), t.acme("vol/..data")).unwrap();
    std::fs::remove_dir_all(t.acme("vol/..2026_1")).unwrap();
    assert_eq!(t.leads("vol/key"), Ok(place(2)));
    both_ways(|| {
        let root = t.root();
        assert!(root.open_file(Path::new(&place(1).0)).is_err());
        assert_eq!(
            text(root.open_file(Path::new(&place(2).0))).unwrap(),
            place(2).0
        );
    });
}

/// What is no regular file is named as such without being waited on.
#[test]
fn a_fifo_a_socket_and_a_directory_are_no_files() {
    let t = Tree::new();
    t.file("d/file");
    #[cfg(target_os = "linux")]
    {
        let mode = Mode::RUSR | Mode::WUSR;
        let fifo = FileType::Fifo;
        rustix::fs::mknodat(rustix::fs::CWD, t.acme("fifo"), fifo, mode, 0).unwrap();
        assert_eq!(t.leads("fifo"), Ok(("fifo".into(), Kind::Other)));
        // Nobody writes to it: an open that waits for a writer would never end.
        both_ways(|| {
            let opened = t.root().open_file(Path::new("fifo")).unwrap();
            assert!(!opened.metadata().unwrap().is_file());
        });
    }
    let _socket = std::os::unix::net::UnixListener::bind(t.acme("sock")).unwrap();
    assert_eq!(t.leads("sock"), Ok(("sock".into(), Kind::Other)));
    both_ways(|| {
        let root = t.root();
        assert!(root.open_file(Path::new("sock")).is_err());
        assert!(!root
            .open_file(Path::new("d"))
            .unwrap()
            .metadata()
            .unwrap()
            .is_file());
        assert!(root.open_dir(Path::new("d/file")).is_err());
    });
    let not_a_dir = std::io::Error::from(Errno::NOTDIR).to_string();
    assert_eq!(t.leads("d/file/x"), Err(not_a_dir));
    let none = std::io::Error::from(Errno::NOENT).to_string();
    assert_eq!(t.leads("d/none"), Err(none.clone()));
    assert_eq!(t.leads("none/file"), Err(none));
}

/// A link at any component of a place is refused when the place is opened, one that stays inside
/// included, and only a place is opened at all.
#[test]
fn no_link_is_followed_when_a_place_is_opened() {
    let t = Tree::new();
    t.file("a/b/file");
    t.link("l", "a").link("a/m", "b").link("a/b/n", "file");
    t.link("out", t.tenants.join("outside"));
    both_ways(|| {
        let root = t.root();
        assert!(root.open_file(Path::new("a/b/file")).is_ok());
        for place in ["l/b/file", "a/m/file", "a/b/n", "out/secret"] {
            let e = root.open_file(Path::new(place)).unwrap_err();
            let raw = e.raw_os_error();
            let refused = [Errno::LOOP, Errno::NOTDIR].map(|e| Some(e.raw_os_error()));
            assert!(refused.contains(&raw), "{place}: {e}");
            assert_eq!(root.id(Path::new(place)), None, "{place}");
        }
        for dir in ["l", "a/m", "out"] {
            assert!(root.open_dir(Path::new(dir)).is_err(), "{dir}");
        }
        for path in ["../outside/secret", "a/../a/b/file", "/etc/passwd"] {
            let e = root.open_file(Path::new(path)).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(NOT_A_LINK), "{path}");
        }
        let there = std::fs::metadata(t.acme("a/b/file")).unwrap();
        use std::os::unix::fs::MetadataExt as _;
        let id = Some((there.dev(), there.ino()));
        assert_eq!(root.id(Path::new("a/b/file")), id);
    });
}

/// Swap `name` for a link to `target` before each step of a resolve or an open in turn, at every
/// component. Whatever the moment, what is opened is a file of the tenant's own or nothing.
#[test]
fn a_component_swapped_at_any_step_never_leads_out() {
    // The outside tree has the same names, so that every path leads to a file there too.
    let prepare = || {
        let t = Tree::new();
        t.file("a/b/file").link("via", "a/b/../b");
        std::fs::create_dir_all(t.tenants.join("outside/b")).unwrap();
        for at in ["outside/b/file", "outside/file"] {
            std::fs::write(t.tenants.join(at), OUTSIDE).unwrap();
        }
        t
    };
    let mut opened = 0;
    let mut refused = 0;
    let mut try_at = |step: usize, swapped: &'static str, target: &str| {
        let t = prepare();
        let (at, away) = (t.acme(swapped), t.acme("away"));
        let target = t.tenants.join(target);
        let steps = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = std::rc::Rc::clone(&steps);
        let swap = move |_: meanwhile::At<'_>| {
            if count.get() == step {
                std::fs::rename(&at, &away).unwrap();
                symlink(&target, &at).unwrap();
            }
            count.set(count.get() + 1);
        };
        let root = t.root();
        let got = meanwhile::during(swap, || {
            let (place, _) = root.resolve(Path::new("via/file")).ok()?;
            text(root.open_file(&place)).ok()
        });
        match got {
            Some(got) => {
                assert_eq!(got, "a/b/file", "{swapped} at step {step}");
                opened += 1;
            }
            None => refused += 1,
        }
        steps.get() > step
    };
    both_ways(|| {
        for (swapped, target) in [
            ("a", "outside"),
            ("a/b", "outside/b"),
            ("a/b/file", "outside/b/file"),
        ] {
            let mut step = 0;
            while try_at(step, swapped, target) {
                step += 1;
            }
            assert!(step > 5, "{swapped}: {step} steps");
        }
    });
    assert!(
        opened > 0 && refused > 0,
        "{opened} opened, {refused} refused"
    );
}

/// While another thread exchanges a directory and a link that leads out, no read gives what is
/// outside.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_exchanged_all_the_time_never_leads_out() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let t = Tree::new();
    t.file("s/secret").link("other", t.tenants.join("outside"));
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (one, two, end) = (t.acme("s"), t.acme("other"), stop.clone());
    let swapper = std::thread::spawn(move || {
        while !end.load(Ordering::Relaxed) {
            let both = rustix::fs::RenameFlags::EXCHANGE;
            rustix::fs::renameat_with(rustix::fs::CWD, &one, rustix::fs::CWD, &two, both).unwrap();
        }
    });
    let mut own = 0;
    both_ways(|| {
        for _ in 0..20_000 {
            let root = t.root();
            let path = Path::new("s/secret");
            // The place found, and the same place without looking first.
            let found = root.resolve(path).map(|(place, _)| place);
            for place in [found.as_deref().ok(), Some(path)].into_iter().flatten() {
                if let Ok(got) = text(root.open_file(place)) {
                    assert_eq!(got, "s/secret");
                    own += 1;
                }
            }
        }
    });
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(own > 0);
}

#[test]
fn the_root_is_a_directory_and_no_link() {
    let t = Tree::new();
    symlink(t.acme(""), t.tenants.join("linked")).unwrap();
    std::fs::write(t.tenants.join("plain"), "").unwrap();
    let open = |name: &str| Root::open(&t.tenants, name).unwrap_err();
    assert!(open("linked").contains("is a symbolic link"));
    assert!(open("plain").contains("not a directory"));
    assert!(open("none").contains("cannot be read"));
    // Held: the directory that was opened stays the root when another takes its name.
    t.file("file");
    let root = t.root();
    std::fs::rename(t.acme(""), t.tenants.join("moved")).unwrap();
    std::fs::rename(t.tenants.join("outside"), t.acme("")).unwrap();
    both_ways(|| {
        assert_eq!(text(root.open_file(Path::new("file"))).unwrap(), "file");
        assert!(root.open_file(Path::new("secret")).is_err());
    });
}

/// A directory that is held open keeps what is written in it, wherever its name leads.
#[test]
fn a_file_is_written_and_renamed_in_the_open_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let t = Tree::new();
    t.file("d/other");
    let name = OsStr::new;
    let dir = t.root().open_dir(Path::new("d")).unwrap();
    std::fs::rename(t.acme("d"), t.acme("moved")).unwrap();
    t.link("d", t.tenants.join("outside"));
    let placed = dir.replace(name("secret"), name("tmp"), b"one").unwrap();
    assert!(matches!(placed, Placed::Flushed));
    assert_eq!(dir.kind(name("secret")).unwrap(), Some(Kind::File));
    let at = t.acme("moved/secret");
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "one");
    let mode = std::fs::metadata(&at).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // A link in the file's place is replaced, not followed.
    std::fs::remove_file(&at).unwrap();
    symlink(t.tenants.join("outside/secret"), &at).unwrap();
    assert_eq!(dir.kind(name("secret")).unwrap(), Some(Kind::Link));
    assert!(dir.open_file(name("secret")).is_err());
    let placed = dir.replace(name("secret"), name("tmp"), b"two").unwrap();
    assert!(matches!(placed, Placed::Flushed));
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "two");
    dir.rename(name("secret"), name("aside")).unwrap();
    assert_eq!(dir.kind(name("secret")).unwrap(), None);
    assert_eq!(
        std::fs::read_to_string(t.acme("moved/aside")).unwrap(),
        "two"
    );
    // A temporary name that is taken, a link too, is neither written nor removed.
    symlink(t.tenants.join("outside/secret"), t.acme("moved/tmp")).unwrap();
    assert!(dir.replace(name("x"), name("tmp"), b"three").is_err());
    assert_eq!(dir.kind(name("tmp")).unwrap(), Some(Kind::Link));
    std::fs::remove_file(t.acme("moved/tmp")).unwrap();
    // No temporary file stays after a failure (a directory cannot be renamed over).
    std::fs::create_dir(t.acme("moved/full")).unwrap();
    assert!(dir.replace(name("full"), name("tmp"), b"three").is_err());
    assert_eq!(dir.kind(name("tmp")).unwrap(), None);
    // Names only.
    for path in ["../outside/x", "a/b", "..", ".", "", "/x", "x/"] {
        let refused = dir.replace(name(path), name("tmp"), b"");
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(NOT_A_LINK));
        assert!(dir.rename(name("aside"), name(path)).is_err(), "{path}");
        assert!(dir.open_file(name(path)).is_err(), "{path}");
    }
    let outside = t.tenants.join("outside");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    let there = std::fs::read_to_string(outside.join("secret")).unwrap();
    assert_eq!(there, OUTSIDE);
}

mod against_the_system {
    use super::*;
    use proptest::prelude::*;
    use std::os::unix::fs::MetadataExt as _;

    const NAMES: [&str; 4] = ["a", "b", "c", "d"];

    fn path(most: usize) -> impl Strategy<Value = String> {
        let part = prop_oneof![4 => proptest::sample::select(&NAMES[..]), 1 => Just("..")];
        proptest::collection::vec(part, 1..=most).prop_map(|parts| parts.join("/"))
    }

    /// What is made at a path: a directory, a file, or a link to a relative or an absolute path.
    #[derive(Debug, Clone)]
    enum Made {
        Dir,
        File,
        Link(String),
        Absolute(String),
    }

    fn made() -> impl Strategy<Value = Made> {
        prop_oneof![
            3 => Just(Made::Dir),
            2 => Just(Made::File),
            3 => path(4).prop_map(Made::Link),
            1 => path(3).prop_map(Made::Absolute),
        ]
    }

    fn id(meta: &std::fs::Metadata) -> FileId {
        (meta.dev(), meta.ino())
    }

    /// Whether the system stopped at a number of links that is lower than [`MAX_LINKS`].
    fn fewer_links(e: &std::io::Error) -> bool {
        cfg!(not(target_os = "linux")) && e.raw_os_error() == Some(Errno::LOOP.raw_os_error())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        /// On a tree nobody changes, a path leads where the system says it does when that is
        /// beneath the root, and nowhere when the system finds nothing or it is outside. The one
        /// difference: a path that goes out and comes back is refused.
        ///
        /// The system is the kernel, asked what is at the path, and not `canonicalize`: the C
        /// library of macOS takes `..` off the text, also behind a file.
        #[test]
        fn a_path_leads_where_the_system_says(
            tree in proptest::collection::vec((path(3), made()), 1..14),
            asked in proptest::collection::vec(path(5), 1..12),
        ) {
            let t = Tree::new();
            for name in ["a", "b"] {
                std::fs::write(t.tenants.join("outside").join(name), OUTSIDE).unwrap();
            }
            for (at, made) in &tree {
                if at.contains("..") {
                    continue;
                }
                let at = t.acme(at);
                // What cannot be made (its directory is a file, say) is left out.
                let _ = match made {
                    Made::Dir => std::fs::create_dir_all(&at),
                    Made::File => std::fs::write(&at, "x"),
                    Made::Link(to) => symlink(to, &at),
                    Made::Absolute(to) => symlink(t.acme(to), &at),
                };
            }
            for path in &asked {
                let system = std::fs::metadata(t.acme(path));
                match t.root().resolve(Path::new(path)) {
                    Ok((place, kind)) => {
                        // macOS follows 32 links, Linux as many as `beneath`.
                        if matches!(&system, Err(e) if fewer_links(e)) {
                            continue;
                        }
                        let system = system.unwrap();
                        let found = t.acme(place.to_str().unwrap());
                        let found = found.components().as_path();
                        let there = std::fs::metadata(found).unwrap();
                        prop_assert_eq!(id(&there), id(&system), "{}", path);
                        // Nothing is left to follow in a place.
                        prop_assert_eq!(&std::fs::canonicalize(found).unwrap(), found, "{}", path);
                        prop_assert_eq!(kind == Kind::Dir, system.is_dir());
                    }
                    Err(NotBeneath::Outside) => {}
                    Err(NotBeneath::Io(e)) => {
                        prop_assert!(system.is_err(), "{path}: {e}, not {system:?}");
                    }
                }
            }
        }
    }
}

/// Where the file system ignores case, a place has the names the file system keeps, whatever
/// the path says; elsewhere another spelling is another file.
#[test]
fn a_place_has_the_names_on_disk() {
    let t = Tree::new();
    t.file("a/File");
    let found = t.leads("A/fILE");
    if t.acme("A/fILE").exists() {
        assert_eq!(found, Ok(("a/File".into(), Kind::File)));
        assert_eq!(t.leads("A"), Ok(("a".into(), Kind::Dir)));
    } else {
        assert!(found.is_err());
    }
}

/// A file in its place whose directory cannot be flushed (it may be written and searched, not
/// read) is told apart from one that was not put there.
#[test]
fn a_directory_that_cannot_be_flushed_is_told() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return; // Root reads any directory.
    }
    let t = Tree::new();
    t.file("d/other");
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(t.acme("d"), mode).unwrap();
    };
    let dir = t.root().open_dir(Path::new("d"));
    mode(0o300);
    let name = OsStr::new;
    let placed = dir.and_then(|d| d.replace(name("new"), name("tmp"), b"new"));
    mode(0o700);
    assert!(matches!(placed.unwrap(), Placed::NotFlushed(_)));
    assert_eq!(std::fs::read_to_string(t.acme("d/new")).unwrap(), "new");
}

/// A link that is something else by the time it is read is told in words.
#[test]
fn a_link_that_changes_while_it_is_followed_is_told() {
    let t = Tree::new();
    t.file("file");
    t.link("link", "file");
    let (root, link) = (t.root(), t.acme("link"));
    let hook = move |at: meanwhile::At<'_>| {
        if at == meanwhile::At::Follow {
            std::fs::remove_file(&link).unwrap();
            std::fs::write(&link, "").unwrap();
        }
    };
    let why = meanwhile::during(hook, || root.resolve(Path::new("link")));
    let why = why.unwrap_err().to_string();
    assert!(
        why.contains("a link on it changed while it was followed"),
        "{why}"
    );
}

/// What is no regular file is told so, whatever its number of names.
#[test]
fn a_directory_opened_by_a_name_is_no_file() {
    let t = Tree::new();
    std::fs::create_dir_all(t.acme("d/in")).unwrap();
    let dir = t.root().open_dir(Path::new("")).unwrap();
    let open = dir.open_file(OsStr::new("d")).unwrap();
    assert_eq!(dir.look(OsStr::new("d"), &open).unwrap(), Look::NoFile);
}
