//! Which builds count as the same one, what a pass keeps, and the pool the tenants are checked
//! on. That a server that reuses its checks ends as one that builds everything is shown in
//! `guard_tests.rs`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::state::PolicyBounds;

const POLICY: &str = "permit (principal, action, resource);";
const GUARD: &str =
    "@id(\"g\")\nforbid (principal, action, resource) when { resource.name == \"x\" };";

type Hook = dyn Fn(&str) + Send + Sync;

/// What is called when a build begins ([`PolicyChecks::on_build`]).
#[derive(Default)]
pub(crate) struct OnBuild(Mutex<Option<Arc<Hook>>>);

impl std::fmt::Debug for OnBuild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnBuild")
    }
}

impl OnBuild {
    pub(crate) fn set(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *self.0.lock().unwrap() = Some(Arc::new(f));
    }

    pub(super) fn call(&self, tenant: &str) {
        let f = self.0.lock().unwrap().clone();
        if let Some(f) = f {
            f(tenant);
        }
    }
}

/// A directory with the files the `[policy]` section `extra` names.
struct Files {
    dir: tempfile::TempDir,
}

impl Files {
    fn new() -> Self {
        let f = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        f.write("p.cedar", POLICY);
        f.write("c.json", r#"{"github": {"from_file": {}}}"#);
        f.write("s.cedarschema", attenuo_policy::DEFAULT_SCHEMA);
        f
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.path().join(name), text).unwrap();
    }

    /// A config whose `[policy]` names the policy file, then holds `extra`; `{dir}` is the
    /// directory.
    fn config(&self, extra: &str) -> Config {
        let dir = self.dir.path().display().to_string();
        Config::from_toml(&format!(
            "[issuer]\nissuer = \"https://a.example\"\n\
             [policy]\npolicies_path = \"{dir}/p.cedar\"\n{}",
            extra.replace("{dir}", &dir)
        ))
        .unwrap()
    }

    fn inputs(&self, extra: &str, tenant: &str, bounds: &PolicyBounds) -> PolicyInputs {
        PolicyInputs::read(&self.config(extra), tenant, bounds).unwrap()
    }
}

fn bounds(guard: &str) -> PolicyBounds {
    PolicyBounds {
        max_bytes: Some(1_000),
        max_checks: Some(2_000),
        guard: Some(Arc::new(attenuo_policy::Guard::parse(guard).unwrap())),
        reserve_platform_ids: true,
    }
}

/// Each input of a build changes the key, whatever the file is called and however long it is,
/// and the same inputs read again give the same key.
#[test]
fn every_input_of_a_build_is_in_its_key() {
    let f = Files::new();
    let with = bounds(GUARD);
    let key = |extra: &str, tenant: &str, b: &PolicyBounds| f.inputs(extra, tenant, b).key();
    let base = key("", "acme", &with);
    assert!(base.is_some());
    assert_eq!(base, key("", "acme", &with), "read again");
    assert_eq!(
        base,
        key("", "acme", &bounds(GUARD)),
        "the guard parsed again"
    );

    let mut keys = vec![("nothing", base)];
    keys.push(("the name", key("", "globex", &with)));
    for (what, b) in [
        ("another guard", bounds(&GUARD.replace("\"x\"", "\"y\""))),
        (
            "no guard",
            PolicyBounds {
                guard: None,
                ..bounds(GUARD)
            },
        ),
        ("an empty guard", bounds("")),
        (
            "the bound",
            PolicyBounds {
                max_bytes: Some(1_001),
                ..bounds(GUARD)
            },
        ),
        (
            "no bound",
            PolicyBounds {
                max_bytes: None,
                ..bounds(GUARD)
            },
        ),
        (
            "the other bound",
            PolicyBounds {
                max_checks: Some(2_001),
                ..bounds(GUARD)
            },
        ),
        (
            "not the other bound",
            PolicyBounds {
                max_checks: None,
                ..bounds(GUARD)
            },
        ),
        (
            "ids not reserved",
            PolicyBounds {
                reserve_platform_ids: false,
                ..bounds(GUARD)
            },
        ),
    ] {
        keys.push((what, key("", "acme", &b)));
    }
    for (what, extra) in [
        ("unknown_tools", "unknown_tools = \"sensitive\"\n"),
        ("legacy_bare_actions", "legacy_bare_actions = true\n"),
        ("import_annotations", "import_annotations = \"narrowing\"\n"),
        ("track_usage", "track_usage = true\n"),
        (
            "user_attributes",
            "[policy.user_attributes]\nteam = \"string\"\n",
        ),
        ("the catalog", "[policy.catalog.github.push]\n"),
        (
            "a tool's attribute",
            "[policy.catalog.github.push]\nsensitive = true\n",
        ),
        ("a catalog file", "catalog_path = \"{dir}/c.json\"\n"),
        ("a schema file", "schema_path = \"{dir}/s.cedarschema\"\n"),
    ] {
        keys.push((what, key(extra, "acme", &with)));
    }
    // The contents of each file, at the same path.
    f.write("p.cedar", &POLICY.replace("permit", "forbid"));
    keys.push(("the policies", key("", "acme", &with)));
    f.write("p.cedar", POLICY);
    f.write("c.json", r#"{"github": {"from_disk": {}}}"#);
    keys.push((
        "the catalog file",
        key("catalog_path = \"{dir}/c.json\"\n", "acme", &with),
    ));
    f.write(
        "s.cedarschema",
        &format!("{}\n", attenuo_policy::DEFAULT_SCHEMA),
    );
    keys.push((
        "the schema file",
        key("schema_path = \"{dir}/s.cedarschema\"\n", "acme", &with),
    ));
    for (i, (a, one)) in keys.iter().enumerate() {
        for (b, other) in &keys[..i] {
            assert_ne!(one, other, "{a} and {b}");
        }
    }
}

/// The key takes the section as JSON, so that JSON must hold every field, those of a tool
/// included: a field that is not written, or read back as another value, would be missing from
/// the key. Each value here is named and is not the default, so a new field does not compile
/// until it is here too.
#[test]
fn a_section_as_json_leaves_no_field_out() {
    let one = |v: &str| vec![v.to_owned()];
    let tool = attenuo_policy::ToolAttrs {
        readonly: true,
        sensitive: true,
        destructive: Some(true),
        output: attenuo_policy::OutputLabel::Trusted,
        inputs: BTreeMap::from([("n".to_owned(), attenuo_policy::ArgType::Long)]),
        amount: Some("n".to_owned()),
        destination: Some("to".to_owned()),
        outbound: one("body"),
        allow_control_characters: one("body"),
    };
    let section = crate::config::PolicySection {
        policies_path: Some("p".into()),
        catalog: BTreeMap::from([("s".to_owned(), BTreeMap::from([("t".to_owned(), tool)]))]),
        catalog_path: Some("c".into()),
        schema_path: Some("s".into()),
        user_attributes: BTreeMap::from([("team".to_owned(), "string".to_owned())]),
        unknown_tools: attenuo_policy::UnknownTools::Sensitive,
        legacy_bare_actions: true,
        import_annotations: attenuo_policy::AnnotationImport::Narrowing,
        track_usage: attenuo_policy::TrackUsage::Always,
    };
    let json = serde_json::to_vec(&section).unwrap();
    let read: crate::config::PolicySection = serde_json::from_slice(&json).unwrap();
    assert_eq!(read, section);
}

/// The build has the inputs and nothing else: it reads no file, no variable and no clock, and
/// takes no other argument. The key names every field.
#[test]
fn a_build_reads_nothing_but_its_inputs() {
    let src = include_str!("../state.rs");
    let from = |sig: &str| {
        let at = src.find(sig).unwrap_or_else(|| panic!("no `{sig}`"));
        &src[at..at + src[at..].find("\n    }\n").unwrap()]
    };
    let build =
        from("    pub(crate) fn build(self) -> anyhow::Result<(PolicyEngine, Option<String>)> {");
    for reads in [
        "std::fs",
        "File::",
        "files::",
        "read_",
        "std::env",
        "now(",
        "Config",
        "with_policies_file",
        "static",
    ] {
        assert!(!build.contains(reads), "the build has `{reads}`");
    }
    let key = from("    pub(crate) fn key(&self) -> Option<[u8; 32]> {");
    let key: String = key
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    assert!(key.contains("let Self {") && key.contains("let PolicyBounds {"));
    assert!(!key.contains(".."), "the key leaves a field out");
    assert_eq!(key.matches(": _,").count(), 1, "only the parsed catalog");
}

/// A tenant's last build that passed is what is known of it: other inputs are built, a build
/// that fails is not kept and is built again, and what one tenant has says nothing of another.
#[test]
fn only_a_build_that_passed_is_known() {
    let f = Files::new();
    let b = bounds(GUARD);
    let checks = PolicyChecks::default();
    let check = |tenant: &str| {
        let pass = checks.pass();
        let r = pass.check(f.inputs("", tenant, &b));
        (r.map_err(|e| format!("{e:#}")), pass.counts())
    };
    assert_eq!(check("acme"), (Ok(false), (1, 0)));
    assert_eq!(check("acme"), (Ok(false), (0, 1)));
    assert_eq!(check("globex"), (Ok(false), (1, 0)));

    f.write("p.cedar", "this is not a policy");
    let (first, counts) = check("acme");
    assert!(first.as_ref().unwrap_err().contains("loading policies"));
    assert_eq!(counts, (1, 0));
    assert_eq!(
        check("acme"),
        (first, (1, 0)),
        "refused with the reason again"
    );

    f.write("p.cedar", &format!("{POLICY}\n{POLICY}"));
    assert_eq!(check("acme"), (Ok(false), (1, 0)));
    f.write("p.cedar", POLICY);
    assert_eq!(
        check("acme"),
        (Ok(false), (1, 0)),
        "one build for each tenant"
    );
    assert_eq!(check("globex"), (Ok(false), (0, 1)));

    checks.keep_only(|name| name == "acme");
    assert_eq!(checks.names(), ["acme"]);
}

/// The same text in another place is another input, and so is one text cut in two in another
/// way: each part is in the key with whether it is there and how long it is.
#[test]
fn a_text_in_another_place_is_another_input() {
    let f = Files::new();
    let b = PolicyBounds {
        max_bytes: None,
        max_checks: None,
        guard: None,
        reserve_platform_ids: true,
    };
    let key = |catalog: Option<&str>, schema: Option<&str>, policies: Option<&str>| {
        let mut i = f.inputs("", "acme", &b);
        i.catalog_text = catalog.map(str::to_owned);
        i.schema_text = schema.map(str::to_owned);
        i.policies_text = policies.map(str::to_owned);
        i.key().unwrap()
    };
    let keys = [
        key(None, Some("a"), None),
        key(Some("a"), None, None),
        key(None, None, Some("a")),
        key(None, None, None),
        key(Some(""), None, None),
        key(None, Some(""), None),
        // The marks of a part that is there and of one that is not, inside a text.
        key(Some("a"), Some("b\0"), None),
        key(Some("a\u{1}b"), None, None),
        key(Some("a"), Some("b"), None),
        key(Some("ab"), Some(""), None),
    ];
    for (i, one) in keys.iter().enumerate() {
        assert!(!keys[..i].contains(one), "{i}");
    }
}

/// Inputs with no key are like no others: they are built each time, and nothing is kept.
///
/// Not on macOS: its file systems refuse a file name that is not UTF-8 (`EILSEQ`), so a policy
/// file with such a path, the one way to inputs with no key, cannot be there.
#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn inputs_with_no_key_are_built_each_time() {
    use std::os::unix::ffi::OsStringExt;
    let f = Files::new();
    let mut config = f.config("");
    let path = f
        .dir
        .path()
        .join(std::ffi::OsString::from_vec(b"p\xff.cedar".to_vec()));
    std::fs::write(&path, POLICY).unwrap();
    config.policy.policies_path = Some(path);
    let checks = PolicyChecks::default();
    for _ in 0..2 {
        let inputs = PolicyInputs::read(&config, "acme", &bounds(GUARD)).unwrap();
        assert!(inputs.key().is_none());
        let pass = checks.pass();
        pass.check(inputs).unwrap();
        assert_eq!(pass.counts(), (1, 0));
        assert!(checks.names().is_empty());
    }
}

/// A build that fails or panics leaves nothing of the one that passed before, and nothing in
/// hand.
#[test]
fn a_build_that_does_not_end_well_leaves_nothing() {
    let f = Files::new();
    let b = bounds(GUARD);
    let checks = PolicyChecks::default();
    checks.pass().check(f.inputs("", "acme", &b)).unwrap();
    f.write("p.cedar", "this is not a policy");
    let pass = checks.pass();
    pass.check(f.inputs("", "acme", &b)).unwrap_err();
    assert!(checks.names().is_empty());
    assert!(checks.known().building.is_empty());

    f.write("p.cedar", POLICY);
    checks.pass().check(f.inputs("", "acme", &b)).unwrap();
    checks.on_build.set(|_| panic!("in a build"));
    let other = f.inputs("track_usage = true\n", "acme", &b);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        checks.pass().check(other).map_err(|e| e.to_string())
    }));
    assert!(r.is_err());
    assert!(checks.names().is_empty());
    assert!(checks.known().building.is_empty());
}

/// Two passes at once build a tenant once: the second waits for the first, takes a build that
/// passed, and does its own when that one failed. All passes together build no more than
/// [`at_once`] tenants at a time.
#[test]
fn two_passes_at_once_build_a_tenant_once() {
    let f = Files::new();
    let b = bounds(GUARD);
    for (text, builds) in [(POLICY, 1), ("this is not a policy", 2)] {
        f.write("p.cedar", text);
        let checks = Arc::new(PolicyChecks::default());
        let slow = std::time::Duration::from_millis(200);
        checks.on_build.set(move |_| std::thread::sleep(slow));
        let start = std::sync::Barrier::new(2);
        let ends: Vec<bool> = std::thread::scope(|s| {
            let run = || {
                let inputs = f.inputs("", "acme", &b);
                start.wait();
                checks.pass().check(inputs).is_ok()
            };
            let two = [s.spawn(run), s.spawn(run)];
            two.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(ends, [builds == 1; 2]);
        assert_eq!(checks.builds.load(Ordering::SeqCst), builds, "{text}");
    }

    f.write("p.cedar", POLICY);
    let checks = PolicyChecks::default();
    let most = Arc::new(AtomicUsize::new(0));
    let in_hand = Arc::new(AtomicUsize::new(0));
    let (m, n) = (Arc::clone(&most), Arc::clone(&in_hand));
    checks.on_build.set(move |_| {
        m.fetch_max(n.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(50));
        n.fetch_sub(1, Ordering::SeqCst);
    });
    std::thread::scope(|s| {
        for i in 0..at_once() * 2 + 1 {
            let (checks, f, b) = (&checks, &f, &b);
            s.spawn(move || {
                let inputs = f.inputs("", &format!("t{i}"), b);
                checks.pass().check(inputs).unwrap();
            });
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), at_once());
    assert_eq!(checks.names().len(), at_once() * 2 + 1);
}

/// The answers come in the order of the items, at most `at_once` are in hand at a time, and
/// more than one is.
#[test]
fn the_pool_answers_in_order_and_keeps_its_bound() {
    assert!((1..=AT_ONCE_MAX).contains(&at_once()));
    let items: Vec<usize> = (0..60).collect();
    for bound in [1, 3] {
        let (in_hand, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let got = in_order(&items, bound, |i| {
            let n = in_hand.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            in_hand.fetch_sub(1, Ordering::SeqCst);
            i * 2
        });
        assert_eq!(got, items.iter().map(|i| i * 2).collect::<Vec<_>>());
        assert_eq!(most.load(Ordering::SeqCst), bound);
    }
    assert!(in_order(&[] as &[u8], 4, |_| ()).is_empty());
}

/// A panic for one item fails the whole pass, and the items not yet begun are left. No item
/// runs on the caller's thread, whose stack may have another size.
#[test]
fn a_panic_for_one_item_fails_the_pass() {
    let caller = std::thread::current().id();
    for at_once in [1, 2] {
        let begun = AtomicUsize::new(0);
        let items: Vec<usize> = (0..2_000).collect();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            in_order(&items, at_once, |i| {
                begun.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(1));
                assert!(std::thread::current().id() != caller, "on the caller");
                assert!(*i != 3, "the item in hand");
            })
        }));
        let why = *r.unwrap_err().downcast::<&str>().unwrap();
        assert_eq!(why, "the item in hand");
        assert!(begun.load(Ordering::SeqCst) < 100, "at once {at_once}");
    }
}

/// A helper thread logs where the caller logs, and has the caller's runtime.
#[test]
fn a_helper_has_the_callers_log_and_runtime() {
    #[derive(Clone, Default)]
    struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let to = lines.clone();
    let log = tracing_subscriber::fmt()
        .with_writer(move || to.clone())
        .finish();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let threads = tracing::subscriber::with_default(log, || {
        in_order(&[1, 2, 3, 4], 4, |i| {
            // Each item waits for the others, so each has a thread of its own.
            std::thread::sleep(std::time::Duration::from_millis(100));
            tracing::warn!("item {i}");
            assert!(tokio::runtime::Handle::try_current().is_ok());
            std::thread::current().id()
        })
    });
    assert!(threads.iter().any(|t| *t != threads[0]));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    for i in 1..=4 {
        assert!(text.contains(&format!("item {i}")), "{text}");
    }
}
