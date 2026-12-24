//! The start of a server whose key is in Vault, against the fake Vault of the integration
//! tests: one that works, one that is down at the start and comes later, and a key that is not
//! one to use.

use std::os::unix::fs::PermissionsExt as _;

use super::server_tests::{enabled_store, refusal};
use super::*;
use crate::encryption::outage::{KeyFault, KeyState, SETTLED};
use crate::encryption::ring::MAKE_BACKOFF;

#[allow(unreachable_pub)]
#[path = "../../../tests/fake_vault/mod.rs"]
mod fake_vault;
#[allow(dead_code, unreachable_pub)]
#[path = "../../../tests/common/tls.rs"]
mod tls;
/// Where the fake Vault looks for the test CA.
mod common {
    pub(super) use super::tls;
}

use fake_vault::FakeVault;
pub(crate) use fake_vault::Mode;

/// The Transit key of every [`Vault`].
pub(crate) const KEY: &str = "attenuo-kek";

pub(crate) struct Vault {
    pub(crate) fake: FakeVault,
    _dir: tempfile::TempDir,
    pub(crate) d: Deployment,
}

impl Vault {
    pub(crate) fn new() -> Self {
        let fake = FakeVault::start("transit", "issuer");
        fake.make_wrap_key(KEY);
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, fake.token()).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let section = format!(
            "backend = \"vault\"\n[vault]\naddress = \"{}\"\nkey = \"{KEY}\"\n\
             token_path = {token:?}\n",
            fake.address()
        );
        let d = Deployment {
            section: Some(toml::from_str(&section).unwrap()),
            ..Deployment::default()
        };
        Self { fake, _dir: dir, d }
    }

    /// The keys cannot be used for as long as Vault has another key of version 1 alone.
    async fn keeps_off_the_key_made_again(&self, s: &Server, token: &str) {
        for _ in 0..3 {
            self.d.clock.advance(MAKE_BACKOFF + SETTLED);
            s.tick().await;
            assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));
            let answer = s.read_web(token, "x").await;
            assert_eq!(
                answer["error"]["data"]["reason"], "encryption_key_unavailable",
                "{answer}"
            );
            let entries = s.state.unscoped_audit().range(1, 1000).unwrap();
            assert!(entries.last().unwrap().is_header_only());
            let (status, v) = s.admin("/readyz", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
            assert_eq!(v["checks"]["encryption"], "error", "{v}");
        }
        assert_eq!(s.key_states(), ["encryption.key_unreachable"]);
    }

    async fn enabled(&self) -> tempfile::TempDir {
        let d = self.d.clone();
        tokio::task::spawn_blocking(move || enabled_store(&d))
            .await
            .unwrap()
    }
}

/// Nothing of a key service in the test's own place: the start opens the key in Vault, holds it
/// to the store's, and seals with keys Vault wrapped. A key Vault would give away is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_starts_with_its_key_in_vault() {
    let v = Vault::new();
    let s = Server::start(&v.d, v.enabled().await, None).await;
    assert_eq!(s.keys().state(), KeyState::Up);
    let (token, _) = s.root("alice-0001").await;
    let answer = s.read_web(&token, "x").await;
    assert!(answer.get("result").is_some(), "{answer}");
    let last = s.state.unscoped_audit().range(1, 1000).unwrap();
    assert!(last.last().unwrap().is_sealed());
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    let shown = s.state.metrics.render();
    let line = "encryption_kms_requests_total{backend=\"vault\",op=\"wrap\",result=\"ok\"} ";
    assert!(shown.contains(line), "{line}");
    let dir = s.stop().await;

    v.fake.set_wrap_key_exportable(KEY);
    let d = v.d.clone();
    let e = tokio::task::spawn_blocking(move || refusal(&d, &dir, |_| {}))
        .await
        .unwrap();
    assert!(e.contains("[encryption] the key cannot be used"), "{e}");
    assert!(e.contains("exportable"), "{e}");
}

/// A Vault that is down as the server starts: the server runs, denies what needs a key and
/// records the outage; it has its keys once Vault answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_starts_while_vault_is_down_and_gets_its_keys_later() {
    let v = Vault::new();
    let s = Server::start(&v.d, v.enabled().await, None).await;
    let (token, _) = s.root("alice-0001").await;
    let dir = s.stop().await;
    v.fake.set_mode(Mode::Down);
    let s = Server::start(&v.d, dir, None).await;
    assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Unreachable));
    let answer = s.read_web(&token, "x").await;
    assert_eq!(
        answer["error"]["data"]["reason"], "encryption_key_unavailable",
        "{answer}"
    );
    let (status, _) = s.admin("/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    s.tick().await;
    assert_eq!(s.key_states(), ["encryption.key_unreachable"]);
    v.fake.set_mode(Mode::Normal);
    v.d.clock.advance(MAKE_BACKOFF);
    s.tick().await;
    assert_eq!(s.keys().state(), KeyState::Up);
    let answer = s.read_web(&token, "x").await;
    assert!(answer.get("result").is_some(), "{answer}");
    s.stop().await;
}

/// A key in Vault that is deleted and made again under its name, while the server runs: the
/// server keeps off the new one, and goes on once the old one is back, from a backup of Vault. A
/// start with the new one is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_key_made_again_under_its_name_is_not_used() {
    let v = Vault::new();
    let s = Server::start(&v.d, v.enabled().await, None).await;
    let (token, _) = s.root("alice-0001").await;
    let kept = v.fake.take_wrap_key(KEY);
    v.d.clock.advance(Duration::from_secs(7 * 24 * 3600));
    s.tick().await;
    assert_eq!(s.key_states(), ["encryption.key_withdrawn"]);
    v.fake.make_wrap_key(KEY);
    s.keeps_off_another_key(&v.d, &token).await;
    v.fake.put_wrap_key(KEY, kept);
    s.goes_on(&v.d, &token).await;
    v.fake.make_wrap_key(KEY);
    let (d, dir) = (v.d.clone(), s.stop().await);
    let e = tokio::task::spawn_blocking(move || refusal(&d, &dir, |_| {}))
        .await
        .unwrap();
    assert!(
        e.contains("is not the one this store's keys were wrapped with"),
        "{e}"
    );
}

/// The same for a key that was rotated before the server's keys were wrapped: they name a version
/// the key made again does not have, and Vault then answers as a node that is behind does. So
/// this is an outage and not another key, and a start is let in. Nothing is made or sealed with
/// the new key, and the server goes on once the old one is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_vault_key_made_again_under_its_name_is_an_outage() {
    let v = Vault::new();
    assert_eq!(v.fake.rotate_wrap_key(KEY), 2);
    let s = Server::start(&v.d, v.enabled().await, None).await;
    let (token, _) = s.root("alice-0001").await;
    let rows = s.key_rows();
    let kept = v.fake.take_wrap_key(KEY);
    v.fake.make_wrap_key(KEY);
    v.d.clock.advance(Duration::from_secs(7 * 24 * 3600));
    v.keeps_off_the_key_made_again(&s, &token).await;
    let shown = s.state.metrics.render();
    let line =
        "encryption_kms_requests_total{backend=\"vault\",op=\"unwrap\",result=\"bad_response\"} ";
    assert!(shown.contains(line), "{shown}");

    let s = Server::start(&v.d, s.stop().await, None).await;
    v.keeps_off_the_key_made_again(&s, &token).await;
    assert_eq!(s.key_rows(), rows);
    v.fake.put_wrap_key(KEY, kept);
    s.goes_on(&v.d, &token).await;
    s.stop().await;
}

/// A Vault that is down as the server starts, and whose key is one Vault would give away: it is
/// checked when Vault first answers, and nothing is sealed under it. The server goes on once
/// the key is one to use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_key_that_is_not_one_to_use_is_not_used_after_an_outage() {
    let v = Vault::new();
    let s = Server::start(&v.d, v.enabled().await, None).await;
    let (token, _) = s.root("alice-0001").await;
    let dir = s.stop().await;
    v.fake.set_mode(Mode::Down);
    let s = Server::start(&v.d, dir, None).await;
    let rows = s.key_rows();
    v.fake.set_wrap_key_exportable(KEY);
    v.fake.set_mode(Mode::Normal);
    for _ in 0..3 {
        v.d.clock.advance(MAKE_BACKOFF + SETTLED);
        s.tick().await;
        assert_eq!(s.keys().state(), KeyState::Down(KeyFault::Withdrawn));
        let answer = s.read_web(&token, "x").await;
        assert_eq!(
            answer["error"]["data"]["reason"], "encryption_key_unavailable",
            "{answer}"
        );
    }
    assert_eq!(s.key_rows(), rows);
    assert!(!s.key_states().contains(&"encryption.key_restored".into()));
    v.fake.set_wrap_key_kept(KEY);
    s.goes_on(&v.d, &token).await;
    s.stop().await;
}
