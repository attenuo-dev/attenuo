//! Delegated token keys (ADR-0041 section 2) on a server whose store is encrypted: what of them
//! is sealed, and what goes on while the key of `[encryption]` cannot be used.

use attenuo_core::ToolCall;
use attenuo_kms::WrapErrorKind;

use super::server_tests::{enabled_store, KeyFile, Switched};
use super::*;
use crate::encryption::ring::MAKE_BACKOFF;

/// Past `cache_seconds` and `max_unavailable_seconds`: no key is in memory any more.
const LONG: Duration = Duration::from_secs(3600);
const CERTIFICATES: &str = "/.well-known/attenuo-key-certificates.json";

fn delegating(key: &KeyFile) -> (Deployment, Arc<Switched>) {
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    d.delegated = Some(crate::config::DelegatedKeyTimes::default());
    (d, service)
}

impl Server {
    /// The certificates it publishes.
    async fn certificates(&self) -> Vec<Value> {
        let (status, v) = self.admin(CERTIFICATES, None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["certificates"].as_array().unwrap().clone()
    }

    /// `checks.delegated_key` of `/readyz`.
    async fn key_check(&self) -> Value {
        self.admin("/readyz", None).await.1["checks"]["delegated_key"].clone()
    }

    /// Wait until a delegated key signs, which the thread of the keys sees to.
    async fn until_a_key_signs(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(40);
        while self.key_check().await != "ok" {
            assert!(std::time::Instant::now() < deadline, "no key signs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// How many sealed records of new token keys the log has.
    fn token_key_records(&self) -> usize {
        let audit = self.state.unscoped_audit();
        let all = audit.range(1, 1000).unwrap();
        let sealed = all.iter().filter(|e| e.is_sealed());
        let opened = sealed.map(|e| audit.open_entry(e).unwrap());
        opened.filter(|r| r.tool == "admin.keys.delegate").count()
    }
}

/// The record of a new key is sealed as any other, and says the digest of the certificate. The
/// row holds the certificate in the clear, the very one that is published. A restart reads it,
/// and takes a token of the key before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_of_a_token_key_is_sealed_and_its_certificate_is_not() {
    let key = KeyFile::new();
    let (d, _service) = delegating(&key);
    let s = Server::start(&d, enabled_store(&d), None).await;
    let published = s.certificates().await;
    assert_eq!(published.len(), 1, "{published:?}");
    let row: Value =
        serde_json::from_str(&s.stored("SELECT certificate FROM delegated_keys")).unwrap();
    assert_eq!(row, published[0]);

    let audit = s.state.unscoped_audit();
    let entries = audit.range(1, 1000).unwrap();
    let clear = entries.iter().filter(|e| !e.is_sealed());
    let clear: Vec<_> = clear.map(|e| e.record.tool.clone()).collect();
    assert!(
        clear.iter().all(|t| t.starts_with("encryption.")),
        "{clear:?}"
    );
    let sealed: Vec<_> = entries.iter().filter(|e| e.is_sealed()).collect();
    let [record] = sealed[..] else {
        panic!("not one sealed record: {sealed:?}");
    };
    let record = audit.open_entry(record).unwrap();
    assert_eq!(record.tool, "admin.keys.delegate");
    assert_eq!(record.originating_subject, "urn:attenuo:token-keys");
    let digest = ToolCall::new("attenuo", "admin.keys.delegate", row).arguments_digest();
    assert_eq!(record.arguments_digest, digest);

    let (token, _) = s.root("alice-0001").await;
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    let s = Server::start(&d, s.stop().await, None).await;
    assert_eq!(s.certificates().await.len(), 2);
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    s.stop().await;
}

/// The key service of `[encryption]` is out. A server starts all the same, lists the keys of
/// before, and has no key of its own, since the record of one cannot be sealed. A withdrawal is
/// made then, without a record. Once the service answers a key is made with no restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_its_encryption_key_starts_and_makes_a_token_key_later() {
    let key = KeyFile::new();
    let (d, service) = delegating(&key);
    let s = Server::start(&d, enabled_store(&d), None).await;
    let (token, _) = s.root("alice-0001").await;
    let before = s.certificates().await;
    assert_eq!(s.key_check().await, "ok");
    let dir = s.stop().await;

    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(LONG);
    let s = Server::start(&d, dir, None).await;
    assert_eq!(s.key_check().await, "none");
    assert_eq!(s.certificates().await, before);
    let (status, v) = s.mint("alice-0001").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    // It is the audit log that cannot take the call, not the token that is refused.
    let v = s.read_web(&token, "x").await;
    assert_eq!(
        v["error"]["data"]["reason"], "encryption_key_unavailable",
        "{v}"
    );

    let withdraw = json!({"withdraw_delegated_keys": true});
    let (status, v) = s.admin("/admin/keys/reload", Some(withdraw)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let withdrawn = &v["withdrawal"]["withdrawn"];
    assert_eq!(*withdrawn, json!([before[0]["kid"]]), "{v}");
    assert_eq!(v["withdrawal"]["audit_id"], Value::Null, "{v}");
    assert!(s.certificates().await.is_empty());
    let shown = s.state.metrics.render();
    let counted = "attenuo_admin_actions_unaudited_total{tool=\"admin.keys.withdraw\"} 1\n";
    assert!(shown.contains(counted), "{shown}");

    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);
    s.until_a_key_signs().await;
    assert_eq!(s.token_key_records(), 2, "one for each key");
    let (token, _) = s.root("alice-0001").await;
    let v = s.read_web(&token, "x").await;
    assert!(v.get("result").is_some(), "{v}");
    s.stop().await;
}
