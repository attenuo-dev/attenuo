//! Logs with records that a later version wrote: members no record of this version has.

// Each test program that has this file uses a part of it.
#![allow(dead_code)]

use attenuo_audit::{
    entry_hash_from_json, Anchor, ChainRef, Checkpoint, CheckpointKeys, ExportHeader,
};
use attenuo_core::{jcs, TenantId};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

use super::common::{record, t0};

pub fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

pub fn keys(issuer: &Issuer) -> CheckpointKeys {
    CheckpointKeys::from_jwks(&jwks(issuer)).unwrap()
}

/// The public key of `issuer` as a JWK Set.
pub fn jwks(issuer: &Issuer) -> Value {
    let pem = issuer.public_key_pem();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(b64).unwrap();
    json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": issuer.key_id(),
        "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..]) }]})
}

/// The entries of a log and the checkpoints over it, as JSON, so that they can hold what this
/// version's types cannot.
#[derive(Debug, Clone)]
pub struct Log {
    pub chain: ChainRef,
    pub entries: Vec<Value>,
    pub checkpoints: Vec<Value>,
}

impl Log {
    /// `n` records with their hashes and links, `change` having been at each one (by its seq)
    /// before it was hashed, and a checkpoint signed by `issuer` at each of `signed`.
    pub fn new(
        n: u64,
        signed: &[u64],
        issuer: &Issuer,
        change: impl FnMut(u64, &mut Value),
    ) -> Self {
        Self::of(&TenantId::default_tenant(), n, signed, issuer, change)
    }

    /// The same for the chain of `tenant`.
    pub fn of(
        tenant: &TenantId,
        n: u64,
        signed: &[u64],
        issuer: &Issuer,
        mut change: impl FnMut(u64, &mut Value),
    ) -> Self {
        let chain = ChainRef::of(tenant);
        let mut log = Self {
            chain: chain.clone(),
            entries: Vec::new(),
            checkpoints: Vec::new(),
        };
        for seq in 1..=n {
            let mut record = serde_json::to_value(record(seq as usize)).unwrap();
            if !tenant.is_default() {
                record["tenant"] = json!(tenant.as_str());
            }
            change(seq, &mut record);
            log.entries
                .push(json!({ "seq": seq, "prev_hash": "", "record": record, "entry_hash": "" }));
        }
        log.rehash(1);
        log.sign(signed, issuer);
        log
    }

    /// Put a checkpoint signed by `issuer` at each of `signed`, in the place of those there are.
    pub fn sign(&mut self, signed: &[u64], issuer: &Issuer) {
        let signer = issuer.detached_signer();
        let at = |seq: &u64| {
            let hash = self.hash_at(*seq);
            let cp = Checkpoint::sign_in(&signer, &self.chain, *seq, &hash, t0()).unwrap();
            serde_json::to_value(cp).unwrap()
        };
        self.checkpoints = signed.iter().map(at).collect();
    }

    pub fn hash_at(&self, seq: u64) -> String {
        match seq {
            0 => self.chain.genesis_hash(),
            s => self.entries[s as usize - 1]["entry_hash"]
                .as_str()
                .unwrap()
                .to_string(),
        }
    }

    /// The entry at `seq`, hashed again as it stands.
    pub fn rehash_one(&mut self, seq: u64) {
        let prev = self.entries[seq as usize - 1]["prev_hash"]
            .as_str()
            .unwrap()
            .to_string();
        let text = jcs::to_string(&self.entries[seq as usize - 1]["record"]).unwrap();
        self.entries[seq as usize - 1]["entry_hash"] =
            json!(entry_hash_from_json(seq, &prev, &text));
    }

    /// Every entry from `from` on, linked and hashed again as it stands: what someone who can
    /// write the log and holds no key can do.
    pub fn rehash(&mut self, from: u64) {
        for seq in from..=self.entries.len() as u64 {
            self.entries[seq as usize - 1]["prev_hash"] = json!(self.hash_at(seq - 1));
            self.rehash_one(seq);
        }
    }

    /// The log as an export file.
    pub fn export(&self) -> String {
        self.export_after(None)
    }

    /// The log as an export file that starts right after the prune `anchor` names.
    pub fn export_after(&self, anchor: Option<Anchor>) -> String {
        let from = anchor.as_ref().map_or(0, |a| a.through_seq) + 1;
        let to = self.entries.len() as u64;
        let header = ExportHeader::new_in(&self.chain, from, to, "2026-10-23T00:00:00Z".into())
            .with_anchor(anchor);
        let line = |kind: &str, v: &Value| {
            let mut v = v.clone();
            v["type"] = json!(kind);
            format!("{v}\n")
        };
        let mut out = line("header", &serde_json::to_value(header).unwrap());
        for e in &self.entries[from as usize - 1..] {
            out += &line("entry", e);
        }
        for c in &self.checkpoints {
            out += &line("checkpoint", c);
        }
        out
    }
}
