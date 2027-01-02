//! The `vault` key wrapper by hand, against a real Vault: what section 6 of
//! `scripts/live-vault-smoke.sh` runs. Not a tool to operate with: it wraps test keys only.
//!
//! ```text
//! VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN_PATH=/path/to/token VAULT_KEY=attenuo-kek \
//!   cargo run -p attenuo-kms --example vault_wrap -- check
//!   ... -- wrap <tenant>                     prints: <version> <wrapped> <SHA-256 of the key>
//!   ... -- unwrap <tenant> <version> <wrapped>   prints: <SHA-256 of the key>
//!   ... -- rewrap <tenant> <version> <wrapped>   prints: <version> <wrapped>
//! ```
//!
//! A failure prints the error's kind on stdout, its text on stderr, and exits with status 1.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use attenuo_kms::vault::{VaultCheckError, VaultConnection, VaultSettings, VaultWrapper};
use attenuo_kms::{KeyPurpose, KeyWrapper, WrapContext, Wrapped, KEY_LEN};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// A failure: the word for stdout and the text for stderr.
struct Failure(String, String);

impl From<attenuo_kms::WrapError> for Failure {
    fn from(e: attenuo_kms::WrapError) -> Self {
        Self(e.kind().to_string(), e.to_string())
    }
}

fn usage(what: impl ToString) -> Failure {
    Failure("usage".into(), what.to_string())
}

fn run() -> Result<String, Failure> {
    let env = |name: &str| std::env::var(name).map_err(|_| usage(format!("set {name}")));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| {
        args.get(i)
            .cloned()
            .ok_or_else(|| usage("too few arguments"))
    };
    let token_path = PathBuf::from(env("VAULT_TOKEN_PATH")?);
    let connection = VaultConnection::open(VaultSettings {
        section: "vault_wrap",
        address: &env("VAULT_ADDR")?,
        mount: "transit",
        namespace: None,
        token_path: &token_path,
        roots: None,
        timeout: Duration::from_secs(5),
    })
    .map_err(usage)?;
    let kek = VaultWrapper::new(&connection, "vault_wrap", &env("VAULT_KEY")?).map_err(usage)?;
    let by = Instant::now() + Duration::from_secs(10);
    let sha = |key: &[u8]| -> String {
        let d = digest(&SHA256, key);
        d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    };
    let shown = |w: &Wrapped| {
        let text = String::from_utf8_lossy(w.as_bytes()).into_owned();
        format!("{} {text}", w.kek_version())
    };
    if arg(0)? == "check" {
        return match kek.check(by) {
            Ok(s) => Ok(format!(
                "latest_version={} deletion_allowed={}",
                s.latest_version, s.deletion_allowed
            )),
            Err(VaultCheckError::Failed(e)) => Err(e.into()),
            Err(e) => Err(Failure("unsuitable".into(), e.to_string())),
        };
    }
    let ctx = WrapContext::new(&arg(1)?, "smoke-dek", KeyPurpose::Dek).map_err(usage)?;
    let stored = || {
        let version = arg(2)?.parse().map_err(usage)?;
        Ok::<_, Failure>(Wrapped::new(version, arg(3)?.into_bytes()))
    };
    match arg(0)?.as_str() {
        "wrap" => {
            let mut key = [0u8; KEY_LEN];
            SystemRandom::new()
                .fill(&mut key)
                .map_err(|_| usage("the system random source failed"))?;
            let wrapped = kek.wrap(&key, &ctx, by)?;
            Ok(format!("{} {}", shown(&wrapped), sha(&key)))
        }
        "unwrap" => Ok(sha(&kek.unwrap(&stored()?, &ctx, by)?[..])),
        "rewrap" => Ok(shown(&kek.rewrap(&stored()?, &ctx, by)?)),
        other => Err(usage(format!("no such command: {other}"))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(Failure(kind, text)) => {
            println!("{kind}");
            eprintln!("{text}");
            ExitCode::FAILURE
        }
    }
}
