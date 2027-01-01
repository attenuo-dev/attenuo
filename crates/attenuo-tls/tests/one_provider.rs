//! Every TLS connection of the workspace gets its cryptography from this crate: no other code
//! makes an HTTP client or a rustls provider of its own.

use std::path::{Path, PathBuf};

/// What only `attenuo-tls` may use.
const REFUSED: [&str; 20] = [
    "reqwest::Client::new",
    "reqwest::Client::builder",
    "reqwest::Client::default",
    "reqwest::ClientBuilder::new",
    "reqwest::ClientBuilder::default",
    " ClientBuilder::new",
    "(ClientBuilder::new",
    "reqwest::get(",
    "reqwest::blocking",
    "rustls::crypto::ring",
    "rustls::crypto::aws_lc_rs",
    // These take the provider of the process, or bring algorithms of their own.
    "ClientConfig::builder()",
    "ServerConfig::builder()",
    "::builder_with_protocol_versions(",
    "::builder_with_details(",
    ".install_default()",
    "Verifier::builder(",
    "ALL_VERIFICATION_ALGS",
    "webpki::ring",
    "webpki::aws_lc_rs",
];

/// Whether a line refers to something only `attenuo-tls` may use. `reqwest`'s `Client` is
/// written out where it is used: once imported, `Client::new()` would look like any other.
fn refused(line: &str) -> bool {
    let word = |word: &str| {
        line.split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|w| w == word)
    };
    let reqwest = line.contains("use reqwest");
    let rustls = line.contains("use rustls::crypto") || line.contains("use rustls::{");
    let import = (reqwest && (word("Client") || word("as") || line.contains('*')))
        || (rustls && (word("ring") || word("aws_lc_rs")));
    // The lines of a longer `use` are not joined, so it has to fit on one.
    let open = (reqwest || rustls) && !line.trim_end().ends_with(';');
    import || open || REFUSED.iter().any(|r| line.contains(r))
}

/// The files that may name the provider of the listeners. What attenuo connects to gets
/// `outgoing_provider`, which has the key exchange that is set for it and counts it.
const LISTENERS: [&str; 2] = [
    "attenuo-server/src/tls.rs",
    // For the certificate checks; no connection is made with it.
    "attenuo-server/src/client_cert.rs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The lines of `text` outside comments and outside `#[cfg(test)]` items that start at the
/// margin. Such an item ends with a closing brace at the margin, or, without a brace that
/// opened there, with the first `;`.
fn shipped(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    // Inside a test item, and whether a line at its margin opened a brace.
    let mut in_test = None;
    for (i, line) in text.lines().enumerate() {
        if line == "#[cfg(test)]" {
            in_test = Some(false);
        } else if let Some(braces) = &mut in_test {
            let margin = !line.starts_with([' ', '#', '/']);
            *braces |= margin && line.ends_with('{');
            let end = if *braces {
                line.starts_with('}') && !line.ends_with('{')
            } else {
                line.ends_with([';', '}']) && !line.starts_with(['#', '/'])
            };
            if end {
                in_test = None;
            }
        } else if !line.trim_start().starts_with("//") {
            out.push((i + 1, line));
        }
    }
    out
}

#[test]
fn no_other_code_makes_a_client_or_a_provider() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    let mut builders = 0;
    let mut clients = 0;
    for entry in std::fs::read_dir(crates).unwrap() {
        let dir = entry.unwrap().path();
        if dir.ends_with("attenuo-tls") || !dir.join("src").is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        for file in files {
            let name = file.file_name().unwrap().to_str().unwrap();
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let listener = LISTENERS.iter().any(|l| file.ends_with(l));
            for (n, line) in shipped(&text) {
                builders += usize::from(line.contains("attenuo_tls::http_client_builder("));
                // A client's configuration names the provider where it is made, not in a variable
                // that may hold another.
                let client = line.contains("ClientConfig::builder_with_provider(")
                    && !line.contains("(attenuo_tls::outgoing_provider())");
                clients += usize::from(line.contains("ClientConfig::builder_with_provider("));
                if client || refused(line) || (!listener && line.contains("attenuo_tls::provider("))
                {
                    found.push(format!("{}:{n}: {}", file.display(), line.trim()));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "use attenuo_tls::http_client_builder or attenuo_tls::outgoing_provider:\n{}",
        found.join("\n")
    );
    // The scan reads the code it is meant to read.
    assert!(builders >= 15, "{builders}");
    assert!(clients >= 3, "{clients}");
}

/// The library takes several forms of a public key. `primitives` takes one of each kind, and
/// reads the key files, so no other code hands the library a key it has not looked at.
#[test]
fn no_other_code_gives_the_library_a_key_it_has_not_read() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    let mut seen = 0;
    for entry in std::fs::read_dir(crates).unwrap() {
        let mut files = Vec::new();
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
        for file in files {
            let name = file.file_name().unwrap().to_str().unwrap();
            // The first three are for tests too: the first behind the feature `testing`.
            if file.ends_with("attenuo-token/src/testing.rs")
                || file.ends_with("external_signer/pkcs11/fake.rs")
                || file.ends_with("external_signer/test_vault.rs")
                || name == "tests.rs"
                || name.ends_with("_tests.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let primitives = file.ends_with("attenuo-token/src/primitives.rs");
            for (n, line) in shipped(&text) {
                if reads_a_key(line) {
                    if primitives {
                        seen += 1;
                    } else {
                        found.push(format!("{}:{n}: {}", file.display(), line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "use the functions of attenuo_token's `primitives`:\n{}",
        found.join("\n")
    );
    assert!(seen >= 3, "{seen}");
}

/// Whether a line gives the library a public key to check a signature with, or a key file.
fn reads_a_key(line: &str) -> bool {
    [
        "UnparsedPublicKey",
        "ParsedPublicKey",
        "PublicKeyComponents",
        "verify_sig(",
        "KeyPair::from_pkcs8",
        "KeyPair::from_private_key_der",
        "KeyPair::from_seed_and_public_key",
        "RsaKeyPair",
        // Every name of the module.
        "signature::*",
    ]
    .iter()
    .any(|name| line.contains(name))
        // Another name for a key pair; `KeyPair as _` brings in the trait of that name.
        || line.split("KeyPair as ").skip(1).any(|name| !name.starts_with('_'))
}

#[test]
fn the_scan_knows_what_reads_a_key() {
    for line in [
        "let key = UnparsedPublicKey::new(&ED25519, bytes);",
        "    signature::{ParsedPublicKey, ED25519},",
        "Ed25519KeyPair::from_pkcs8(der)",
        "Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)",
        "signature::EcdsaKeyPair::from_private_key_der(alg, der)",
        "Ed25519KeyPair::from_seed_and_public_key(seed, public)",
        "    RsaPublicKeyComponents { n, e }",
        "RsaKeyPair::from_der(der)",
        "ED25519.verify_sig(public, message, signature)",
        "VerificationAlgorithm::verify_sig(&ED25519, public, message, signature)",
        "use aws_lc_rs::signature::{Ed25519KeyPair as Pair, KeyPair as _};",
        "use aws_lc_rs::signature::*;",
    ] {
        assert!(reads_a_key(line), "{line}");
    }
    for line in [
        "SigningKey::from_pkcs8_pem(&pem)",
        "use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};",
        "log.verify_signed(keys)",
    ] {
        assert!(!reads_a_key(line), "{line}");
    }
}

#[test]
fn the_scan_leaves_out_tests_and_comments_only() {
    for item in [
        "use c;",
        "mod t {\n    e;\n}",
        "const C: u8 =\n    1;",
        "fn f(\n    a: u8,\n) {\n    e;\n}",
        "#[path = \"t.rs\"]\nmod t;",
    ] {
        let text = format!("a\n// b\n#[cfg(test)]\n{item}\nd\n    e\n}}\nf\n");
        let lines: Vec<&str> = shipped(&text).into_iter().map(|(_, l)| l).collect();
        assert_eq!(lines, ["a", "d", "    e", "}", "f"], "{item}");
    }
}

#[test]
fn the_scan_knows_the_ways_around_the_crate() {
    for line in [
        "use reqwest::Client;",
        "use reqwest::Client as Plain;",
        "    use reqwest::{Certificate, Client, Identity};",
        "use reqwest::*;",
        "use reqwest as http;",
        "use rustls::crypto::{aws_lc_rs, CryptoProvider};",
        "use rustls::{crypto::ring, ClientConfig};",
        "rustls::ClientConfig::builder_with_protocol_versions(&[])",
        "pub use reqwest::{",
        "let c = reqwest::Client::new();",
        "let c = rustls::ClientConfig::builder()",
        "let c = ServerConfig::builder()",
        "WebPkiClientVerifier::builder(roots)",
        "webpki::ALL_VERIFICATION_ALGS",
        "rustls::ClientConfig::builder_with_details(p, t)",
        "let _ = (*p).clone().install_default();",
    ] {
        assert!(refused(line), "{line}");
    }
    for line in [
        "use reqwest::{Certificate, ClientBuilder, Identity};",
        "client: reqwest::Client,",
        "let c = Client::new(server, None);",
        "rustls::ClientConfig::builder_with_provider(p)",
    ] {
        assert!(!refused(line), "{line}");
    }
}
