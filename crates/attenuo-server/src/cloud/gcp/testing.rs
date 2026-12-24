//! **For tests only**: where a test that starts a whole server has its fake metadata server.
//!
//! The config holds no address of a metadata server, and must not: the token comes over plain
//! `http://`. So a test names the fake here, in its own process, for the loopback `endpoint` of
//! its fake key service. Nothing else calls [`use_metadata_server`], and with nothing named every
//! provider asks the real one.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use super::token::{TokenProvider, TokenSettings};
use crate::cloud::http::Endpoint;

/// The fake metadata server for a fake key service, by the origin of the latter.
static FAKES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// From now on, a signer whose `endpoint` is `key_service` gets its access token from `server`.
/// Both must be `http://` to a loopback address: plain `http://` goes nowhere else
/// ([`Endpoint::parse`]), and [`TokenProvider::connect_at_for_tests`] holds `server` to its rule.
///
/// # Panics
///
/// When `key_service` is not.
#[doc(hidden)]
pub fn use_metadata_server(key_service: &str, server: &str) {
    let key_service = Endpoint::parse(key_service, &[]).expect("the fake key service's URL");
    assert!(key_service.is_plain(), "a fake key service on loopback");
    FAKES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key_service.origin(), server.to_owned());
}

/// The access token's provider for the key service at `endpoint`.
///
/// # Errors
///
/// As [`TokenProvider::connect`].
pub(crate) fn connect(
    settings: &TokenSettings,
    endpoint: &Endpoint,
) -> anyhow::Result<Arc<TokenProvider>> {
    let fake = FAKES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&endpoint.origin())
        .cloned();
    match fake {
        Some(server) => TokenProvider::connect_at_for_tests(settings, &server),
        None => TokenProvider::connect(settings),
    }
}
