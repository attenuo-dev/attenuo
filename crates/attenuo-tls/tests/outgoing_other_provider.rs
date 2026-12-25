//! A program that installed a default `rustls` provider of its own. `reqwest` reads that one, so
//! a post-quantum key exchange cannot be promised over it.

use attenuo_tls::{set_outgoing, KeyExchange, OutgoingError};

#[test]
fn post_quantum_is_not_required_over_a_provider_with_other_groups() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .unwrap();
    let refused = set_outgoing(KeyExchange::RequirePostQuantum).unwrap_err();
    assert_eq!(refused, OutgoingError::OtherDefaultProvider);
    assert!(refused.to_string().contains("X25519MLKEM768"));
    // Nothing was set, so the program can go on without the requirement.
    assert_eq!(set_outgoing(KeyExchange::PreferPostQuantum), Ok(()));
}
