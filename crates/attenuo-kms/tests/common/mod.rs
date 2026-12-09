//! Helpers shared by the integration tests.

#![allow(dead_code)]

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;

/// Panics if `shown` holds a run of `key`'s bytes: four bytes in a row in hex (either case),
/// three in a row as a decimal list (`Debug` of a byte array), or eight characters in a row
/// of the base64 of the key at any byte alignment, in either alphabet.
pub fn assert_no_key_in(shown: &str, key: &[u8], what: &str) {
    for w in key.windows(4) {
        let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !shown.contains(&hex) && !shown.contains(&hex.to_uppercase()),
            "{what}: a hex run of the key"
        );
    }
    for w in key.windows(3) {
        let list = format!("{}, {}, {}", w[0], w[1], w[2]);
        assert!(!shown.contains(&list), "{what}: a decimal run of the key");
    }
    for skip in 0..3 {
        for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            let text = engine.encode(&key[skip..]);
            let chars: Vec<char> = text.trim_end_matches('=').chars().collect();
            // Skip the last group, whose characters depend on the bytes after it.
            for w in chars.windows(8).take(chars.len().saturating_sub(12)) {
                let run: String = w.iter().collect();
                assert!(!shown.contains(&run), "{what}: a base64 run of the key");
            }
        }
    }
}
