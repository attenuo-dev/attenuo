//! Names of the Rust API that a release had under `attenuo_server` and that now live in another
//! crate: each is still there, and is the same item.

#[path = "../../attenuo-audit/tests/common/without_bounds.rs"]
mod without_bounds;

/// `[encryption]` moved to `attenuo-encryption`; 0.6.0 had it here.
#[test]
fn the_encryption_section_keeps_its_paths_of_0_6_0() {
    use attenuo_encryption::section as new;
    use attenuo_server::config as old;

    fn same<T>(_: fn(T), _: fn(T)) {}
    same(
        |_: old::EncryptionSection| (),
        |_: new::EncryptionSection| (),
    );
    same(
        |_: old::EncryptionVaultSection| (),
        |_: new::EncryptionVaultSection| (),
    );
    same(
        |_: old::EncryptionBackend| (),
        |_: new::EncryptionBackend| (),
    );

    assert_eq!(old::MIN_CACHED_KEYS, new::MIN_CACHED_KEYS);
    assert_eq!(
        old::DEFAULT_DEK_MAX_AGE_SECONDS,
        new::DEFAULT_DEK_MAX_AGE_SECONDS
    );
    assert_eq!(old::DEK_MAX_AGE_RANGE, new::DEK_MAX_AGE_RANGE);
    assert_eq!(
        old::DEFAULT_INDEX_KEY_MAX_AGE_SECONDS,
        new::DEFAULT_INDEX_KEY_MAX_AGE_SECONDS
    );
    assert_eq!(old::INDEX_KEY_MAX_AGE_RANGE, new::INDEX_KEY_MAX_AGE_RANGE);
    assert_eq!(
        attenuo_server::encryption::ring::RESERVED_KEYS,
        new::RESERVED_KEYS
    );
}
