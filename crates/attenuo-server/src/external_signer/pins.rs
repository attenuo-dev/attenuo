//! The check of an external key's versions against `expected_kids` ([`pin`]). It has a module of
//! its own so that nothing else, the rest of the core included, can make a [`Pinned`].

/// The versions the config asks for.
pub(crate) enum Wanted<V> {
    /// The version the service calls its latest ([`Listing::latest`]).
    Latest,
    /// These versions; the first one signs.
    Named(Vec<V>),
}

/// One version of a key: its name and raw Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyVersion<V> {
    /// The version (Vault's `key_version`).
    pub(crate) version: V,
    /// The raw 32-byte public key.
    pub(crate) public_key: [u8; 32],
}

/// The versions of the key the backend reported, and its latest.
pub(crate) struct Listing<V> {
    /// The version the service calls its latest, or `None` when it has no such notion (a key
    /// of an HSM). [`Wanted::Latest`] is then refused: nothing here picks one for it.
    pub(super) latest: Option<V>,
    pub(super) versions: Vec<KeyVersion<V>>,
}

/// A [`Listing`] held to `expected_kids`. Only [`pin`] makes one: the fields are private to
/// this module, and [`super::core::Signer`] takes its keys in no other form. So no backend can
/// sign with, or trust, a version that `expected_kids` does not list.
#[derive(Debug)]
pub(crate) struct Pinned<V> {
    /// The version that signs. Its kid is in `expected_kids`.
    signing: KeyVersion<V>,
    /// The other versions whose kid is in `expected_kids`.
    others: Vec<KeyVersion<V>>,
    /// The other versions, which are not trusted.
    ignored: Vec<KeyVersion<V>>,
    /// The `expected_kids` that no listed version has.
    missing: Vec<String>,
}

impl<V> Pinned<V> {
    /// The version that signs.
    pub(crate) fn signing(&self) -> &KeyVersion<V> {
        &self.signing
    }

    /// The other trusted versions, never used to sign.
    pub(crate) fn others(&self) -> &[KeyVersion<V>] {
        &self.others
    }

    /// The listed versions that are not trusted.
    pub(super) fn ignored(&self) -> &[KeyVersion<V>] {
        &self.ignored
    }

    /// The `expected_kids` that no listed version has.
    pub(super) fn missing(&self) -> &[String] {
        &self.missing
    }
}

/// Why [`pin`] refused a [`Listing`].
pub(super) enum PinRefusal {
    /// `expected_kids` is empty.
    NoExpectedKids,
    /// The version that should sign is not listed.
    NotListed,
    /// The version that should sign has this kid, which `expected_kids` does not list.
    NotExpected(String),
}

/// The `kid` of a version.
pub(super) fn kid<V>(v: &KeyVersion<V>) -> String {
    attenuo_token::Issuer::public_key_id(v.public_key)
}

/// The signing version and the other trusted versions of `listing`, held to `wanted` and
/// `expected_kids`.
///
/// # Errors
///
/// When `expected_kids` is empty, when the version `wanted` names is not listed, and when the
/// signing version's kid is not in `expected_kids`.
pub(super) fn pin<V: Clone + Eq>(
    wanted: &Wanted<V>,
    expected_kids: &[String],
    listing: &Listing<V>,
) -> Result<Pinned<V>, PinRefusal> {
    if expected_kids.is_empty() {
        return Err(PinRefusal::NoExpectedKids);
    }
    let want = match wanted {
        Wanted::Latest => listing.latest.as_ref(),
        Wanted::Named(versions) => versions.first(),
    };
    let Some(signing) = listing.versions.iter().find(|v| Some(&v.version) == want) else {
        return Err(PinRefusal::NotListed);
    };
    let signing_kid = kid(signing);
    if !expected_kids.contains(&signing_kid) {
        return Err(PinRefusal::NotExpected(signing_kid));
    }
    let (others, ignored) = listing
        .versions
        .iter()
        .filter(|v| v.version != signing.version)
        .cloned()
        .partition(|v| expected_kids.contains(&kid(v)));
    let seen: Vec<String> = listing.versions.iter().map(kid).collect();
    let missing = expected_kids
        .iter()
        .filter(|k| !seen.contains(k))
        .cloned()
        .collect();
    Ok(Pinned {
        signing: signing.clone(),
        others,
        ignored,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 32] {
        use aws_lc_rs::signature::KeyPair as _;
        let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap();
        pair.public_key().as_ref().try_into().unwrap()
    }

    fn listed(versions: &[u64]) -> Listing<u64> {
        let versions: Vec<_> = versions
            .iter()
            .map(|&version| KeyVersion {
                version,
                public_key: key(u8::try_from(version).unwrap()),
            })
            .collect();
        let latest = versions.last().map(|v| v.version);
        Listing { latest, versions }
    }

    fn kids(versions: &[u64]) -> Vec<String> {
        listed(versions).versions.iter().map(kid).collect()
    }

    /// What is not in `expected_kids` neither signs nor is trusted, whichever way the signing
    /// version is named.
    #[test]
    fn only_expected_kids_are_pinned() {
        let all = listed(&[1, 2, 3]);
        assert!(matches!(
            pin(&Wanted::Latest, &[], &all),
            Err(PinRefusal::NoExpectedKids)
        ));
        for wanted in [Wanted::Latest, Wanted::Named(vec![3, 1])] {
            assert!(matches!(
                pin(&wanted, &kids(&[1, 2]), &all),
                Err(PinRefusal::NotExpected(k)) if vec![k.clone()] == kids(&[3])
            ));
        }
        for wanted in [Wanted::Named(vec![4]), Wanted::Named(Vec::new())] {
            assert!(matches!(
                pin(&wanted, &kids(&[1, 2, 3]), &all),
                Err(PinRefusal::NotListed)
            ));
        }
        let Ok(pinned) = pin(&Wanted::Named(vec![1]), &kids(&[1, 3, 9]), &all) else {
            panic!("version 1 is listed and expected");
        };
        assert_eq!(pinned.signing().version, 1);
        let versions = |v: &[KeyVersion<u64>]| v.iter().map(|v| v.version).collect::<Vec<_>>();
        assert_eq!(versions(pinned.others()), [3]);
        assert_eq!(versions(pinned.ignored()), [2]);
        assert_eq!(pinned.missing(), kids(&[9]));
    }

    /// A service with no latest version does not get one picked for it, not even when it lists
    /// one version alone; a version asked for by name is found all the same.
    #[test]
    fn no_latest_version_is_made_up() {
        let one = Listing {
            latest: None,
            ..listed(&[1])
        };
        assert!(matches!(
            pin(&Wanted::Latest, &kids(&[1]), &one),
            Err(PinRefusal::NotListed)
        ));
        let Ok(pinned) = pin(&Wanted::Named(vec![1]), &kids(&[1]), &one) else {
            panic!("version 1 is listed and expected");
        };
        assert_eq!(pinned.signing().version, 1);
    }

    /// No other module can make a [`Pinned`] or change one: the compiler refuses it while the
    /// fields are private, there is no other constructor here, and the core takes nothing else.
    #[test]
    fn a_pinned_key_is_made_by_pin_alone() {
        let source = include_str!("pins.rs");
        let shipped = source.split("#[cfg(test)]").next().unwrap();
        let fields = shipped.split("struct Pinned<V> {").nth(1).unwrap();
        let fields = fields.split("\n}").next().unwrap();
        assert!(!fields.contains("pub"), "{fields}");
        assert_eq!(
            shipped.matches("Pinned {").count(),
            1,
            "one place builds it"
        );
        assert!(!shipped.contains("&mut self") && !shipped.contains("derive(Default"));
        let core = include_str!("core.rs");
        let core = core.split("#[cfg(test)]").next().unwrap();
        let new = core.split("impl<B: Backend> Signer<B> {").nth(1).unwrap();
        let new = new.split(") -> Self").next().unwrap();
        assert!(new.contains("keys: Pinned<B::Version>"), "{new}");
        assert!(!new.contains("KeyVersion"), "{new}");
    }
}
