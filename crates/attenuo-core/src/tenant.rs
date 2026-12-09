//! Tenant names (ADR-0039 section 1, "Names").
//!
//! A tenant name is 1 to [`TenantId::MAX_LEN`] characters of `a-z`, `0-9` and `-`, starting
//! with a letter. It is fixed for the tenant's life: it is part of the issuer URL, the chain
//! genesis and every record. `default` and `platform` are reserved for the system, and so is
//! every name that starts with `attenuo`. [`TenantId::parse`] refuses all of them, each with
//! its own [`TenantIdError`]; [`TenantId::default_tenant`] is the only way to get `default`,
//! and [`TenantId::platform`] the only way to get `platform`, the name of the platform's own
//! audit chain (ADR-0039 section 6), which no request can name.

use std::fmt;
use std::str::FromStr;

/// The name of the tenant built from the top-level config. Every deployment has it.
pub const DEFAULT_TENANT: &str = "default";

/// The name reserved for the platform (its chain and its operators).
pub const PLATFORM: &str = "platform";

/// No tenant name may start with this.
pub const RESERVED_PREFIX: &str = "attenuo";

/// A valid tenant name. Made by [`TenantId::parse`] (for a name the system does not reserve),
/// [`TenantId::default_tenant`] or [`TenantId::platform`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(String);

/// Why a name is not a tenant name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TenantIdError {
    /// The name is empty.
    #[error("a tenant name must not be empty")]
    Empty,
    /// The name is longer than [`TenantId::MAX_LEN`] characters.
    #[error("a tenant name has at most {max} characters, not {len}", max = TenantId::MAX_LEN)]
    TooLong {
        /// The name's length in bytes.
        len: usize,
    },
    /// The name does not start with a letter `a-z`.
    #[error("a tenant name starts with a letter a-z")]
    FirstNotALetter,
    /// The name holds a character other than `a-z`, `0-9` and `-`.
    #[error("a tenant name holds only a-z, 0-9 and '-'; byte {at} is not one of them")]
    Character {
        /// The byte offset of the first character that is not allowed.
        at: usize,
    },
    /// The name is `default` or `platform`, which the system keeps for itself.
    #[error("the tenant name {0:?} is reserved")]
    Reserved(&'static str),
    /// The name starts with `attenuo`, which the system keeps for itself.
    #[error("tenant names that start with \"attenuo\" are reserved")]
    ReservedPrefix,
}

impl TenantId {
    /// The longest tenant name, in characters.
    pub const MAX_LEN: usize = 40;

    /// The default tenant, `default`: the only way to get that name.
    pub fn default_tenant() -> Self {
        Self(DEFAULT_TENANT.to_owned())
    }

    /// `platform`: the name of the platform's own audit chain (ADR-0039 section 6), kept in
    /// the tables of the tenants' chains under a name no tenant can have. The only way to get
    /// that name: [`TenantId::parse`] refuses it, so nothing a request carries can name the
    /// platform's chain. Only the code that writes or reads the platform's records calls this.
    pub fn platform() -> Self {
        Self(PLATFORM.to_owned())
    }

    /// `name` as a tenant name, when it follows the rules and the system does not reserve it.
    ///
    /// # Errors
    ///
    /// [`TenantIdError::Empty`], [`TenantIdError::TooLong`], [`TenantIdError::FirstNotALetter`]
    /// or [`TenantIdError::Character`] for a malformed name, checked in that order;
    /// [`TenantIdError::Reserved`] for `default` and `platform`, and
    /// [`TenantIdError::ReservedPrefix`] for a name that starts with `attenuo`.
    pub fn parse(name: &str) -> Result<Self, TenantIdError> {
        // Every allowed character is one byte, so a byte length over the bound is a name too
        // long whatever it holds.
        if name.is_empty() {
            return Err(TenantIdError::Empty);
        }
        if name.len() > Self::MAX_LEN {
            return Err(TenantIdError::TooLong { len: name.len() });
        }
        if !name.as_bytes()[0].is_ascii_lowercase() {
            return Err(TenantIdError::FirstNotALetter);
        }
        if let Some(at) = name
            .bytes()
            .position(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        {
            return Err(TenantIdError::Character { at });
        }
        for reserved in [DEFAULT_TENANT, PLATFORM] {
            if name == reserved {
                return Err(TenantIdError::Reserved(reserved));
            }
        }
        if name.starts_with(RESERVED_PREFIX) {
            return Err(TenantIdError::ReservedPrefix);
        }
        Ok(Self(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the default tenant.
    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT_TENANT
    }

    /// Whether this is the platform's chain ([`TenantId::platform`]).
    pub fn is_platform(&self) -> bool {
        self.0 == PLATFORM
    }
}

impl FromStr for TenantId {
    type Err = TenantIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TenantId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn length_bounds() {
        assert_eq!(TenantId::parse(""), Err(TenantIdError::Empty));
        assert_eq!(TenantId::parse("a").unwrap().as_str(), "a");
        let longest = format!("a{}", "b".repeat(TenantId::MAX_LEN - 1));
        assert_eq!(TenantId::parse(&longest).unwrap().as_str(), longest);
        let over = format!("{longest}c");
        assert_eq!(
            TenantId::parse(&over),
            Err(TenantIdError::TooLong {
                len: TenantId::MAX_LEN + 1
            })
        );
        // Characters outside the set count by their bytes: still too long, not a character
        // error, so the bound holds before anything else is read.
        let wide = "é".repeat(30);
        assert_eq!(
            TenantId::parse(&wide),
            Err(TenantIdError::TooLong { len: 60 })
        );
    }

    #[test]
    fn first_character_is_a_letter() {
        for name in ["1abc", "-abc", "Abc", "_abc", "éabc", " abc"] {
            assert_eq!(
                TenantId::parse(name),
                Err(TenantIdError::FirstNotALetter),
                "{name:?}"
            );
        }
        assert!(TenantId::parse("a1-").is_ok());
    }

    #[test]
    fn characters_are_checked_with_their_offset() {
        assert_eq!(
            TenantId::parse("team_a"),
            Err(TenantIdError::Character { at: 4 })
        );
        assert_eq!(
            TenantId::parse("teamA"),
            Err(TenantIdError::Character { at: 4 })
        );
        assert_eq!(
            TenantId::parse("team a"),
            Err(TenantIdError::Character { at: 4 })
        );
        assert_eq!(
            TenantId::parse("team/a"),
            Err(TenantIdError::Character { at: 4 })
        );
        assert_eq!(
            TenantId::parse("team.a"),
            Err(TenantIdError::Character { at: 4 })
        );
        assert_eq!(
            TenantId::parse("teamé"),
            Err(TenantIdError::Character { at: 4 })
        );
    }

    #[test]
    fn reserved_names_and_prefix() {
        assert_eq!(
            TenantId::parse("default"),
            Err(TenantIdError::Reserved("default"))
        );
        assert_eq!(
            TenantId::parse("platform"),
            Err(TenantIdError::Reserved("platform"))
        );
        for name in ["attenuo", "attenuo-team", "attenuox", "attenuo1"] {
            assert_eq!(
                TenantId::parse(name),
                Err(TenantIdError::ReservedPrefix),
                "{name:?}"
            );
        }
        // Only the exact names and the prefix: near names are tenants like any other.
        for name in [
            "defaults",
            "default-2",
            "platforms",
            "my-default",
            "atten",
            "attenu",
        ] {
            assert!(TenantId::parse(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn the_default_tenant_comes_only_from_its_constructor() {
        let d = TenantId::default_tenant();
        assert_eq!(d.as_str(), DEFAULT_TENANT);
        assert!(d.is_default());
        assert!(!TenantId::parse("team-a").unwrap().is_default());
        assert!("default".parse::<TenantId>().is_err());
    }

    /// `platform` comes only from its constructor: no name a request carries parses to it, in
    /// any spelling, and it is neither the default tenant nor equal to any parsed name.
    #[test]
    fn the_platform_comes_only_from_its_constructor() {
        let p = TenantId::platform();
        assert_eq!(p.as_str(), PLATFORM);
        assert!(p.is_platform());
        assert!(!p.is_default());
        assert!(!TenantId::default_tenant().is_platform());
        for name in [
            "platform",
            "Platform",
            "PLATFORM",
            " platform",
            "platform ",
            "platform\0",
        ] {
            assert!(TenantId::parse(name).is_err(), "{name:?}");
            assert!(name.parse::<TenantId>().is_err(), "{name:?}");
        }
        let near = TenantId::parse("platforms").unwrap();
        assert!(!near.is_platform());
        assert_ne!(near, p);
    }

    #[test]
    fn errors_name_the_rule() {
        assert_eq!(
            TenantIdError::TooLong { len: 41 }.to_string(),
            "a tenant name has at most 40 characters, not 41"
        );
        assert_eq!(
            TenantIdError::Reserved("platform").to_string(),
            "the tenant name \"platform\" is reserved"
        );
    }

    /// A valid name: a letter, then up to 39 of `a-z`, `0-9` and `-`, not reserved.
    fn valid() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,39}".prop_filter("not reserved", |s| {
            s != DEFAULT_TENANT && s != PLATFORM && !s.starts_with(RESERVED_PREFIX)
        })
    }

    proptest! {
        /// Every valid name parses, and reads back, displays and parses again as itself.
        #[test]
        fn valid_names_round_trip(name in valid()) {
            let id = TenantId::parse(&name).unwrap();
            prop_assert_eq!(id.as_str(), name.as_str());
            prop_assert_eq!(id.to_string(), name.clone());
            prop_assert_eq!(id.to_string().parse::<TenantId>().unwrap(), id);
        }

        /// A valid name with one character outside the set put in after the first is refused
        /// at that offset.
        #[test]
        fn one_bad_character_is_refused_where_it_is(
            name in "[b-z][a-z0-9-]{1,38}",
            bad in any::<char>().prop_filter("outside the set", |c| {
                !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
            }),
            at in 1usize..40,
        ) {
            let at = at.min(name.len());
            let mut s = name.clone();
            s.insert(at, bad);
            prop_assume!(s.len() <= TenantId::MAX_LEN);
            prop_assert_eq!(TenantId::parse(&s), Err(TenantIdError::Character { at }));
        }

        /// Whatever the input, parsing either refuses it or keeps it exactly, and what it keeps
        /// follows every rule.
        #[test]
        fn anything_parsed_follows_the_rules(s in ".{0,48}") {
            if let Ok(id) = TenantId::parse(&s) {
                let n = id.as_str();
                prop_assert_eq!(n, s.as_str());
                prop_assert!((1..=TenantId::MAX_LEN).contains(&n.len()));
                prop_assert!(n.as_bytes()[0].is_ascii_lowercase());
                prop_assert!(n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
                prop_assert!(n != DEFAULT_TENANT && n != PLATFORM && !n.starts_with(RESERVED_PREFIX));
            }
        }
    }
}
