//! Names of attributes, as RFC 7644 section 3.10 writes them: in any case, with or without the
//! URN of the schema in front, and with a dot before a sub-attribute.
//!
//! The one place that decides whether a name is one that attenuo keeps. A name that is close to
//! `active`, `userName` or `externalId`, but written in a form that is not read here, is
//! [`Named::Unread`] and never [`Named::Other`]: what is ignored is not an error, and a call
//! that says something about the access of a person must never be ignored in silence.

/// The schema of a user (RFC 7643 section 4.1).
pub(crate) const USER_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// The body of a `PATCH` (RFC 7644 section 3.5.2).
pub(crate) const PATCH_URN: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// A list in an answer (RFC 7644 section 3.4.2).
pub(crate) const LIST_URN: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// An error in an answer (RFC 7644 section 3.12).
pub(crate) const ERROR_URN: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// An attribute of a user that attenuo keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kept {
    /// `active`.
    Active,
    /// `userName`.
    UserName,
    /// `externalId`.
    ExternalId,
}

impl Kept {
    const ALL: [(&'static str, Self); 3] = [
        ("active", Self::Active),
        ("username", Self::UserName),
        ("externalid", Self::ExternalId),
    ];

    fn of(lower: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find_map(|(name, kept)| (name == lower).then_some(kept))
    }
}

/// What a name of an attribute, or the path of an operation, stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    /// An attribute that attenuo keeps.
    Kept(Kept),
    /// An attribute that attenuo keeps, in a form that is not read: with a sub-attribute, a
    /// filter, a space, the URN of another version of the core schema, or the name of the resource
    /// in front (`User.active`).
    Unread(Kept),
    /// `schemas`.
    Schemas,
    /// `id` or `meta` (or a part of `meta`), which only the server writes.
    ReadOnly,
    /// The URN of the user schema and nothing else: the user itself.
    User,
    /// The user itself in a form that is not read: that URN with a colon or a space around it, the
    /// URN of another version of the core schema, or the name of the resource alone (`User`).
    UnreadUser,
    /// Any other name. attenuo does not keep the attribute.
    Other,
}

/// `name` without the URN of the user schema and the colon after it, in any case.
pub(crate) fn without_urn(name: &str) -> &str {
    name.get(..USER_URN.len())
        .filter(|urn| urn.eq_ignore_ascii_case(USER_URN))
        .and_then(|_| name[USER_URN.len()..].strip_prefix(':'))
        .unwrap_or(name)
}

/// What `name` stands for.
pub(crate) fn named(name: &str) -> Named {
    if name.eq_ignore_ascii_case(USER_URN) {
        return Named::User;
    }
    let plain = without_urn(name).to_ascii_lowercase();
    if let Some(kept) = Kept::of(&plain) {
        return Named::Kept(kept);
    }
    if is_core_user(&name.trim().to_ascii_lowercase()) {
        return Named::UnreadUser;
    }
    // The first part of the name, up to a sub-attribute, a filter or a space. After the URN of
    // another version of the core schema the name is what follows the last colon before those.
    // Another URN names an attribute of another schema (section 3.10), which is not kept.
    let trimmed = plain.trim();
    let after_urn = trimmed
        .strip_prefix(&USER_URN.to_ascii_lowercase())
        .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
    let own = if let Some(rest) = after_urn {
        rest
    } else if trimmed.starts_with("urn:") {
        let head = trimmed.split(['[', ' ', '\t']).next().unwrap_or(trimmed);
        match head.rsplit_once(':') {
            Some((urn, _)) if urn.contains(":schemas:core:") => &trimmed[urn.len() + 1..],
            _ => return Named::Other,
        }
    } else {
        trimmed
    };
    let mut parts = own
        .split(|c: char| matches!(c, '.' | '[' | ']' | ':' | '/' | '"' | '\'') || c.is_whitespace())
        .filter(|part| !part.is_empty());
    let first = parts.next().unwrap_or_default();
    let kept = if first == "user" {
        // `User`, `User.active` and `User:active`: the RFC has no such name, and it can mean
        // nothing else.
        match parts.next() {
            Some(second) => Kept::of(second),
            None => return Named::UnreadUser,
        }
    } else {
        Kept::of(first)
    };
    if let Some(kept) = kept {
        return Named::Unread(kept);
    }
    match first {
        "schemas" => Named::Schemas,
        "id" | "meta" => Named::ReadOnly,
        _ => Named::Other,
    }
}

/// Whether `name`, in lower case, is the URN of the user in some version of the core schema, with
/// nothing behind it but colons and spaces. The version 1 schema has one URN for users and groups,
/// without a `User` at its end.
fn is_core_user(name: &str) -> bool {
    let name = name.trim_end_matches(|c: char| c == ':' || c.is_whitespace());
    let Some((head, own)) = name.split_once(":schemas:core:") else {
        return false;
    };
    let version = own.strip_suffix(":user").unwrap_or(own);
    head.starts_with("urn:")
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Whether `path` has the form of a `PATCH` path (RFC 7644 section 3.5.2, figure 7): a name, then
/// maybe one filter in square brackets, then maybe a sub-attribute. What the filter says is not
/// read: no attribute that attenuo keeps has one.
///
/// A `$` is taken inside a name, as the grammar of RFC 7643 section 2.1 has it (the one of RFC
/// 7644 has none), and in front of a sub-attribute, because `$ref` is one (RFC 7643 section 2.3.7).
pub(crate) fn is_path(path: &str) -> bool {
    let is_name = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$' | '.' | ':'))
            && !s.ends_with(['.', ':'])
    };
    let is_sub = |s: &str| is_name(s.strip_prefix('$').unwrap_or(s)) && !s.contains(':');
    match path.split_once('[') {
        None => is_name(path),
        Some((name, rest)) => {
            let Some((filter, after)) = rest.rsplit_once(']') else {
                return false;
            };
            let sub = after.strip_prefix('.');
            is_name(name)
                && !filter.trim().is_empty()
                && (after.is_empty() || sub.is_some_and(is_sub))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_name_is_read_in_any_case_with_and_without_the_urn() {
        for (name, kept) in [
            ("active", Kept::Active),
            ("Active", Kept::Active),
            ("ACTIVE", Kept::Active),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:active",
                Kept::Active,
            ),
            (
                "URN:IETF:params:scim:schemas:core:2.0:user:ACTIVE",
                Kept::Active,
            ),
            ("username", Kept::UserName),
            ("userName", Kept::UserName),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:userName",
                Kept::UserName,
            ),
            ("externalID", Kept::ExternalId),
        ] {
            assert_eq!(named(name), Named::Kept(kept), "{name}");
        }
    }

    #[test]
    fn a_kept_name_in_another_form_is_never_taken_for_an_unknown_one() {
        for (name, kept) in [
            ("active.value", Kept::Active),
            ("active[value eq \"x\"]", Kept::Active),
            ("active[value eq \"x\"].y", Kept::Active),
            (" active", Kept::Active),
            ("Active\t", Kept::Active),
            (".active", Kept::Active),
            ("/active", Kept::Active),
            ("active:", Kept::Active),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:active.value",
                Kept::Active,
            ),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User: active",
                Kept::Active,
            ),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User.active",
                Kept::Active,
            ),
            ("urn:scim:schemas:core:1.0:active", Kept::Active),
            ("urn:scim:schemas:core:1.0:active[a eq 1]", Kept::Active),
            ("User.active", Kept::Active),
            ("user:Active", Kept::Active),
            ("USER.ACTIVE", Kept::Active),
            ("/User/active", Kept::Active),
            ("User.active.value", Kept::Active),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:User.active",
                Kept::Active,
            ),
            ("urn:scim:schemas:core:1.0:User.active", Kept::Active),
            ("User.userName", Kept::UserName),
            ("User:externalId", Kept::ExternalId),
            ("userName.formatted", Kept::UserName),
            ("externalId[type eq \"a:b\"]", Kept::ExternalId),
        ] {
            assert_eq!(named(name), Named::Unread(kept), "{name}");
        }
    }

    #[test]
    fn other_names_are_other_names() {
        for name in [
            "",
            "name.familyName",
            "roles",
            "roles[active eq true].value",
            "emails[type eq \"work\"].active",
            "inactive",
            "actives",
            "Users",
            "User.roles",
            "User.name.active",
            "users.active",
            "manager.active",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:active",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
            "\u{212a}",
            "áctive",
        ] {
            assert_eq!(named(name), Named::Other, "{name}");
        }
        assert_eq!(named("Schemas"), Named::Schemas);
        for name in [
            "id",
            "ID",
            "meta",
            "meta.location",
            "urn:ietf:params:scim:schemas:core:2.0:User:id",
        ] {
            assert_eq!(named(name), Named::ReadOnly, "{name}");
        }
        assert_eq!(named(&USER_URN.to_uppercase()), Named::User);
    }

    #[test]
    fn a_user_in_another_form_is_never_taken_for_an_unknown_name() {
        for name in [
            "urn:ietf:params:scim:schemas:core:2.0:User:",
            "urn:ietf:params:scim:schemas:core:2.0:User ",
            " urn:ietf:params:scim:schemas:core:2.0:User",
            "URN:ietf:params:scim:schemas:core:2.0:User: ",
            "urn:ietf:params:scim:schemas:core:1.0:User",
            "urn:ietf:params:scim:schemas:core:3:user",
            "urn:scim:schemas:core:1.0",
            "urn:scim:schemas:core:1.0:",
            "User",
            "user",
            " USER ",
            "User:",
            "/User",
            "urn:ietf:params:scim:schemas:core:2.0:User:User",
        ] {
            assert_eq!(named(name), Named::UnreadUser, "{name:?}");
        }
        for name in [
            "urn:ietf:params:scim:schemas:core:2.0:Group",
            "urn:ietf:params:scim:schemas:core:2.0:Users",
            "urn:ietf:params:scim:schemas:core:User",
            "urn:ietf:params:scim:schemas:core:",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:",
            "x:schemas:core:2.0:User",
        ] {
            assert_eq!(named(name), Named::Other, "{name:?}");
        }
    }

    #[test]
    fn paths_have_the_form_of_the_rfc() {
        for path in [
            "members",
            "name.familyName",
            "addresses[type eq \"work\"]",
            "members[value eq \"2819c223-7f76-453a-919d-413861904646\"].displayName",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.$ref",
            "manager.$ref",
            "groups[value eq \"x\"].$ref",
        ] {
            assert!(is_path(path), "{path}");
        }
        for path in [
            "",
            " ",
            "a b",
            "[type eq 1]",
            "a[",
            "a[]",
            "a]",
            "a[b eq 1]c",
            "a[b eq 1].",
            "a.",
            ".a",
            "/name",
            "a\u{0}",
            "$ref",
            "$",
            "a[b eq 1].$",
        ] {
            assert!(!is_path(path), "{path:?}");
        }
    }
}
