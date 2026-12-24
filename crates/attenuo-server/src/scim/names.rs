//! Names of attributes, as RFC 7644 section 3.10 writes them: in any case, with or without the
//! URN of the schema in front, and with a dot before a sub-attribute.
//!
//! The one place that decides whether a name is one that attenuo keeps, of a user ([`Kept`]) or of a
//! group ([`KeptOfGroup`]). A name that is close to one of them, such as `active` or `members`, but
//! written in a form that is not read here, is [`Named::Unread`] and never [`Named::Other`]: what is
//! ignored is not an error, and a call that says something about the access of a person must never be
//! ignored in silence.

use std::borrow::Cow;

/// The schema of a user (RFC 7643 section 4.1).
pub(crate) const USER_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// The schema of a group (RFC 7643 section 4.2).
pub(crate) const GROUP_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// The body of a `PATCH` (RFC 7644 section 3.5.2).
pub(crate) const PATCH_URN: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// A list in an answer (RFC 7644 section 3.4.2).
pub(crate) const LIST_URN: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// An error in an answer (RFC 7644 section 3.12).
pub(crate) const ERROR_URN: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// The attributes that attenuo keeps of one kind of resource.
pub(crate) trait Attribute: Copy + 'static {
    /// The schema of the resource.
    const URN: &'static str;
    /// Every one of them, with its name in lower case.
    const ALL: &'static [(&'static str, Self)];

    fn of(lower: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find_map(|(name, kept)| (*name == lower).then_some(*kept))
    }
}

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

impl Attribute for Kept {
    const URN: &'static str = USER_URN;
    const ALL: &'static [(&'static str, Self)] = &[
        ("active", Self::Active),
        ("username", Self::UserName),
        ("externalid", Self::ExternalId),
    ];
}

/// An attribute of a group that attenuo keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeptOfGroup {
    /// `displayName`.
    DisplayName,
    /// `externalId`.
    ExternalId,
    /// `members`.
    Members,
}

impl Attribute for KeptOfGroup {
    const URN: &'static str = GROUP_URN;
    const ALL: &'static [(&'static str, Self)] = &[
        ("displayname", Self::DisplayName),
        ("externalid", Self::ExternalId),
        ("members", Self::Members),
    ];
}

/// What a name of an attribute, or the path of an operation, stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named<K = Kept> {
    /// An attribute that attenuo keeps.
    Kept(K),
    /// An attribute that attenuo keeps, in a form that is not read: with a sub-attribute, a
    /// filter, a space, the URN of another version of the core schema, or the name of the resource
    /// in front (`User.active`, `Group.members`).
    Unread(K),
    /// `schemas`.
    Schemas,
    /// `id` or `meta` (or a part of `meta`), which only the server writes.
    ReadOnly,
    /// The URN of the resource's schema and nothing else: the resource itself.
    Whole,
    /// The resource itself in a form that is not read: that URN with a colon or a space around it,
    /// the URN of another version of the core schema, or the name of the resource alone (`Group`).
    UnreadWhole,
    /// Any other name. attenuo does not keep the attribute.
    Other,
}

/// The longest name or path that is looked at as a whole.
const LONG_NAME: usize = 1024;

/// `name`, or a short one that stands for the same, so that nothing keeps or copies a long one. No
/// name that is kept is long: one gets there with spaces and separators around it, or with a long
/// part before or behind, and then its first and its last [`LONG_NAME`]` / 2` bytes say what it is.
pub(crate) fn short(name: &str) -> Cow<'_, str> {
    if name.len() <= LONG_NAME {
        return Cow::Borrowed(name);
    }
    let around = |c: char| c.is_whitespace() || matches!(c, '.' | ':' | '/');
    let trimmed = name.trim_matches(around);
    if trimmed.len() <= LONG_NAME {
        // With one space in front it is still a name in another form.
        return Cow::Owned(format!(" {trimmed}"));
    }
    let mut end = LONG_NAME / 2;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut begin = trimmed.len() - LONG_NAME / 2;
    while !trimmed.is_char_boundary(begin) {
        begin += 1;
    }
    Cow::Owned(format!("{}{}", &trimmed[..end], &trimmed[begin..]))
}

/// The name of the resource of the core schema `urn`: `User` or `Group`.
fn kind_of(urn: &str) -> &str {
    urn.rsplit(':').next().unwrap_or_default()
}

/// `name` without `urn` and the colon after it, in any case.
pub(crate) fn without_urn<'n>(urn: &str, name: &'n str) -> &'n str {
    name.get(..urn.len())
        .filter(|start| start.eq_ignore_ascii_case(urn))
        .and_then(|_| name[urn.len()..].strip_prefix(':'))
        .unwrap_or(name)
}

/// What `name` stands for in the resource whose kept attributes are `K`.
pub(crate) fn named<K: Attribute>(name: &str) -> Named<K> {
    if name.eq_ignore_ascii_case(K::URN) {
        return Named::Whole;
    }
    let plain = without_urn(K::URN, name).to_ascii_lowercase();
    if let Some(kept) = K::of(&plain) {
        return Named::Kept(kept);
    }
    if is_core_resource(K::URN, &name.trim().to_ascii_lowercase()) {
        return Named::UnreadWhole;
    }
    let Some(own) = own_name(K::URN, &plain) else {
        return Named::Other;
    };
    if let Some((kept, _)) = attribute_in(own) {
        return Named::Unread(kept);
    }
    let mut parts = parts_of(own);
    let first = parts.next().unwrap_or_default();
    if parts.next().is_none() && first.eq_ignore_ascii_case(kind_of(K::URN)) {
        // The RFC has no such name, and it can mean nothing else.
        return Named::UnreadWhole;
    }
    match first {
        "schemas" => Named::Schemas,
        "id" | "meta" => Named::ReadOnly,
        _ => Named::Other,
    }
}

/// Whether `name`, which is [`Named::Unread`], can only mean the attribute itself, such as
/// `Group.members`: it has no sub-attribute and no filter. Its value is then that of the attribute.
pub(crate) fn is_attribute_itself<K: Attribute>(name: &str) -> bool {
    let plain = without_urn(K::URN, name).to_ascii_lowercase();
    own_name(K::URN, &plain)
        .and_then(attribute_in::<K>)
        .is_some_and(|(_, itself)| itself)
}

/// The name behind the URN of the core schema `urn` in front of `plain`, which is in lower case.
/// After the URN of another version it is what follows the last colon before a filter or a space.
/// Another URN names an attribute of another schema (section 3.10), which is not kept: `None`.
fn own_name<'n>(urn: &str, plain: &'n str) -> Option<&'n str> {
    let trimmed = plain.trim();
    let after_urn = trimmed
        .strip_prefix(&urn.to_ascii_lowercase())
        .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
    if after_urn.is_some() || !trimmed.starts_with("urn:") {
        return after_urn.or(Some(trimmed));
    }
    let head = trimmed.split(['[', ' ', '\t']).next().unwrap_or(trimmed);
    match head.rsplit_once(':') {
        Some((urn, _)) if urn.contains(":schemas:core:") => Some(&trimmed[urn.len() + 1..]),
        _ => None,
    }
}

/// The parts of a name, between the dots, the brackets, the spaces and what else can stand there.
fn parts_of(own: &str) -> impl Iterator<Item = &str> {
    own.split(|c: char| matches!(c, '.' | '[' | ']' | ':' | '/' | '"' | '\'') || c.is_whitespace())
        .filter(|part| !part.is_empty())
}

/// The kept attribute that the first part of `own` names, and whether nothing stands behind it.
fn attribute_in<K: Attribute>(own: &str) -> Option<(K, bool)> {
    let mut parts = parts_of(own);
    let mut first = parts.next()?;
    if matches!(first, "user" | "group") {
        // `User.active` and `Group:members`, with the name of the resource in front. The RFC has
        // no such name, and it can mean nothing else.
        first = parts.next()?;
    }
    let kept = K::of(first)?;
    Some((kept, parts.next().is_none() && !own.contains('[')))
}

/// Whether `name`, in lower case, is the URN of the resource of `urn` in some version of the core
/// schema, with nothing behind it but colons and spaces. The version 1 schema has one URN for users
/// and groups, without a `User` or a `Group` at its end.
fn is_core_resource(urn: &str, name: &str) -> bool {
    let name = name.trim_end_matches(|c: char| c == ':' || c.is_whitespace());
    let Some((head, own)) = name.split_once(":schemas:core:") else {
        return false;
    };
    let version = own
        .strip_suffix(&kind_of(urn).to_ascii_lowercase())
        .and_then(|own| own.strip_suffix(':'))
        .unwrap_or(own);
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
            assert_eq!(named(name), Named::<Kept>::Other, "{name}");
        }
        assert_eq!(named("Schemas"), Named::<Kept>::Schemas);
        for name in [
            "id",
            "ID",
            "meta",
            "meta.location",
            "urn:ietf:params:scim:schemas:core:2.0:User:id",
        ] {
            assert_eq!(named(name), Named::<Kept>::ReadOnly, "{name}");
        }
        assert_eq!(named(&USER_URN.to_uppercase()), Named::<Kept>::Whole);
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
            assert_eq!(named(name), Named::<Kept>::UnreadWhole, "{name:?}");
        }
        for name in [
            "urn:ietf:params:scim:schemas:core:2.0:Group",
            "urn:ietf:params:scim:schemas:core:2.0:Users",
            "urn:ietf:params:scim:schemas:core:User",
            "urn:ietf:params:scim:schemas:core:",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:",
            "x:schemas:core:2.0:User",
        ] {
            assert_eq!(named(name), Named::<Kept>::Other, "{name:?}");
        }
    }

    /// The same rules for a group, whose names are others. What is a kept name of one kind is no
    /// name of the other.
    #[test]
    fn a_group_has_names_of_its_own() {
        for (name, kept) in [
            ("members", KeptOfGroup::Members),
            ("Members", KeptOfGroup::Members),
            (
                "URN:ietf:params:scim:schemas:core:2.0:group:MEMBERS",
                KeptOfGroup::Members,
            ),
            ("displayname", KeptOfGroup::DisplayName),
            (
                "urn:ietf:params:scim:schemas:core:2.0:Group:displayName",
                KeptOfGroup::DisplayName,
            ),
            ("externalId", KeptOfGroup::ExternalId),
        ] {
            assert_eq!(named(name), Named::Kept(kept), "{name}");
        }
        for (name, kept) in [
            ("members.value", KeptOfGroup::Members),
            ("members[value eq \"x\"]", KeptOfGroup::Members),
            ("members[value eq \"x\"].display", KeptOfGroup::Members),
            (" members", KeptOfGroup::Members),
            ("members:", KeptOfGroup::Members),
            (
                "urn:ietf:params:scim:schemas:core:2.0:Group:members[value eq \"x\"]",
                KeptOfGroup::Members,
            ),
            (
                "urn:ietf:params:scim:schemas:core:2.0:Group.members",
                KeptOfGroup::Members,
            ),
            ("urn:scim:schemas:core:1.0:members", KeptOfGroup::Members),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:members",
                KeptOfGroup::Members,
            ),
            ("Group.members", KeptOfGroup::Members),
            ("group:Members", KeptOfGroup::Members),
            ("GROUP.MEMBERS", KeptOfGroup::Members),
            ("/Group/members", KeptOfGroup::Members),
            ("Group.members.value", KeptOfGroup::Members),
            ("Group.members[value eq \"x\"]", KeptOfGroup::Members),
            (
                "urn:ietf:params:scim:schemas:core:2.0:Group:Group.members",
                KeptOfGroup::Members,
            ),
            (
                "urn:ietf:params:scim:schemas:core:1.0:Group.members",
                KeptOfGroup::Members,
            ),
            (
                "urn:scim:schemas:core:1.0:Group.members",
                KeptOfGroup::Members,
            ),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User.members",
                KeptOfGroup::Members,
            ),
            ("Group.displayName", KeptOfGroup::DisplayName),
            ("group:DISPLAYNAME", KeptOfGroup::DisplayName),
            ("Group.externalId", KeptOfGroup::ExternalId),
            (
                "urn:scim:schemas:core:1.0:Group.externalId",
                KeptOfGroup::ExternalId,
            ),
            ("displayName.x", KeptOfGroup::DisplayName),
            ("externalId ", KeptOfGroup::ExternalId),
        ] {
            assert_eq!(named(name), Named::Unread(kept), "{name}");
        }
        for name in [
            "active",
            "userName",
            "member",
            "groups",
            "User",
            "Group.owners",
            "Group.x.members",
            "groups.members",
            "owner.members",
            "urn:ietf:params:scim:schemas:core:2.0:User",
            "urn:ietf:params:scim:schemas:extension:x:2.0:Group:members",
        ] {
            assert_eq!(named(name), Named::<KeptOfGroup>::Other, "{name}");
        }
        assert_eq!(named(GROUP_URN), Named::<KeptOfGroup>::Whole);
        for name in [
            "urn:ietf:params:scim:schemas:core:2.0:Group:",
            "urn:ietf:params:scim:schemas:core:1.0:group",
            "urn:scim:schemas:core:1.0",
            "Group",
            "group:",
            " GROUP",
            "urn:ietf:params:scim:schemas:core:2.0:Group:Group",
        ] {
            assert_eq!(named(name), Named::<KeptOfGroup>::UnreadWhole, "{name}");
        }
        assert_eq!(named("ID"), Named::<KeptOfGroup>::ReadOnly);
        for name in ["displayName", "members"] {
            assert_eq!(named(name), Named::<Kept>::Other, "{name}");
        }
    }

    #[test]
    fn a_name_with_nothing_behind_it_is_the_attribute_itself() {
        for name in [
            "Group.members",
            "group:Members",
            " members",
            "members:",
            "urn:scim:schemas:core:1.0:members",
            "urn:scim:schemas:core:1.0:Group.members",
            "urn:ietf:params:scim:schemas:core:2.0:Group.members",
        ] {
            assert!(is_attribute_itself::<KeptOfGroup>(name), "{name:?}");
        }
        for name in [
            "members.value",
            "Group.members.value",
            "members[value eq \"x\"]",
            "members[]",
            "members[",
            "members:x",
            "Group",
            "nickName",
            "urn:ietf:params:scim:schemas:extension:x:2.0:Group:members",
        ] {
            assert!(!is_attribute_itself::<KeptOfGroup>(name), "{name:?}");
        }
    }

    /// A long name is cut, and what it stands for stays.
    #[test]
    fn a_long_name_stands_for_the_same_when_it_is_cut() {
        let long = "x".repeat(LONG_NAME * 3);
        let space = " .:/\t".repeat(LONG_NAME);
        for (name, stands_for) in [
            (
                format!("{space}members"),
                Named::Unread(KeptOfGroup::Members),
            ),
            (
                format!("members{space}"),
                Named::Unread(KeptOfGroup::Members),
            ),
            (
                format!("members[{long}"),
                Named::Unread(KeptOfGroup::Members),
            ),
            (
                format!("members.{long}]"),
                Named::Unread(KeptOfGroup::Members),
            ),
            (
                format!("{space}Group.displayName."),
                Named::Unread(KeptOfGroup::DisplayName),
            ),
            (
                format!("urn:{long}:schemas:core:9.0:Group.members"),
                Named::Unread(KeptOfGroup::Members),
            ),
            (
                format!("{GROUP_URN}{}", " ".repeat(2000)),
                Named::UnreadWhole,
            ),
            (format!("{space}Group"), Named::UnreadWhole),
            (format!("meta.{long}"), Named::ReadOnly),
            (format!("members{long}"), Named::Other),
            (format!("{long}.members"), Named::Other),
            (long.clone(), Named::Other),
            ("é".repeat(LONG_NAME), Named::Other),
        ] {
            assert_eq!(named::<KeptOfGroup>(&name), stands_for, "{}", &name[..60]);
            let cut = short(&name);
            assert!(cut.len() <= LONG_NAME + 1);
            assert_eq!(named::<KeptOfGroup>(&cut), stands_for, "{cut}");
            assert_eq!(
                is_attribute_itself::<KeptOfGroup>(&cut),
                is_attribute_itself::<KeptOfGroup>(&name),
                "{cut}"
            );
        }
        let whole = "é".repeat(LONG_NAME / 2);
        assert_eq!(short(&whole), whole);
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
