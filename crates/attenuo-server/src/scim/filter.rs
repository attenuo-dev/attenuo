//! The filters that are served (ADR-0045 section 7): `userName eq "x"` and `externalId eq "x"` of
//! `GET /Users`, `displayName eq "x"` and `externalId eq "x"` of `GET /Groups`, and no other. Pure:
//! no store, no HTTP.

use super::names::{named, Attribute, Kept, KeptOfGroup, Named};

/// A filter that is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Filter {
    /// The user with this `userName`, compared without regard to case.
    UserName(String),
    /// The user with this `externalId`, compared exactly.
    ExternalId(String),
}

/// A filter of groups that is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroupFilter {
    /// The groups with this `displayName`, compared without regard to case.
    DisplayName(String),
    /// The group with this `externalId`, compared exactly.
    ExternalId(String),
}

/// `text` as a filter of users, or `None` for one that is not served.
pub(crate) fn read(text: &str) -> Option<Filter> {
    match kept_equals(text)? {
        (Kept::UserName, value) => Some(Filter::UserName(value)),
        (Kept::ExternalId, value) => Some(Filter::ExternalId(value)),
        (Kept::Active, _) => None,
    }
}

/// `text` as a filter of groups, or `None` for one that is not served.
pub(crate) fn read_group(text: &str) -> Option<GroupFilter> {
    match kept_equals(text)? {
        (KeptOfGroup::DisplayName, value) => Some(GroupFilter::DisplayName(value)),
        (KeptOfGroup::ExternalId, value) => Some(GroupFilter::ExternalId(value)),
        (KeptOfGroup::Members, _) => None,
    }
}

/// The attribute of `text` as [`equals`] reads it, when attenuo keeps it, and the value. The name is
/// read with or without the URN of its schema (RFC 7644 section 3.10).
fn kept_equals<K: Attribute>(text: &str) -> Option<(K, String)> {
    let (name, value) = equals(text)?;
    match named(name) {
        Named::Kept(kept) => Some((kept, value)),
        _ => None,
    }
}

/// `text` as `name eq "value"`: the name as it is written, and the value, which is a JSON string.
/// `None` for anything else. The operator is read in any case (RFC 7644 section 3.4.2.2).
fn equals(text: &str) -> Option<(&str, String)> {
    let (name, rest) = text.trim().split_once(char::is_whitespace)?;
    let (operator, value) = rest.trim_start().split_once(char::is_whitespace)?;
    if !operator.eq_ignore_ascii_case("eq") {
        return None;
    }
    // A JSON string from the first byte to the last: nothing may follow it, so an `and` after the
    // value is another filter and not a part that goes unread.
    let value: String = value
        .trim_start()
        .starts_with('"')
        .then(|| serde_json::from_str(value).ok())??;
    Some((name, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_name(name: &str) -> Option<Filter> {
        Some(Filter::UserName(name.to_owned()))
    }

    #[test]
    fn the_two_filters_are_read_in_the_forms_of_the_rfc() {
        for text in [
            r#"userName eq "bjensen""#,
            r#"Username EQ "bjensen""#,
            r#"  userName   Eq   "bjensen"  "#,
            r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "bjensen""#,
            r#"userName eq "b\u006aensen""#,
        ] {
            assert_eq!(read(text), user_name("bjensen"), "{text}");
        }
        assert_eq!(
            read(r#"externalId eq "00u1a B\"C""#),
            Some(Filter::ExternalId("00u1a B\"C".into()))
        );
        assert_eq!(read(r#"userName eq """#), user_name(""));
        assert_eq!(
            read(r#"userName eq "a or active eq true""#),
            user_name("a or active eq true")
        );
    }

    #[test]
    fn a_group_has_filters_of_its_own() {
        for text in [
            r#"displayName eq "Tour Guides""#,
            r#"DISPLAYNAME Eq "Tour Guides""#,
            r#"urn:ietf:params:scim:schemas:core:2.0:Group:displayName eq "Tour Guides""#,
        ] {
            let name = GroupFilter::DisplayName("Tour Guides".into());
            assert_eq!(read_group(text), Some(name), "{text}");
            assert_eq!(read(text), None, "{text}");
        }
        assert_eq!(
            read_group(r#"externalId eq "g1""#),
            Some(GroupFilter::ExternalId("g1".into()))
        );
        for text in [
            r#"members eq "x""#,
            r#"members.value eq "x""#,
            r#"members[value eq "x"]"#,
            r#"id eq "x""#,
            r#"userName eq "x""#,
            r#"displayName co "x""#,
            r#"displayName eq "x" and externalId eq "y""#,
            r#"displayName.x eq "x""#,
            "displayName pr",
        ] {
            assert_eq!(read_group(text), None, "{text}");
        }
    }

    #[test]
    fn every_other_filter_is_refused() {
        for text in [
            "",
            " ",
            "userName",
            "userName eq",
            "userName eq ",
            "userName eq bjensen",
            "userName eq 'bjensen'",
            "userName eq true",
            "userName eq null",
            r#"userName ne "x""#,
            r#"userName co "x""#,
            r#"userName sw "x""#,
            "userName pr",
            r#"userName eq "x" and active eq true"#,
            r#"userName eq "x" or externalId eq "y""#,
            r#"not (userName eq "x")"#,
            r#"(userName eq "x")"#,
            r#"userName eq "x"#,
            r#"userName eq "x"y"#,
            r#"userName eq"x""#,
            r#"userName.value eq "x""#,
            "active eq true",
            r#"active eq "true""#,
            r#"id eq "x""#,
            r#"displayName eq "x""#,
            r#"emails[type eq "work"] eq "x""#,
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }
}
