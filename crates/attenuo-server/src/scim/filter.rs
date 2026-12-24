//! The filters of `GET /Users`: `userName eq "x"` and `externalId eq "x"`, and no other (ADR-0045
//! section 7). Pure: no store, no HTTP.

use super::names::{named, Kept, Named};

/// A filter that is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Filter {
    /// The user with this `userName`, compared without regard to case.
    UserName(String),
    /// The user with this `externalId`, compared exactly.
    ExternalId(String),
}

/// `text` as a filter, or `None` for one that is not served. The name and the operator are read in
/// any case, the name with or without the URN of its schema (RFC 7644 sections 3.4.2.2 and 3.10).
/// The value is a JSON string.
pub(crate) fn read(text: &str) -> Option<Filter> {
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
    match named(name) {
        Named::Kept(Kept::UserName) => Some(Filter::UserName(value)),
        Named::Kept(Kept::ExternalId) => Some(Filter::ExternalId(value)),
        _ => None,
    }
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
