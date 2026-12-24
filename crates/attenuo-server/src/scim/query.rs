//! The query parameters of a call (RFC 7644 sections 3.4.2 and 3.9). Pure: no store, no HTTP.
//!
//! A parameter that is not read is ignored, `sortBy` too. One that is read may not be there
//! twice: nobody can say which one is meant.

use super::filter::{self, Filter, GroupFilter};
use super::project::Projection;
use super::ScimError;

/// Most resources of one answer. `ServiceProviderConfig` says so.
pub(crate) const MAX_PAGE: usize = 200;

/// The one value of the parameter `name` in the query `raw`, decoded.
///
/// # Errors
///
/// The parameter is there twice.
fn value(raw: Option<&str>, name: &'static str) -> Result<Option<String>, ScimError> {
    let mut found = form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned());
    let first = found.next();
    if found.next().is_some() {
        return Err(ScimError::bad_request(
            "invalidValue",
            format!("the query parameter {name} is there more than once"),
        ));
    }
    Ok(first)
}

/// Whether the query has the parameter `filter`, whatever it holds.
pub(crate) fn has_filter(raw: Option<&str>) -> bool {
    form_urlencoded::parse(raw.unwrap_or_default().as_bytes()).any(|(key, _)| key == "filter")
}

/// `attributes` and `excludedAttributes`, for a resource of the schema `urn`.
///
/// # Errors
///
/// Both are there, or one of them twice.
pub(crate) fn projection(urn: &str, raw: Option<&str>) -> Result<Projection, ScimError> {
    let attributes = value(raw, "attributes")?;
    let excluded = value(raw, "excludedAttributes")?;
    Projection::read(urn, attributes.as_deref(), excluded.as_deref()).map_err(|_both| {
        ScimError::bad_request(
            "invalidValue",
            "attributes and excludedAttributes cannot be used together",
        )
    })
}

/// `filter` of `GET /Users`; `None` without one.
///
/// # Errors
///
/// `invalidFilter` for a filter that is not served.
pub(crate) fn user_filter(raw: Option<&str>) -> Result<Option<Filter>, ScimError> {
    let Some(text) = value(raw, "filter")? else {
        return Ok(None);
    };
    filter::read(&text).map(Some).ok_or_else(|| {
        ScimError::bad_request(
            "invalidFilter",
            "the filters served here are userName eq \"...\" and externalId eq \"...\"",
        )
    })
}

/// `filter` of `GET /Groups`; `None` without one.
///
/// # Errors
///
/// `invalidFilter` for a filter that is not served.
pub(crate) fn group_filter(raw: Option<&str>) -> Result<Option<GroupFilter>, ScimError> {
    let Some(text) = value(raw, "filter")? else {
        return Ok(None);
    };
    filter::read_group(&text).map(Some).ok_or_else(|| {
        ScimError::bad_request(
            "invalidFilter",
            "the filters served here are displayName eq \"...\" and externalId eq \"...\"",
        )
    })
}

/// Which part of a list a call asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Paging {
    /// The number of the first resource, from 1 on.
    pub(crate) start_index: usize,
    /// How many at most.
    pub(crate) count: usize,
}

impl Paging {
    /// How many resources come before the part.
    pub(crate) fn offset(self) -> usize {
        self.start_index - 1
    }

    /// The part of `found`, a whole list that is in memory.
    pub(crate) fn part_of<T>(self, found: Vec<T>) -> Vec<T> {
        found
            .into_iter()
            .skip(self.offset())
            .take(self.count)
            .collect()
    }
}

/// `startIndex` and `count` (RFC 7644 section 3.4.2.4): below 1 is 1, below 0 is 0, and a `count`
/// above [`MAX_PAGE`] gives that many.
///
/// # Errors
///
/// `invalidValue` for one that is not a whole number.
pub(crate) fn paging(raw: Option<&str>) -> Result<Paging, ScimError> {
    let number = |name: &'static str| -> Result<Option<i64>, ScimError> {
        value(raw, name)?
            .map(|text| {
                text.trim().parse::<i64>().map_err(|_| {
                    ScimError::bad_request("invalidValue", format!("{name} must be a whole number"))
                })
            })
            .transpose()
    };
    let start_index = number("startIndex")?.unwrap_or(1).max(1);
    let count = number("count")?.map_or(MAX_PAGE, |n| {
        usize::try_from(n.max(0))
            .unwrap_or(usize::MAX)
            .min(MAX_PAGE)
    });
    Ok(Paging {
        start_index: usize::try_from(start_index).unwrap_or(usize::MAX),
        count,
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::scim::names::USER_URN;

    #[test]
    fn paging_follows_the_rfc() {
        for (raw, start_index, count) in [
            (None, 1, MAX_PAGE),
            (Some(""), 1, MAX_PAGE),
            (Some("startIndex=1&count=2"), 1, 2),
            (Some("startIndex=3"), 3, MAX_PAGE),
            (Some("startIndex=0&count=0"), 1, 0),
            (Some("startIndex=-5&count=-1"), 1, 0),
            (Some("count=100000"), 1, MAX_PAGE),
            (Some("count=9223372036854775807"), 1, MAX_PAGE),
            // Names are compared as they are written, and unknown ones are ignored.
            (Some("startindex=9&COUNT=1&x=1&x=2"), 1, MAX_PAGE),
        ] {
            assert_eq!(paging(raw), Ok(Paging { start_index, count }), "{raw:?}");
        }
        for raw in [
            "startIndex=a",
            "startIndex=",
            "count=1.5",
            "count=99999999999999999999",
            "count=1&count=1",
            "startIndex=1&startIndex=2",
        ] {
            let e = paging(Some(raw)).unwrap_err();
            assert_eq!(e.status(), StatusCode::BAD_REQUEST, "{raw}");
        }
    }

    #[test]
    fn a_parameter_that_is_read_is_there_once() {
        let filter = "filter=userName+eq+%22a%26b%22";
        assert_eq!(
            user_filter(Some(filter)),
            Ok(Some(Filter::UserName("a&b".into())))
        );
        assert_eq!(user_filter(Some("sortBy=userName&sortBy=id")), Ok(None));
        user_filter(Some(&format!("{filter}&{filter}"))).unwrap_err();
        user_filter(Some("filter=")).unwrap_err();
        projection(USER_URN, Some("attributes=id&attributes=id")).unwrap_err();
        projection(USER_URN, Some("attributes=id&excludedAttributes=id")).unwrap_err();
        assert_eq!(
            projection(USER_URN, Some("filter=x&filter=y")),
            Ok(Projection::All)
        );
        assert!(has_filter(Some("a=b&filter")));
        assert!(!has_filter(Some("a=filter")));
        assert!(!has_filter(None));
    }

    /// An answer never holds what the caller sent.
    #[test]
    fn a_refusal_holds_no_value_of_the_call() {
        for refused in [
            user_filter(Some("filter=hunter2")).map(|_| ()),
            paging(Some("count=hunter2")).map(|_| ()),
            group_filter(Some("filter=hunter2")).map(|_| ()),
            projection(
                USER_URN,
                Some("attributes=hunter2&excludedAttributes=hunter2"),
            )
            .map(|_| ()),
        ] {
            let e = refused.unwrap_err();
            assert!(!format!("{e:?}").contains("hunter2"), "{e:?}");
        }
    }
}
