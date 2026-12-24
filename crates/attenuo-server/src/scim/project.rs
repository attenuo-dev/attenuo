//! `attributes` and `excludedAttributes`: which parts of a resource an answer holds (RFC 7644
//! sections 3.4.2.5 and 3.9). Pure: no store, no HTTP.
//!
//! `schemas` and `id` are in every answer, whatever the call asks for. A name that attenuo does
//! not know is not an error: it adds nothing and takes nothing away.

use serde_json::{Map, Value};

use super::names::without_urn;

/// The attributes that are in every answer.
const ALWAYS: [&str; 2] = ["schemas", "id"];

/// What a call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Projection {
    /// Everything.
    All,
    /// These attributes, and the ones that are always there.
    Only(Vec<Name>),
    /// Everything without these attributes.
    Without(Vec<Name>),
}

/// The name of an attribute, or of a part of one, in lower case and without the schema's URN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name {
    attribute: String,
    sub: Option<String>,
}

/// Both parameters are in one call. They exclude each other (section 3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Both;

impl Projection {
    /// The two query parameters as given, for a resource of the schema `urn`. One that is empty,
    /// or holds no name, counts as not given.
    pub(crate) fn read(
        urn: &str,
        attributes: Option<&str>,
        excluded: Option<&str>,
    ) -> Result<Self, Both> {
        let names = |list| Some(names(urn, list)).filter(|names| !names.is_empty());
        let only = attributes.and_then(names);
        let without = excluded.and_then(names);
        match (only, without) {
            (Some(_), Some(_)) => Err(Both),
            (Some(only), None) => Ok(Self::Only(only)),
            (None, Some(without)) => Ok(Self::Without(without)),
            (None, None) => Ok(Self::All),
        }
    }

    /// Whether an answer holds the part `sub` of `attribute` (both in lower case). When it holds
    /// none of the parts, nobody has to look the attribute up.
    pub(crate) fn shows_part(&self, attribute: &str, sub: &str) -> bool {
        let is_named = |names: &[Name]| {
            names.iter().any(|n| {
                n.attribute == attribute && n.sub.as_deref().is_none_or(|named| named == sub)
            })
        };
        match self {
            Self::All => true,
            Self::Only(names) => is_named(names),
            Self::Without(names) => !is_named(names),
        }
    }

    /// `resource` with only the parts this asks for.
    pub(crate) fn apply(&self, resource: Map<String, Value>) -> Map<String, Value> {
        let (names, keep_named) = match self {
            Self::All => return resource,
            Self::Only(names) => (names, true),
            Self::Without(names) => (names, false),
        };
        resource
            .into_iter()
            .filter_map(|(key, value)| {
                if ALWAYS.contains(&key.as_str()) {
                    return Some((key, value));
                }
                let lower = key.to_ascii_lowercase();
                let of_this = || names.iter().filter(|n| n.attribute == lower);
                if of_this().any(|n| n.sub.is_none()) {
                    return keep_named.then_some((key, value));
                }
                let subs: Vec<&str> = of_this().filter_map(|n| n.sub.as_deref()).collect();
                if subs.is_empty() {
                    return (!keep_named).then_some((key, value));
                }
                // Parts of a value that has none are names attenuo does not know.
                let Value::Object(parts) = value else {
                    return (!keep_named).then_some((key, value));
                };
                let parts: Map<String, Value> = parts
                    .into_iter()
                    .filter(|(part, _)| {
                        subs.contains(&part.to_ascii_lowercase().as_str()) == keep_named
                    })
                    .collect();
                (!parts.is_empty()).then_some((key, Value::Object(parts)))
            })
            .collect()
    }
}

/// The names of a list with commas between them.
fn names(urn: &str, list: &str) -> Vec<Name> {
    list.split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| {
            let name = without_urn(urn, name).to_ascii_lowercase();
            // The dots of a URN of another schema (`…:2.0:…`) do not matter: no attribute of an
            // answer has such a name.
            match name.split_once('.') {
                Some((attribute, sub)) => Name {
                    attribute: attribute.to_owned(),
                    sub: Some(sub.to_owned()),
                },
                None => Name {
                    attribute: name,
                    sub: None,
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::scim::names::{GROUP_URN, USER_URN};

    /// Which parts of its members an answer shows of a group.
    #[test]
    fn the_parts_of_the_members_of_a_group() {
        let shown = |attributes, excluded| {
            let p = Projection::read(GROUP_URN, attributes, excluded).unwrap();
            ["value", "$ref", "type"]
                .into_iter()
                .filter(|part| p.shows_part("members", part))
                .collect::<Vec<_>>()
        };
        let all = vec!["value", "$ref", "type"];
        let none: Vec<&str> = vec![];
        assert_eq!(shown(None, None), all);
        for name in [
            "members",
            "MEMBERS",
            "urn:ietf:params:scim:schemas:core:2.0:Group:members",
            "id,members",
            "members,members.value",
        ] {
            assert_eq!(shown(Some(name), None), all, "{name}");
            assert_eq!(shown(None, Some(name)), none, "{name}");
        }
        for name in [
            "displayName",
            "id",
            "member",
            "x.members",
            "members.display",
        ] {
            assert_eq!(shown(Some(name), None), none, "{name}");
            assert_eq!(shown(None, Some(name)), all, "{name}");
        }
        for name in ["members.$ref", "Members.$REF"] {
            assert_eq!(shown(Some(name), None), ["$ref"], "{name}");
            assert_eq!(shown(None, Some(name)), ["value", "type"], "{name}");
        }
    }

    fn user() -> Map<String, Value> {
        let Value::Object(user) = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": "2819c223-7f76-453a-919d-413861904646",
            "externalId": "701984",
            "userName": "bjensen",
            "active": true,
            "meta": {
                "resourceType": "User",
                "created": "2026-01-23T04:56:22Z",
                "location": "/scim/v2/Users/2819c223-7f76-453a-919d-413861904646",
            },
        }) else {
            unreachable!()
        };
        user
    }

    fn keys(attributes: Option<&str>, excluded: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        for (key, value) in Projection::read(USER_URN, attributes, excluded)
            .unwrap()
            .apply(user())
        {
            match value {
                Value::Object(parts) if key == "meta" && parts.len() < 3 => {
                    out.extend(parts.keys().map(|p| format!("meta.{p}")));
                }
                _ => out.push(key),
            }
        }
        out.sort();
        out
    }

    #[test]
    fn attributes_in_every_form_of_a_name() {
        for name in [
            "userName",
            "username",
            "USERNAME",
            "urn:ietf:params:scim:schemas:core:2.0:User:userName",
            "URN:ietf:params:scim:schemas:core:2.0:user:USERNAME",
            " userName ",
            "userName,",
            "userName,userName",
            "userName,emails,name.familyName,urn:a:b:1.0:c",
        ] {
            assert_eq!(keys(Some(name), None), ["id", "schemas", "userName"]);
        }
        assert_eq!(
            keys(Some("meta.location"), None),
            ["id", "meta.location", "schemas"]
        );
        assert_eq!(
            keys(
                Some("urn:ietf:params:scim:schemas:core:2.0:User:META.Location"),
                None
            ),
            ["id", "meta.location", "schemas"]
        );
        assert_eq!(keys(Some("meta"), None), ["id", "meta", "schemas"]);
        // The whole wins over a part of it.
        assert_eq!(
            keys(Some("meta.location,meta"), None),
            ["id", "meta", "schemas"]
        );
        // Names that are not known leave what is always there.
        for name in ["emails", "active.value", "meta.version", "a.b.c", "."] {
            assert_eq!(keys(Some(name), None), ["id", "schemas"], "{name}");
        }
    }

    #[test]
    fn excluded_attributes_in_every_form_of_a_name() {
        let all = ["active", "externalId", "id", "meta", "schemas", "userName"];
        for name in [
            "userName",
            "Username",
            "urn:ietf:params:scim:schemas:core:2.0:User:userName",
            "userName,emails",
        ] {
            assert_eq!(
                keys(None, Some(name)),
                ["active", "externalId", "id", "meta", "schemas"]
            );
        }
        assert_eq!(
            keys(None, Some("meta.Created")),
            [
                "active",
                "externalId",
                "id",
                "meta.location",
                "meta.resourceType",
                "schemas",
                "userName"
            ]
        );
        assert_eq!(
            keys(
                None,
                Some("meta.created,meta.location,meta.resourceType,active,userName,externalId")
            ),
            ["id", "schemas"]
        );
        // The two that are always there cannot be taken away, and an unknown name is no error.
        for name in ["id", "schemas,ID", "members", "active.value", "a.b.c", "."] {
            assert_eq!(keys(None, Some(name)), all, "{name}");
        }
    }

    #[test]
    fn an_empty_parameter_counts_as_not_given_and_both_exclude_each_other() {
        for (attributes, excluded) in [
            (None, None),
            (Some(""), None),
            (None, Some("")),
            (Some(" , "), Some("")),
        ] {
            assert_eq!(
                Projection::read(USER_URN, attributes, excluded),
                Ok(Projection::All),
                "{attributes:?} {excluded:?}"
            );
        }
        assert_eq!(
            Projection::read(USER_URN, Some("id"), Some("meta")),
            Err(Both)
        );
        assert!(matches!(
            Projection::read(USER_URN, Some("id"), Some("")),
            Ok(Projection::Only(_))
        ));
    }
}
