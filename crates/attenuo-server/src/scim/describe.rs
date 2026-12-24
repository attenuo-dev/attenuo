//! What the listener says about itself (RFC 7644 section 4): `ServiceProviderConfig`,
//! `ResourceTypes` and `Schemas`.
//!
//! The answers are the same for every call. They hold no value of the config: neither the name of
//! the provider nor a limit that an operator chose.
//!
//! These paths need the token too. RFC 7644 section 4 has them for anyone who may ask, and nobody
//! but the provider has a reason to ask this listener something.
//!
//! Paging, sorting and `attributes` are ignored here, as the RFC says. A `filter` is refused with a
//! 403, so that nobody takes the whole list for the part that they asked for.

use axum::extract::{Path, RawQuery};
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value};

use super::names::{GROUP_URN, LIST_URN, USER_URN};
use super::{query, scim_json, ScimError};

/// The schema of `ServiceProviderConfig` (RFC 7643 section 5).
const CONFIG_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
/// The schema of a resource type (RFC 7643 section 6).
const RESOURCE_TYPE_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
/// The schema of a schema (RFC 7643 section 7).
const SCHEMA_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
/// The ids of the two resource types.
const USER: &str = "User";
const GROUP: &str = "Group";

/// `GET /scim/v2/ServiceProviderConfig`.
///
/// # Errors
///
/// 403 with a `filter`.
pub(crate) async fn service_provider_config(
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    answer(raw.as_deref(), &config())
}

/// `GET /scim/v2/ResourceTypes`: the user and the group.
///
/// # Errors
///
/// 403 with a `filter`.
pub(crate) async fn resource_types(RawQuery(raw): RawQuery) -> Result<Response, ScimError> {
    answer(raw.as_deref(), &list_of(&[user_type(), group_type()]))
}

/// `GET /scim/v2/ResourceTypes/{id}`.
///
/// # Errors
///
/// 403 with a `filter`; 404 for another type than `User` and `Group`.
pub(crate) async fn resource_type(
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let of_type = match id.as_str() {
        USER => user_type(),
        GROUP => group_type(),
        _ => return Err(ScimError::no_such_resource()),
    };
    answer(raw.as_deref(), &of_type)
}

/// `GET /scim/v2/Schemas`: the schemas of the user and of the group.
///
/// # Errors
///
/// 403 with a `filter`.
pub(crate) async fn schemas(RawQuery(raw): RawQuery) -> Result<Response, ScimError> {
    answer(raw.as_deref(), &list_of(&[user_schema(), group_schema()]))
}

/// `GET /scim/v2/Schemas/{id}`, the URN of the schema, in any case.
///
/// # Errors
///
/// 403 with a `filter`; 404 for another schema.
pub(crate) async fn schema(
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let of_id = if id.eq_ignore_ascii_case(USER_URN) {
        user_schema()
    } else if id.eq_ignore_ascii_case(GROUP_URN) {
        group_schema()
    } else {
        return Err(ScimError::no_such_resource());
    };
    answer(raw.as_deref(), &of_id)
}

fn answer(raw: Option<&str>, body: &Value) -> Result<Response, ScimError> {
    if query::has_filter(raw) {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "a filter is not served on this path",
        ));
    }
    Ok(scim_json(StatusCode::OK, body))
}

fn list_of(resources: &[Value]) -> Value {
    json!({
        "schemas": [LIST_URN],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

/// What of SCIM is served. Every block is there: RFC 7643 section 5 requires each of them, also
/// for what is not served.
fn config() -> Value {
    json!({
        "schemas": [CONFIG_URN],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": query::MAX_PAGE },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "A bearer token that the operator of this server gives to the \
                            identity provider",
            "specUri": "https://www.rfc-editor.org/rfc/rfc6750",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": "/scim/v2/ServiceProviderConfig",
        },
    })
}

fn user_type() -> Value {
    resource_type_of(
        USER,
        "The account of a console operator",
        "/Users",
        USER_URN,
    )
}

fn group_type() -> Value {
    resource_type_of(
        GROUP,
        "A group of console operators. It gives no role; whoever leaves it is signed out",
        "/Groups",
        GROUP_URN,
    )
}

fn resource_type_of(id: &str, description: &str, endpoint: &str, schema: &str) -> Value {
    json!({
        "schemas": [RESOURCE_TYPE_URN],
        "id": id,
        "name": id,
        "description": description,
        "endpoint": endpoint,
        "schema": schema,
        "schemaExtensions": [],
        "meta": {
            "resourceType": "ResourceType",
            "location": format!("/scim/v2/ResourceTypes/{id}"),
        },
    })
}

/// An attribute of a schema with one value, which a client may read and write.
fn attribute(name: &str, kind: &str, description: &str) -> Value {
    json!({
        "name": name,
        "type": kind,
        "multiValued": false,
        "description": description,
        "required": false,
        "mutability": "readWrite",
        "returned": "default",
    })
}

fn schema_of(id: &str, name: &str, description: &str, attributes: &[Value]) -> Value {
    json!({
        "schemas": [SCHEMA_URN],
        "id": id,
        "name": name,
        "description": description,
        "attributes": attributes,
        "meta": {
            "resourceType": "Schema",
            "location": format!("/scim/v2/Schemas/{id}"),
        },
    })
}

/// The three attributes that attenuo keeps. `externalId` is an attribute of every resource (RFC
/// 7643 section 3.1), and a schema may list one; here it is required and does not change, which the
/// provider can read nowhere else.
fn user_schema() -> Value {
    let mut user_name = attribute(
        "userName",
        "string",
        "The name of the person. No two accounts have the same one, in any case",
    );
    user_name["required"] = true.into();
    user_name["caseExact"] = false.into();
    user_name["uniqueness"] = "server".into();
    let active = attribute(
        "active",
        "boolean",
        "Whether the person may sign in. A person who may not has no session either",
    );
    let mut external_id = attribute(
        "externalId",
        "string",
        "The provider's own id of the person, the same as in the ID token. It cannot change",
    );
    external_id["required"] = true.into();
    external_id["caseExact"] = true.into();
    external_id["mutability"] = "immutable".into();
    external_id["uniqueness"] = "server".into();
    schema_of(
        USER_URN,
        USER,
        "The account of a console operator. Other attributes of a user are read and not kept",
        &[user_name, active, external_id],
    )
}

/// The three attributes that attenuo keeps of a group. `displayName` is required (RFC 7643 section
/// 4.2 with erratum 5368). A part of a member never changes: to change a member is to remove one and
/// to add another.
fn group_schema() -> Value {
    let mut display_name = attribute(
        "displayName",
        "string",
        "The name of the group. No two groups without an externalId have the same one, in any case",
    );
    display_name["required"] = true.into();
    display_name["caseExact"] = false.into();
    // Two groups with an `externalId` may share a name.
    display_name["uniqueness"] = "none".into();
    let mut external_id = attribute(
        "externalId",
        "string",
        "The provider's own id of the group. It can change, and cannot be removed",
    );
    external_id["caseExact"] = true.into();
    external_id["uniqueness"] = "server".into();

    let part = |name: &str, kind: &str, description: &str| {
        let mut part = attribute(name, kind, description);
        part["mutability"] = "immutable".into();
        part["caseExact"] = (kind == "reference").into();
        part["uniqueness"] = "none".into();
        part
    };
    let mut value = part(
        "value",
        "string",
        "The id of the user, as this server gave it",
    );
    value["required"] = true.into();
    value["caseExact"] = true.into();
    let mut reference = part("$ref", "reference", "Where the user is");
    reference["referenceTypes"] = json!([USER]);
    let mut kind = part(
        "type",
        "string",
        "What the member is: a user. A group cannot be one",
    );
    kind["canonicalValues"] = json!([USER]);
    let mut members = attribute(
        "members",
        "complex",
        "The users in the group. Whoever leaves it is signed out",
    );
    members["multiValued"] = true.into();
    members["subAttributes"] = json!([value, reference, kind]);
    schema_of(
        GROUP_URN,
        GROUP,
        "A group of console operators. Other attributes of a group are read and not kept",
        &[display_name, external_id, members],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each block of the config that RFC 7643 section 5 marks as required, with its required
    /// members.
    #[test]
    fn the_config_has_every_block_that_is_required() {
        let config = config();
        assert_eq!(config["schemas"], json!([CONFIG_URN]));
        for (block, members) in [
            ("patch", &["supported"][..]),
            ("bulk", &["supported", "maxOperations", "maxPayloadSize"]),
            ("filter", &["supported", "maxResults"]),
            ("changePassword", &["supported"]),
            ("sort", &["supported"]),
            ("etag", &["supported"]),
        ] {
            assert!(config[block]["supported"].is_boolean(), "{block}");
            for member in members {
                assert!(!config[block][member].is_null(), "{block}.{member}");
            }
        }
        for member in ["type", "name", "description"] {
            assert!(config["authenticationSchemes"][0][member].is_string());
        }
    }

    /// RFC 7643 section 7: each attribute says what it is.
    #[test]
    fn the_schema_says_what_is_kept() {
        let schema = user_schema();
        assert_eq!(schema["schemas"], json!([SCHEMA_URN]));
        assert_eq!(schema["id"], USER_URN);
        let attributes = schema["attributes"].as_array().unwrap();
        let names: Vec<_> = attributes.iter().map(|a| &a["name"]).collect();
        assert_eq!(names, ["userName", "active", "externalId"]);
        for a in attributes {
            for member in ["type", "multiValued", "description", "required"] {
                assert!(!a[member].is_null(), "{a}: {member}");
            }
            assert_eq!(
                a["type"] == "string",
                a["caseExact"].is_boolean() && a["uniqueness"].is_string(),
                "{a}"
            );
        }
        let user = user_type();
        assert_eq!(user["schema"], schema["id"]);
        assert_eq!(user["endpoint"], "/Users");
    }

    #[test]
    fn the_schema_of_a_group_says_what_is_kept() {
        let schema = group_schema();
        assert_eq!(schema["id"], GROUP_URN);
        let attributes = schema["attributes"].as_array().unwrap();
        let names: Vec<_> = attributes.iter().map(|a| &a["name"]).collect();
        assert_eq!(names, ["displayName", "externalId", "members"]);
        let required: Vec<_> = attributes.iter().map(|a| &a["required"]).collect();
        assert_eq!(required, [true, false, false]);
        assert_eq!(attributes[2]["multiValued"], true);
        let parts = attributes[2]["subAttributes"].as_array().unwrap();
        let names: Vec<_> = parts.iter().map(|a| &a["name"]).collect();
        assert_eq!(names, ["value", "$ref", "type"]);
        for part in parts {
            assert_eq!(part["mutability"], "immutable", "{part}");
        }
        assert_eq!(parts[1]["referenceTypes"], json!(["User"]));
        assert_eq!(parts[2]["canonicalValues"], json!(["User"]));
        let group = group_type();
        assert_eq!(group["schema"], schema["id"]);
        assert_eq!(group["endpoint"], "/Groups");
    }
}
