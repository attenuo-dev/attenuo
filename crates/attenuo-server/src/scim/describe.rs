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

use super::names::{LIST_URN, USER_URN};
use super::{query, scim_json, ScimError};

/// The schema of `ServiceProviderConfig` (RFC 7643 section 5).
const CONFIG_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
/// The schema of a resource type (RFC 7643 section 6).
const RESOURCE_TYPE_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
/// The schema of a schema (RFC 7643 section 7).
const SCHEMA_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
/// The id of the one resource type.
const USER: &str = "User";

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

/// `GET /scim/v2/ResourceTypes`: a list of one, the user.
///
/// # Errors
///
/// 403 with a `filter`.
pub(crate) async fn resource_types(RawQuery(raw): RawQuery) -> Result<Response, ScimError> {
    answer(raw.as_deref(), &list_of(&user_type()))
}

/// `GET /scim/v2/ResourceTypes/{id}`.
///
/// # Errors
///
/// 403 with a `filter`; 404 for another type than `User`.
pub(crate) async fn resource_type(
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    one(raw.as_deref(), id == USER, &user_type())
}

/// `GET /scim/v2/Schemas`: a list of one, the schema of the user.
///
/// # Errors
///
/// 403 with a `filter`.
pub(crate) async fn schemas(RawQuery(raw): RawQuery) -> Result<Response, ScimError> {
    answer(raw.as_deref(), &list_of(&user_schema()))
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
    one(
        raw.as_deref(),
        id.eq_ignore_ascii_case(USER_URN),
        &user_schema(),
    )
}

fn one(raw: Option<&str>, is_it: bool, resource: &Value) -> Result<Response, ScimError> {
    if is_it {
        answer(raw, resource)
    } else {
        Err(ScimError::no_such_resource())
    }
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

fn list_of(resource: &Value) -> Value {
    json!({
        "schemas": [LIST_URN],
        "totalResults": 1,
        "startIndex": 1,
        "itemsPerPage": 1,
        "Resources": [resource],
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
    json!({
        "schemas": [RESOURCE_TYPE_URN],
        "id": USER,
        "name": USER,
        "description": "The account of a console operator",
        "endpoint": "/Users",
        "schema": USER_URN,
        "schemaExtensions": [],
        "meta": {
            "resourceType": "ResourceType",
            "location": format!("/scim/v2/ResourceTypes/{USER}"),
        },
    })
}

/// The three attributes that attenuo keeps. `externalId` is an attribute of every resource (RFC
/// 7643 section 3.1), and a schema may list one; here it is required and does not change, which the
/// provider can read nowhere else.
fn user_schema() -> Value {
    let attribute = |name: &str, kind: &str, description: &str| {
        json!({
            "name": name,
            "type": kind,
            "multiValued": false,
            "description": description,
            "required": false,
            "mutability": "readWrite",
            "returned": "default",
        })
    };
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
    json!({
        "schemas": [SCHEMA_URN],
        "id": USER_URN,
        "name": USER,
        "description": "The account of a console operator. Other attributes of a user are read \
                        and not kept",
        "attributes": [user_name, active, external_id],
        "meta": {
            "resourceType": "Schema",
            "location": format!("/scim/v2/Schemas/{USER_URN}"),
        },
    })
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
}
