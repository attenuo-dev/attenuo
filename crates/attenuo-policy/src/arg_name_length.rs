//! How long an argument name may be.
//!
//! The decision reads the names in a call's arguments more than once (the names in the catalog,
//! the constraints and the policies, output labelling, the Cedar request, a message about the
//! argument), so a call is refused (`argument_name_too_long`, before the capability stage) when an
//! argument name, or an object member name at any depth of the arguments, has more than
//! [`MAX_ARGUMENT_NAME_BYTES`] bytes. A tool declares its argument names, and they are short; text
//! of any length goes in a value. A catalog or a schema cannot declare a name over the bound
//! ([`crate::MAX_NAME_BYTES`]).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::control_chars::shown;

/// The most bytes (of UTF-8) in the name of a call argument, and in an object member name at any
/// depth of the arguments. A call with a longer one is denied with reason
/// `argument_name_too_long` ([`crate::REASON_ARGUMENT_NAME_TOO_LONG`]).
pub const MAX_ARGUMENT_NAME_BYTES: usize = 1_024;

/// The length of the first member name in `v`, at any depth, that is over the bound.
fn in_value(v: &Value) -> Option<usize> {
    match v {
        Value::Array(items) => items.iter().find_map(in_value),
        Value::Object(members) => members.iter().find_map(|(k, v)| {
            (k.len() > MAX_ARGUMENT_NAME_BYTES)
                .then_some(k.len())
                .or_else(|| in_value(v))
        }),
        _ => None,
    }
}

/// Check the names in `arguments`: each argument name, and each object member name at any depth.
/// [`PolicyEngine::authorize`](crate::PolicyEngine::authorize) makes this check itself; it is
/// public for a caller that does something with the names before it asks for the decision.
///
/// # Errors
///
/// A message for the first argument, in name order, whose name is over
/// [`MAX_ARGUMENT_NAME_BYTES`] or that holds such a member name. It has the argument's name, cut
/// short, and the length.
pub fn check_argument_names(arguments: &BTreeMap<String, Value>) -> Result<(), String> {
    for (name, value) in arguments {
        if name.len() > MAX_ARGUMENT_NAME_BYTES {
            return Err(format!(
                "argument name {} has {} bytes, more than {MAX_ARGUMENT_NAME_BYTES}",
                shown(name),
                name.len()
            ));
        }
        if let Some(length) = in_value(value) {
            return Err(format!(
                "argument {} holds a member name of {length} bytes, more than \
                 {MAX_ARGUMENT_NAME_BYTES}",
                shown(name)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(v: Value) -> Result<(), String> {
        check_argument_names(&serde_json::from_value(v).unwrap())
    }

    #[test]
    fn the_bound_is_on_bytes_and_a_name_of_that_length_passes() {
        for name in ["n".repeat(1_024), "\u{e9}".repeat(512)] {
            assert_eq!(check(json!({ name.clone(): 1 })), Ok(()));
            assert_eq!(check(json!({ "a": [{ name: 1 }] })), Ok(()));
        }
        for (name, bytes) in [("n".repeat(1_025), 1_025), ("\u{e9}".repeat(513), 1_026)] {
            let e = check(json!({ name.clone(): 1 })).unwrap_err();
            assert!(
                e.contains(&format!("has {bytes} bytes, more than 1024")),
                "{e}"
            );
            assert!(e.len() < 400, "{e}");
            let e = check(json!({ "a": name.clone(), "b": { name: 1 } })).unwrap_err();
            assert_eq!(
                e,
                format!("argument \"b\" holds a member name of {bytes} bytes, more than 1024")
            );
        }
    }

    #[test]
    fn a_member_name_is_found_at_any_depth_and_a_long_value_is_not_a_name() {
        let long = "n".repeat(2_000);
        for args in [
            json!({"a": {"k": 1, long.clone(): 1}}),
            json!({"a": {long.clone(): {"k": 1}}}),
            json!({"a": {"b": {"c": {long.clone(): null}}}}),
            json!({"a": [1, [2, {"k": [{long.clone(): 1}]}]]}),
            json!({"a": 1, "b": "x", "c": [{}, {long.clone(): 1}]}),
        ] {
            assert!(check(args.clone()).is_err(), "{args}");
        }
        assert_eq!(check(json!({"a": long, "b": [long, {"k": long}]})), Ok(()));
        assert_eq!(check(json!({})), Ok(()));
    }
}
