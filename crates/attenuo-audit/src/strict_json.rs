//! JSON text in which no object has a member twice: what the verifiers read an export and the
//! items shipped off the host with. A parser that keeps the last of two members checks another
//! record than one that keeps the first, so a file that has one is refused, as the SDKs refuse
//! it. The same goes for the member names `serde_json` keeps for itself: a reader of the
//! [`Value`] would take such an object for the text it holds, and check a record that is not the
//! one in the file.

use std::fmt;

use serde::de::{Deserialize, DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// `text` as one JSON value, read as the verifiers read an export: each object has a member
/// once.
///
/// # Errors
///
/// As [`serde_json::from_str`], which also refuses more than 127 arrays and objects inside each
/// other, and, at any depth, for an object with a member twice or with a member whose name
/// `serde_json` keeps for itself (it begins with `$serde_json::private::`).
pub fn strict_json(text: &str) -> serde_json::Result<Value> {
    serde_json::from_str::<StrictValue>(text).map(|v| v.0)
}

/// The JSON values of `text`, one after the other with or without whitespace between them, each
/// as [`strict_json`] reads it.
pub(crate) fn strict_json_values(text: &str) -> serde_json::Result<Vec<Value>> {
    serde_json::Deserializer::from_str(text)
        .into_iter::<StrictValue>()
        .map(|v| v.map(|v| v.0))
        .collect()
}

/// How the member names begin that `serde_json` gives a meaning of its own.
const RESERVED: &str = "$serde_json::private::";

/// A [`Value`] that is read with [`Strict`].
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Strict.deserialize(d).map(Self)
    }
}

struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Strict)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(name) = a.next_key::<String>()? {
            if name.starts_with(RESERVED) {
                return Err(A::Error::custom(format_args!("reserved member {name:?}")));
            }
            let v = a.next_value_seed(Strict)?;
            if out.contains_key(&name) {
                return Err(A::Error::custom(format_args!("duplicate member {name:?}")));
            }
            out.insert(name, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{strict_json, strict_json_values};

    #[test]
    fn it_reads_what_serde_json_reads() {
        for text in [
            r#"{"a":[1,-2,1.5,1e3,"x\n\u00e9",true,null,{}],"b":{"a":18446744073709551615}}"#,
            " [ ] ",
            "0.1",
            "-0",
            "",
            "{",
            "1 2",
            r#""\ud800""#,
            "{1:2}",
            "NaN",
        ] {
            let plain = serde_json::from_str::<serde_json::Value>(text).map_err(|e| e.to_string());
            assert_eq!(
                strict_json(text).map_err(|e| e.to_string()),
                plain,
                "{text}"
            );
        }
    }

    #[test]
    fn a_reserved_member_is_refused_at_any_depth() {
        for text in [
            r#"{"$serde_json::private::RawValue":"{}"}"#,
            r#"[{"a":{"$serde_json::private::Number":"1"}}]"#,
        ] {
            let err = strict_json(text).unwrap_err().to_string();
            assert!(err.contains("reserved member"), "{err}");
        }
    }

    #[test]
    fn values_back_to_back_are_read_as_serde_json_reads_them() {
        for text in [
            "",
            " ",
            r#"{"a":1}{"a":2} [3]"x""#,
            "1 2",
            "1true",
            r#"{"a":1}}"#,
            r#"{"a":1}{"#,
        ] {
            let plain: Result<Vec<Value>, _> = serde_json::Deserializer::from_str(text)
                .into_iter::<Value>()
                .collect();
            assert_eq!(
                strict_json_values(text).map_err(|e| e.to_string()),
                plain.map_err(|e| e.to_string()),
                "{text}"
            );
        }
        for text in [
            r#"{"a":1}{"a":1,"a":2}"#,
            r#"{"a":1}{"$serde_json::private::RawValue":"{}"}"#,
        ] {
            assert!(strict_json_values(text).is_err(), "{text}");
        }
    }

    /// The same bound as in the Python and TypeScript verifiers.
    #[test]
    fn more_than_127_levels_are_refused() {
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(strict_json(&nested(127)).is_ok());
        assert!(strict_json_values(&nested(127).repeat(2)).is_ok());
        for err in [
            strict_json(&nested(128)).unwrap_err(),
            strict_json_values(&nested(128)).unwrap_err(),
        ] {
            assert!(err.to_string().contains("recursion limit"), "{err}");
        }
    }

    #[test]
    fn a_member_twice_is_refused_at_any_depth() {
        for text in [r#"{"a":1,"a":1}"#, r#"{"b":[{"a":1,"c":2,"\u0061":1}]}"#] {
            let err = strict_json(text).unwrap_err().to_string();
            assert!(err.contains("duplicate member \"a\""), "{err}");
        }
    }
}
