//! How many entries each list of a `tenant.toml` may hold.
//!
//! The platform reads every tenant's file at a start, a tenants reload and a takeover, and the
//! other tenants wait meanwhile. So each list of a tenant's file is bounded, also a list or a
//! table inside an entry, and the bounds are checked on the parsed file before a path it names
//! is opened. The platform's own config has none of these bounds.

use toml::Value;

/// The most entries of each list that grows with a tenant's agents or tools: `[[agents]]`,
/// `[[peps]]`, `[[root_grants]]`, `client_ids` of one `[[idps]]` entry, and of
/// `[policy.catalog]` the servers and each server's tools. A schema made from a catalog holds
/// at most 10,000 tools in all ([`attenuo_policy`] refuses more), so a larger number here would
/// promise what the policies cannot take.
pub(crate) const MAX_TENANT_ENTRIES: usize = 10_000;

/// The most `[[idps]]` entries: each has a key cache of its own, and every one is compared with
/// every agent ([`crate::clientauth`]).
pub(crate) const MAX_TENANT_IDPS: usize = 32;

/// The most `[[actor_trust]]` entries: each has a key cache of its own, and every one is
/// compared with every agent that authenticates with a SPIFFE bundle.
pub(crate) const MAX_TENANT_ACTOR_TRUST: usize = 128;

/// The most entries of every other list or table, at the top of the file or inside an entry.
/// As many as a token may hold capabilities ([`attenuo_core::capability::MAX_CAPABILITIES`]).
pub(crate) const MAX_TENANT_LIST: usize = 1_024;

/// The bound of the list or table at `keys`, the keys that lead to it from the top of the file.
fn bound_of(keys: &[&str]) -> usize {
    match keys {
        ["agents" | "peps" | "root_grants"]
        | ["idps", "client_ids"]
        | ["policy", "catalog"]
        | ["policy", "catalog", _] => MAX_TENANT_ENTRIES,
        ["idps"] => MAX_TENANT_IDPS,
        ["actor_trust"] => MAX_TENANT_ACTOR_TRUST,
        ["operators"] => crate::operators::MAX_TENANT_OPERATORS,
        ["console_roles"] => super::spec::MAX_CONSOLE_ROLES,
        ["token_brokers"] => crate::config::MAX_TOKEN_BROKERS,
        ["audit", "export"] => crate::audit_export::config::MAX_SINKS,
        _ => MAX_TENANT_LIST,
    }
}

/// The refusal of a list with more entries than its bound, as an operator reads it:
/// `[[agents]] has 10001 entries; at most 10000 are allowed`.
pub(crate) fn refusal(list: &str, entries: usize, most: usize) -> String {
    format!("{list} has {entries} entries; at most {most} are allowed")
}

/// Checks each list and table of the parsed `tenant.toml` against its bound.
///
/// # Errors
///
/// For the first one with more entries than its bound: its name, the number and the bound.
pub(crate) fn check(file: &toml::Table) -> Result<(), String> {
    for (key, value) in file {
        walk(value, &mut vec![key.as_str()], &heading(key, value))?;
    }
    Ok(())
}

/// How a refusal names the top-level `key`: as its header is written.
fn heading(key: &str, value: &Value) -> String {
    if value.is_array() {
        format!("[[{key}]]")
    } else {
        format!("[{key}]")
    }
}

/// Checks `value`, which `keys` lead to and a refusal calls `name`, and all it holds.
fn walk<'a>(value: &'a Value, keys: &mut Vec<&'a str>, name: &str) -> Result<(), String> {
    let most = bound_of(keys);
    match value {
        Value::Array(entries) => {
            if entries.len() > most {
                return Err(refusal(name, entries.len(), most));
            }
            for (i, entry) in entries.iter().enumerate() {
                // A table of an array has the keys of its type; what may be long is in it.
                match entry {
                    Value::Table(table) => within(table, keys, || format!("{name} entry {i}"))?,
                    Value::Array(_) => walk(entry, keys, &format!("{name} entry {i}"))?,
                    _ => {}
                }
            }
        }
        Value::Table(table) => {
            if table.len() > most {
                return Err(refusal(name, table.len(), most));
            }
            within(table, keys, || name.to_owned())?;
        }
        _ => {}
    }
    Ok(())
}

/// [`walk`] for each list and table of `table`, which a refusal calls `name()`.
fn within<'a>(
    table: &'a toml::Table,
    keys: &mut Vec<&'a str>,
    name: impl Fn() -> String,
) -> Result<(), String> {
    for (key, value) in table {
        if value.is_array() || value.is_table() {
            keys.push(key);
            let inner = walk(value, keys, &format!("{} {}", name(), shown(key)));
            keys.pop();
            inner?;
        }
    }
    Ok(())
}

/// A key as a refusal shows it: some are the tenant's own words (a server of the catalog), so
/// at most 64 characters, and none that changes how a log line reads.
fn shown(key: &str) -> String {
    key.chars().take(64).flat_map(char::escape_debug).collect()
}

#[cfg(test)]
#[path = "bounds_tests.rs"]
mod bounds_tests;
