//! How many entries each list of a `tenant.toml` may hold, and how long the reason is that
//! refuses one.
//!
//! The platform reads every tenant's file at a start, a tenants reload and a takeover, and the
//! other tenants wait meanwhile. So each list of a tenant's file is bounded, also a list or a
//! table inside an entry, and the bounds are checked on the parsed file before a path it names
//! is opened. The platform's own config has none of these bounds.

use super::paths::MAX_TENANT_FILE_BYTES;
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

/// The most parts of a `tenant.toml` ([`count`]). The bounds of its lists alone do not stop
/// their product, such as 10,000 root grants with 1,024 capabilities each. 10,000 agents, as
/// many PEPs and as many root grants, with two or three keys each, have about 150,000.
pub(crate) const MAX_TENANT_PARTS: usize = 200_000;

/// Counts the parts of a `tenant.toml` in its `text`, before it is parsed: each `=`, `,`, `.`,
/// `[` and `{` outside a string and a comment. Each value of the parsed file, each entry of a
/// list and each table, also one that a dotted key makes, has one of its own, so the file has
/// no more of them than that. What a parse and the state of a tenant take in memory follows
/// from their number more than from the size of the file: a table that two bytes make (`.a`)
/// takes about 1 KiB, and a blank line about 50 bytes while the file is parsed.
///
/// The tokens are those the parser of the file reads, so the two cannot disagree on where a
/// string ends. They are counted one by one and none is kept.
///
/// # Errors
///
/// With more than [`MAX_TENANT_PARTS`]: the number and the bound.
pub(crate) fn count(text: &str) -> Result<(), String> {
    within_parts(parts_in(text))
}

/// The number [`count`] compares.
fn parts_in(text: &str) -> usize {
    use toml_parser::lexer::TokenKind;
    let part = |kind| {
        matches!(
            kind,
            TokenKind::Equals
                | TokenKind::Comma
                | TokenKind::Dot
                | TokenKind::LeftSquareBracket
                | TokenKind::LeftCurlyBracket
        )
    };
    let tokens = toml_parser::Source::new(text).lex();
    tokens.filter(|t| part(t.kind())).count()
}

/// # Errors
///
/// With more `parts` than [`MAX_TENANT_PARTS`].
fn within_parts(parts: usize) -> Result<(), String> {
    if parts > MAX_TENANT_PARTS {
        return Err(format!(
            "{} has {parts} parts (each key, entry of a list and table is one); at most \
             {MAX_TENANT_PARTS} are allowed",
            super::spec::TENANT_FILE
        ));
    }
    Ok(())
}

/// The parts of a parsed table: each key and each entry of a list, at any depth.
fn parts_of(table: &toml::Table) -> usize {
    fn of(value: &Value) -> usize {
        match value {
            Value::Array(entries) => entries.len() + entries.iter().map(of).sum::<usize>(),
            Value::Table(table) => parts_of(table),
            _ => 0,
        }
    }
    table.len() + table.values().map(of).sum::<usize>()
}

/// The most HTTP clients with CA certificates or a SPIFFE bundle of their own that a tenant's
/// file may ask for: one for each CA file that a list names (the key fetches of `[[agents]]`,
/// `[[peps]]`, `[[idps]]` and `[[actor_trust]]`, the bundle fetches, the sign-in pages), one for
/// each token broker, upstream provider and export sink with a CA file, one for each
/// `[[connect.sign_in]]` entry whose provider has one, and one for each SPIFFE bundle state file.
/// A client takes about 50 KiB with a small file and under 1 MiB with the largest, and lives as
/// long as the tenant's state. The other files a tenant names take about their own size.
pub(crate) const MAX_TENANT_CLIENTS: usize = 1_024;

/// # Errors
///
/// With more `clients` than [`MAX_TENANT_CLIENTS`].
pub(crate) fn clients(clients: usize) -> Result<(), String> {
    if clients > MAX_TENANT_CLIENTS {
        return Err(format!(
            "{} needs {clients} HTTP clients, one for each file that ca_pem_path, \
             tls_client_spiffe_bundle_ca_pem_path and tls_client_spiffe_bundle_state_path name \
             in a list, and one for each token broker, upstream provider, export sink and entry \
             of [[connect.sign_in]] with a ca_pem_path; at most {MAX_TENANT_CLIENTS} are allowed",
            super::spec::TENANT_FILE
        ));
    }
    Ok(())
}

/// The most different CRL settings that the `[[agents]]` and `[[peps]]` of a tenant's file may
/// have. The entries with the same ones share what is made of their CA file, their CRL files and
/// their issuer file ([`crate::client_crl::shared`]); it holds no more than their certificates'
/// names and keys once, and a few hundred small references. The files themselves are at most 32
/// ([`crate::client_crl`]), for all the entries together.
pub(crate) const MAX_TENANT_CRL_SETS: usize = 128;

/// # Errors
///
/// With more `sets` than [`MAX_TENANT_CRL_SETS`].
pub(crate) fn crl_sets(sets: usize) -> Result<(), String> {
    if sets > MAX_TENANT_CRL_SETS {
        return Err(format!(
            "{} has {sets} different sets of CRL settings (tls_client_ca_pem_path with the \
             tls_client_crl_ keys of an entry); at most {MAX_TENANT_CRL_SETS} are allowed",
            super::spec::TENANT_FILE
        ));
    }
    Ok(())
}

/// Refuses a `tenant.toml` whose paths take more than [`MAX_TENANT_FILE_BYTES`] together once
/// links are resolved, relative to the tenant's directory: `bytes` is their sum up to `field`.
/// Without links they are no longer than the file that names them. The state of the tenant holds
/// each of them for each entry that names it.
///
/// # Errors
///
/// With more `bytes` than that.
pub(crate) fn resolved_paths(bytes: usize, field: &str) -> Result<(), String> {
    if bytes as u64 > MAX_TENANT_FILE_BYTES {
        return Err(format!(
            "{} names files whose paths, with links resolved, take {bytes} bytes up to {field}; \
             at most {MAX_TENANT_FILE_BYTES} are allowed for all of them",
            super::spec::TENANT_FILE
        ));
    }
    Ok(())
}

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
        ["connect", "sign_in"] => crate::config::MAX_CONNECT_SIGN_INS,
        ["upstream_providers"] => crate::config::MAX_UPSTREAM_PROVIDERS,
        ["audit", "export"] => crate::audit_export::config::MAX_SINKS,
        _ => MAX_TENANT_LIST,
    }
}

/// The refusal of a list with more entries than its bound, as an operator reads it:
/// `[[agents]] has 10001 entries; at most 10000 are allowed`.
pub(crate) fn refusal(list: &str, entries: usize, most: usize) -> String {
    format!("{list} has {entries} entries; at most {most} are allowed")
}

/// Checks each list and table of the parsed `tenant.toml` against its bound, and all its parts
/// together once more: no state is made from more of them, whatever [`count`] found in the text.
///
/// # Errors
///
/// With more than [`MAX_TENANT_PARTS`], or for the first list with more entries than its bound:
/// its name, the number and the bound.
pub(crate) fn check(file: &toml::Table) -> Result<(), String> {
    within_parts(parts_of(file))?;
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
                match entry {
                    Value::Table(table) => {
                        let name = || format!("{name} entry {i}");
                        if table.len() > MAX_TENANT_LIST {
                            return Err(refusal(&name(), table.len(), MAX_TENANT_LIST));
                        }
                        within(table, keys, name)?;
                    }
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

/// The most characters of the reason a tenant's files are refused with, as JSON text. It quotes
/// what the files say, such as a path or an id, and is in the log, in `last_error` of
/// `GET /admin/tenants`, in the answer of a tenants reload and in the record of it. The row of
/// the cluster report has a smaller bound of its own; here a reason is to be read whole, with
/// what to do about it at its end.
const MAX_REASON: usize = 1_024;

/// `reason`, or when its JSON text would be longer than [`MAX_REASON`] its first three quarters
/// and its last quarter with the number of the characters between: a reason starts with the key
/// and ends with the rule. `directory`, the tenants directory, is then replaced by `<tenants>`
/// first, so that none of it is left cut in two where an answer shows its own places replaced.
pub(crate) fn short(reason: String, directory: &std::path::Path) -> String {
    /// How many characters of `of` take at most `room` as JSON text, and their bytes.
    fn fit(of: impl Iterator<Item = char>, mut room: usize) -> (usize, usize) {
        let (mut chars, mut bytes) = (0, 0);
        for c in of {
            let takes = match c {
                '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
                c if c < ' ' => 6,
                _ => 1,
            };
            let Some(left) = room.checked_sub(takes) else {
                break;
            };
            room = left;
            chars += 1;
            bytes += c.len_utf8();
        }
        (chars, bytes)
    }
    if fit(reason.chars(), MAX_REASON).1 == reason.len() {
        return reason;
    }
    let directory = directory.display().to_string();
    let reason = if directory.is_empty() {
        reason
    } else {
        reason.replace(&directory, "<tenants>")
    };
    let (first, head) = fit(reason.chars(), MAX_REASON / 4 * 3);
    let (last, tail) = fit(reason[head..].chars().rev(), MAX_REASON / 4);
    let left_out = reason.chars().count() - first - last;
    if left_out == 0 {
        return reason;
    }
    format!(
        "{} ({left_out} characters left out) {}",
        &reason[..head],
        &reason[reason.len() - tail..]
    )
}

/// A key as a refusal shows it: some are the tenant's own words (a server of the catalog), so
/// at most 64 characters, and none that changes how a log line reads.
fn shown(key: &str) -> String {
    key.chars().take(64).flat_map(char::escape_debug).collect()
}

#[cfg(test)]
#[path = "bounds_tests.rs"]
mod bounds_tests;
