//! What a store holds that says its stored content is, or was, sealed (ADR-0040), and what an
//! encrypted store cannot hold yet: the facts the server's start rules are judged from.
//!
//! **Why the key tables are enough.** A server without `[encryption]` must not start over a
//! store that holds a sealed audit entry, a sealed pending record or a sealed value. None of
//! the three needs a search, which for the entries would read the whole log at each start:
//!
//! - the schema refuses a sealed entry, in every chain, and a sealed pending record, unless
//!   `encryption_keys` holds the data key it names (the insert triggers of version 21);
//! - a value is sealed under a data key too, and its row is written before the key is used;
//! - rows leave `encryption_keys` only when a tenant's keys are destroyed, and that leaves the
//!   tenant's row in `encryption_forget`, which the schema lets nobody delete or rename.
//!
//! So a store whose three tables of the customer-held keys ([`ENCRYPTION_TABLES`]) are empty
//! has nothing sealed. `min_reader_version` is not asked: it says which builds may read the
//! store, not what is in it. Someone who may delete rows by hand can empty the tables; that
//! account can change every clear row of the store as well.
//!
//! Each question is one lookup in a primary key's index. A store that was just migrated and an
//! empty one have no such row.

/// The tables of the customer-held keys, in the order they are asked. Each names its tenant.
pub const ENCRYPTION_TABLES: [&str; 3] =
    ["encryption_keys", "encryption_state", "encryption_forget"];

/// The tables of the console's accounts and groups (ADR-0045), in the order they are asked.
/// How they are kept on an encrypted store is not decided, so one must have no row in them.
pub const CONSOLE_ACCOUNT_TABLES: [&str; 3] = [
    "console_accounts",
    "console_groups",
    "console_group_members",
];

/// A row that says a store's content is, or was, sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionRow {
    /// Which of [`ENCRYPTION_TABLES`] holds it.
    pub table: &'static str,
    /// Whose row it is: `default`, `platform` or a tenant's name. The first by name when there
    /// are several.
    pub tenant: String,
}
