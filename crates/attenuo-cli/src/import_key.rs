//! The target's side of `attenuo store import --config`: the `[encryption]` section of the
//! servers that will use the schema, and the check of the source's keys with the key it names
//! (ADR-0040 section 8). The config is read by the server's own code, with the `ATTENUO__`
//! variables of this process, so the command holds the keys to what the servers will use.

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;

use attenuo_audit::postgres::ImportError;
use attenuo_audit::{KeyCheck, PostgresConfig};
use attenuo_encryption::{EncryptionSection, KekCheck};
use attenuo_kms::process::{mark_not_dumpable, Dumpable};
use attenuo_server::encryption::{offline, start};
use attenuo_server::Config;

use crate::cli::PostgresArgs;
use crate::enable_cmd::shown;
use crate::store_cmd::NOT_AVAILABLE;

/// The refusal of a config that cannot be used, or that is not one of the target's servers.
const CONFIG_INVALID: &str = "config_invalid";
/// The refusal of an `[encryption]` section whose key cannot be opened now.
const KEY_SERVICE: &str = "key_service";

/// Whether this release takes an `[encryption]` section.
pub(crate) type Accepts = fn(&EncryptionSection) -> anyhow::Result<()>;

/// The check of the source's keys that the config `path` of the target's servers asks for, read
/// with the overrides of `env`: `None` when they have no `[encryption]`. The key is held to what
/// a server asks of it at its start. `accepts` answers for the section before anything it names
/// is read; `warn` gets what stops nothing.
pub(crate) fn key_check(
    path: &Path,
    env: impl IntoIterator<Item = (OsString, OsString)>,
    target: &PostgresArgs,
    accepts: Accepts,
    warn: &mut dyn FnMut(String),
) -> Result<Option<Arc<dyn KeyCheck>>, ImportError> {
    let refused = |code, detail| ImportError::Refused { code, detail };
    let invalid = |e: anyhow::Error| refused(CONFIG_INVALID, format!("{e:#}"));
    let (config, _) = Config::load_with_env(path, env).map_err(invalid)?;
    if !config.store.is_postgres() {
        return Err(refused(
            CONFIG_INVALID,
            "the config's store is a SQLite file and the target is a Postgres schema: give the \
             config of the servers that will use the schema"
                .into(),
        ));
    }
    let url = |url: &str| PostgresConfig::new(url);
    let servers = url(config.store.url.as_deref().unwrap_or_default());
    if !servers.names_the_database_of(&url(&target.url)) {
        warn(
            "the config's [store] url does not name the host, the port and the database of the \
             target given: check that the config is the one of the servers that will use it"
                .into(),
        );
    }
    if config.store.schema != target.schema {
        warn(format!(
            "the config's [store] schema is {}, not the target given: check that the config is \
             the one of the servers that will use this schema",
            shown(&config.store.schema)
        ));
    }
    let Some(section) = &config.encryption else {
        return Ok(None);
    };
    accepts(section).map_err(|e| refused(NOT_AVAILABLE, format!("{e:#}")))?;
    start::check_config(&config, section, None).map_err(invalid)?;
    kept_out_of_dumps(mark_not_dumpable(), warn)?;
    let kek = offline::open_key(section).map_err(|e| refused(KEY_SERVICE, format!("{e:#}")))?;
    Ok(Some(Arc::new(KekCheck::new(kek))))
}

/// Whether this process, which is about to hold keys, was marked as one that is not dumped.
pub(crate) fn kept_out_of_dumps(
    mark: std::io::Result<Dumpable>,
    warn: &mut dyn FnMut(String),
) -> Result<(), ImportError> {
    match mark {
        Ok(Dumpable::Marked) => {}
        Ok(Dumpable::Unsupported) => warn(
            "this system cannot keep a process out of core dumps, and a dump of this command \
             would hold keys: turn core dumps off for it"
                .into(),
        ),
        Err(e) => {
            return Err(ImportError::Refused {
                code: KEY_SERVICE,
                detail: format!("this process could not be kept out of core dumps: {e}"),
            })
        }
    }
    Ok(())
}
