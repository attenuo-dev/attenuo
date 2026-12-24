//! `attenuo encryption`: the tenant's customer-held encryption keys (ADR-0040).
//!
//! `export-keys` fetches the key bundle of a tenant ([`attenuo_audit::key_bundle`]) from the
//! server and writes it to a new file. Every key in it is wrapped under the tenant's KEK, so
//! the file opens nothing by itself; it is still written for its owner only (mode 0600), since
//! together with the use of the KEK it opens the tenant's whole log and stored values, also after
//! the platform deleted the tenant's key rows.

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use attenuo_audit::fsutil::place_no_replace;
use attenuo_audit::key_bundle::{KeyBundle, MAX_BUNDLE_BYTES};
use serde_json::json;
use time::format_description::well_known::Rfc3339;

use crate::client::Client;
use crate::{create_partial, partial_path, print_json, sync_parent, AuditChain, Outcome};

/// `attenuo encryption export-keys`: `GET /admin/encryption/keys`, or the tenant's, to `out`.
///
/// The answer is read as strictly as `audit verify --open` will read the file, and must be of
/// the tenant asked for, before anything is at `out`. The file is the server's answer, byte for
/// byte. A file that is there already is never replaced.
pub(crate) async fn export_keys(
    client: &Client,
    chain: &AuditChain,
    out: &Path,
    json: bool,
) -> Result<Outcome> {
    let refuse = || {
        anyhow::anyhow!(
            "{} exists; refusing to overwrite it: a bundle belongs to the exports made with it, \
             so write the new one beside it",
            out.display()
        )
    };
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(refuse());
    }
    let (path, tenant) = match chain {
        AuditChain::Tenant(t) => (format!("/t/{t}/admin/encryption/keys"), t.clone()),
        _ => (
            "/admin/encryption/keys".to_owned(),
            attenuo_core::TenantId::default_tenant(),
        ),
    };
    let mut resp = client.admin_get_stream(&path).await?;
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("the server ended the answer early")?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BUNDLE_BYTES {
            anyhow::bail!("the server's answer is longer than a key bundle may be");
        }
    }
    let text = String::from_utf8(body).context("the server's answer is not text")?;
    let bundle = KeyBundle::parse(&text).context("the server's answer is not a key bundle")?;
    if bundle.tenant() != &tenant {
        anyhow::bail!(
            "the server answered the keys of `{}`, not of `{tenant}`: nothing was written",
            bundle.tenant()
        );
    }

    let tmp = partial_path(out);
    let mut file = create_partial(&tmp, true)?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))
        .and_then(|()| {
            place_no_replace(&tmp, out).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => refuse(),
                _ => anyhow::Error::new(e).context(format!("moving to {}", out.display())),
            })
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.context("the key bundle was not written"));
    }
    sync_parent(out)
        .with_context(|| format!("flushing the directory of {} to disk", out.display()))?;

    let keys = bundle.keys().len();
    if json {
        print_json(&json!({
            "path": out,
            "tenant": tenant.as_str(),
            "exported_at": bundle.exported_at().format(&Rfc3339)?,
            "keys": keys,
        }))?;
    } else {
        outln!(
            "wrote {keys} wrapped keys of `{tenant}` to {} (no key is in it in the clear)",
            out.display()
        )?;
    }
    Ok(Outcome::Ok)
}
