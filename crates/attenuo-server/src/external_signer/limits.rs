//! The checks of a signer's config section that every key service shares: the `kid`s that may
//! be trusted, the longest wait for one signature, and the rate limit. `at` is the section, for
//! the messages.

use std::time::Duration;

use super::core::{max_wait, BACKOFF_MAX_MS, MAX_WAIT_MS};
use super::limiter::MIN_RATE;

/// Most `max_attempts`.
const MAX_ATTEMPTS: u32 = 5;
/// Most kids in one list of the issuer's keys.
pub(crate) const MAX_KIDS: usize = 64;
/// Most kids in one list for the keys of every tenant.
pub(crate) const MAX_KIDS_OF_TENANTS: usize = 4096;

/// [`check_kids`] of the `expected_kids` of the section `at`.
pub(super) fn check_expected_kids(at: &str, kids: &[String]) -> anyhow::Result<()> {
    check_kids(&format!("{at} expected_kids"), kids, MAX_KIDS)
}

/// Whether each of `kids`, the setting `list`, is a `kid`, none is there twice, and there are at
/// most `max`. An empty list passes: the refusal of an empty `expected_kids` needs the key's own
/// `kid`, which is read later.
pub(crate) fn check_kids(list: &str, kids: &[String], max: usize) -> anyhow::Result<()> {
    if kids.len() > max {
        anyhow::bail!("{list} lists more than {max} kids");
    }
    for (i, kid) in kids.iter().enumerate() {
        let kid_ok = kid.len() == 22
            && kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !kid_ok {
            anyhow::bail!(
                "{list}[{i}] is not a kid: 22 characters of base64url, as the JWKS and the \
                 startup log show it"
            );
        }
        if kids[..i].contains(kid) {
            anyhow::bail!("{list} lists `{kid}` twice");
        }
    }
    Ok(())
}

/// Whether one signature waits at most [`MAX_WAIT_MS`] in all, and is asked for at all.
pub(super) fn check_wait(at: &str, timeout_ms: u64, max_attempts: u32) -> anyhow::Result<()> {
    if timeout_ms == 0 {
        anyhow::bail!("{at} timeout_ms must be at least 1");
    }
    if max_attempts == 0 || max_attempts > MAX_ATTEMPTS {
        anyhow::bail!("{at} max_attempts must be 1 to {MAX_ATTEMPTS}");
    }
    let wait = max_wait(timeout_ms, max_attempts);
    if wait > Duration::from_millis(MAX_WAIT_MS) {
        anyhow::bail!(
            "{at}: one signature could wait {} ms (timeout_ms {timeout_ms} x max_attempts \
             {max_attempts}, plus up to {BACKOFF_MAX_MS} ms between attempts), more than \
             {MAX_WAIT_MS} ms. An audit checkpoint is signed while the audit writer holds the \
             database's write lock, and other writers (a lease revocation) wait for it up to \
             the 5 s SQLite busy timeout; lower timeout_ms or max_attempts",
            wait.as_millis(),
        );
    }
    Ok(())
}

/// Whether a `max_signatures_per_second` that is set is high enough to start with. `or_else`
/// ends the sentence for a section that can do without it.
pub(super) fn check_rate(at: &str, rate: Option<u32>, or_else: &str) -> anyhow::Result<()> {
    if let Some(rate) = rate.filter(|r| *r < MIN_RATE) {
        anyhow::bail!(
            "{at} max_signatures_per_second is {rate}; it must be at least {MIN_RATE}{or_else}. \
             Two a second are kept for the audit log, and a start alone signs three messages at \
             once"
        );
    }
    Ok(())
}
