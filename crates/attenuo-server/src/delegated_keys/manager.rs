//! The [`Manager`] of one tenant's delegated keys: see the [module](super).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Context;
use attenuo_audit::{AuditSink, DelegatedKeyRow, DelegatedKeys};
use attenuo_core::{Clock, Decision};
use attenuo_token::{DelegatedKey, Issuer, KeyCertificate};
use time::OffsetDateTime;

use super::schedule::{Schedule, Times};
use super::{Gate, KeyStatus};
use crate::cluster::Leadership;
use crate::config::{DelegatedKeyTimes, DELEGATED_KEY_LIFETIME_RANGE};
use crate::issuer_keys::{IssuerKeys, SharedKeys};
use crate::metrics::{DelegatedKeyStep, Metrics};
use crate::tenant::TenantStores;

/// The audit record's tool.
pub(crate) const TOOL: &str = "admin.keys.delegate";
/// The audit record's reason.
const REASON: &str = "token_key_certified";
/// The audit record's subject: the server itself. Under the reserved prefix `urn:attenuo:` and
/// not under `urn:attenuo:admin`, so it is neither a user's nor an operator's.
pub(crate) const SUBJECT: &str = "urn:attenuo:token-keys";

/// The pause after a failed try: the time for which a failed signature makes the next ones of
/// its class fail at once.
const FIRST_PAUSE: Duration = Duration::from_secs(2);
/// The longest pause.
const LAST_PAUSE: Duration = Duration::from_secs(60);
/// The shortest time between two keys made, so that a clock that keeps jumping does not make
/// one after another. In step with the clock no two come closer than several minutes.
const BETWEEN: Duration = Duration::from_secs(10);
/// For how long past its `verify_until` a certificate is kept in memory: a clock that is set
/// back by less finds it again. It verifies nothing meanwhile.
const KEPT_AFTER: i64 = 3_600;

/// What a [`Manager`] works with.
pub(crate) struct Parts {
    /// The tenant's handles on the stores. They say which tenant it is.
    pub(crate) stores: TenantStores,
    /// The tenant's keys in force, of an issuer that signs with delegated keys only.
    pub(crate) keys: SharedKeys,
    /// The lock of the tenant's keys reload.
    pub(crate) reload: Arc<tokio::sync::Mutex<()>>,
    pub(crate) leadership: Arc<Leadership>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<Metrics>,
    /// The name the certificates give this node.
    pub(crate) node: String,
    pub(crate) times: DelegatedKeyTimes,
    /// The longest lifetime of a token or an approval.
    pub(crate) longest: time::Duration,
}

/// Makes, publishes and replaces the delegated keys of one tenant.
pub(crate) struct Manager {
    parts: Parts,
    schedule: Schedule,
    state: Mutex<State>,
    /// Whether the last try to make a key, or to read the rows, failed.
    failing: AtomicBool,
    gate: Gate,
}

/// A key this node made.
#[derive(Clone)]
struct Held {
    key: Arc<DelegatedKey>,
    certificate: KeyCertificate,
}

impl Held {
    fn times(&self) -> Times {
        Times::of(&self.certificate)
    }
}

#[derive(Default)]
struct State {
    /// Whether the rows of the store were read.
    read: bool,
    /// The certificates in force, this node's own included.
    certificates: Vec<KeyCertificate>,
    signing: Option<Held>,
    /// The key that is published and does not sign yet.
    next: Option<Held>,
    /// No try before this (a time since the start), and the pause after the next failure.
    not_before: Duration,
    pause: Option<Duration>,
    /// Whether the log says that no key signs.
    said_none: bool,
}

impl State {
    /// Set the pause after a failure at `since`, twice as long as the one before, and answer it.
    fn wait_longer(&mut self, since: Duration) -> Duration {
        let pause = self.pause.unwrap_or(FIRST_PAUSE);
        self.not_before = since + pause;
        self.pause = Some((pause * 2).min(LAST_PAUSE));
        pause
    }
}

/// Why a step was not done.
#[derive(Debug, thiserror::Error)]
enum StepError {
    #[error("{1:#}")]
    Failed(DelegatedKeyStep, anyhow::Error),
    /// The server ends.
    #[error("the server is shutting down")]
    Closed,
}

impl StepError {
    fn at(step: DelegatedKeyStep) -> impl FnOnce(anyhow::Error) -> Self {
        move |e| Self::Failed(step, e)
    }
}

/// The lock of the keys reload: nobody else changes the keys in force meanwhile.
struct Reloading(#[allow(dead_code)] tokio::sync::OwnedMutexGuard<()>);

impl Manager {
    pub(crate) fn new(parts: Parts) -> Self {
        Self {
            schedule: Schedule::new(&parts.times, parts.longest),
            parts,
            state: Mutex::default(),
            failing: AtomicBool::new(false),
            gate: Gate::default(),
        }
    }

    pub(super) fn gate(&self) -> &Gate {
        &self.gate
    }

    #[cfg(test)]
    pub(super) fn reload_lock_for_tests(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.parts.reload)
    }

    fn tenant(&self) -> &str {
        self.parts.stores.leases.tenant().as_str()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> OffsetDateTime {
        self.parts.clock.now_utc()
    }

    /// Before the server serves: check the retired keys, trust the rows in force, make the first
    /// key, and sign with it. It is not published ahead, since nothing else could sign.
    ///
    /// Rows that cannot be read do not refuse the start (see the [module](super)): then there is
    /// no key.
    ///
    /// # Errors
    ///
    /// As [`check_retired_keys`](Self::check_retired_keys); the first key cannot be made: the
    /// authority does not certify it, or its record or its row cannot be written.
    pub(super) fn start(&self) -> anyhow::Result<()> {
        self.check_retired_keys()?;
        let mut state = self.lock();
        if let Err(e) = self.read_rows(&mut state) {
            self.failed(&mut state, Duration::ZERO, &e);
        } else {
            self.make(&mut state, self.now().unix_timestamp())
                .map_err(|e| anyhow::anyhow!("the first delegated token key: {e}"))?;
            state.not_before = BETWEEN;
        }
        self.show(&mut state);
        Ok(())
    }

    /// Refuse a retired key of the config, or another version of the authority's key, that was a
    /// delegated one: such a key is trusted with no end, for tokens and for the audit log, and a
    /// delegated key is for a short time and for tokens only. Every row counts, whatever its
    /// state, the withdrawn ones above all.
    ///
    /// # Errors
    ///
    /// There is such a row, or the store cannot say.
    pub(crate) fn check_retired_keys(&self) -> anyhow::Result<()> {
        let keys = self.parts.keys.snapshot();
        for kid in keys.kids().iter().skip(1) {
            let row = self
                .parts
                .stores
                .leases
                .delegated_key(kid)
                .with_context(|| {
                    format!("whether the retired key {kid} was a delegated token key")
                })?;
            if row.is_some() {
                anyhow::bail!(
                    "[issuer] previous_key_paths: the key {kid} was a delegated token key of \
                     this server. Such a key is trusted for the time of its certificate only; \
                     take its file out of the list"
                );
            }
        }
        Ok(())
    }

    /// Do what is due at this time. `since` counts from the start of the server and is not
    /// moved when the clock is set: the pauses between tries go by it.
    pub(crate) fn step(&self, since: Duration) {
        let mut state = self.lock();
        match self.step_in(&mut state, since) {
            Ok(done) => {
                if done && self.failing.fetch_and(false, Ordering::Relaxed) {
                    tracing::info!("the delegated token keys are in order again");
                }
            }
            Err(e) => self.failed(&mut state, since, &e),
        }
        self.show(&mut state);
    }

    /// [`step`](Self::step). Whether nothing is left that is due.
    fn step_in(&self, state: &mut State, since: Duration) -> Result<bool, StepError> {
        let waits = since < state.not_before;
        if !state.read {
            if waits {
                return Ok(false);
            }
            self.read_rows(state)?;
        }
        let now = self.now().unix_timestamp();
        let signing = state.signing.as_ref().map(Held::times);
        if let Some(next) = state.next.clone() {
            if Schedule::takes_over(signing, next.times(), now) {
                let reloading = self.reloading();
                self.publish(&state.certificates, Some(&next), &reloading)?;
                tracing::info!(
                    kid = %next.certificate.kid,
                    not_after = %shown(next.certificate.not_after),
                    "a new delegated key signs the tokens"
                );
                state.signing = Some(next);
                state.next = None;
            }
        }
        let signing = state.signing.as_ref().map(Held::times);
        let next = state.next.as_ref().map(Held::times);
        let Some(first_use) = self.schedule.due(signing, next, now) else {
            return Ok(true);
        };
        if waits {
            return Ok(false);
        }
        self.make(state, first_use)?;
        state.pause = None;
        state.not_before = since + BETWEEN;
        Ok(true)
    }

    /// Note a failed step: the next try is after a pause that doubles. The log says so once,
    /// until a step goes well.
    fn failed(&self, state: &mut State, since: Duration, error: &StepError) {
        let StepError::Failed(step, _) = error else {
            return;
        };
        self.parts.metrics.delegated_key_failed(*step);
        let pause_seconds = state.wait_longer(since).as_secs();
        if self.failing.fetch_or(true, Ordering::Relaxed) {
            tracing::debug!(step = step.label(), %error, pause_seconds, "it failed again");
        } else if *step == DelegatedKeyStep::Read {
            tracing::error!(
                %error,
                pause_seconds,
                "the certificates of the delegated token keys cannot be read: none of them is \
                 trusted, no key is made and no token is signed until they can (trying again)"
            );
        } else {
            tracing::warn!(
                step = step.label(),
                %error,
                pause_seconds,
                "the next delegated token key could not be made; the one in use signs until its \
                 end (trying again)"
            );
        }
    }

    /// Note a [`step`](Self::step) that panicked: it is made again after the pause of a failed
    /// one, since the authority may have been asked in it.
    pub(super) fn panicked(&self, since: Duration) {
        let pause_seconds = self.lock().wait_longer(since).as_secs();
        self.failing.store(true, Ordering::Relaxed);
        tracing::error!(
            pause_seconds,
            "the thread of the delegated token keys panicked (trying again)"
        );
    }

    /// Put what there is into the metrics, and say when no key signs, once.
    fn show(&self, state: &mut State) {
        let now = self.now();
        let keys = self.parts.keys.snapshot();
        let signing = signing_certificate(&keys, now);
        self.parts.metrics.delegated_keys(
            keys.certificates(now).len(),
            signing.map(|c| c.not_after).unwrap_or_default(),
        );
        let none = signing.is_none();
        if none && !state.said_none {
            tracing::error!(
                "no delegated key signs: every request for a token is refused with \
                 signer_unavailable until there is one"
            );
        }
        state.said_none = none;
    }

    pub(super) fn status(&self) -> KeyStatus {
        if signing_certificate(&self.parts.keys.snapshot(), self.now()).is_none() {
            KeyStatus::None
        } else if self.failing.load(Ordering::Relaxed) {
            KeyStatus::Failing
        } else {
            KeyStatus::Ok
        }
    }

    /// Read the rows in force and trust those that [`admit`] lets through.
    fn read_rows(&self, state: &mut State) -> Result<(), StepError> {
        let at = StepError::at;
        let reloading = self.reloading();
        let now = self.now();
        let rows = self
            .parts
            .stores
            .leases
            .delegated_keys_in_force(now)
            .map_err(|e| at(DelegatedKeyStep::Read)(e.into()))?;
        let keys = self.parts.keys.snapshot();
        let own = keys.issuer.key_id();
        let changed = if rows.iter().all(|r| r.certified_by == own) {
            None
        } else {
            self.changed_at(&keys.issuer, now)
        };
        let certificates = admit(&keys.issuer, self.tenant(), &rows, changed);
        self.publish(&certificates, None, &reloading)?;
        tracing::info!(
            rows = rows.len(),
            trusted = certificates.len(),
            "read the delegated token keys in force"
        );
        state.certificates = certificates;
        state.read = true;
        Ok(())
    }

    /// When the issuer key became the authority, as far as the rows can say: the earliest time
    /// of a certificate it signed, among all rows that were not withdrawn, or `now` before its
    /// first one. `None` when they cannot be read. A row that is past its time counts too: a
    /// time worked out from those in force alone would move on with them, and never bound
    /// anything.
    ///
    /// The key history of the authority will say it exactly, and takes the place of this. Until
    /// then an authority that was replaced and is used again counts from its first use, so what
    /// the one in between certified is refused a day after that.
    fn changed_at(&self, issuer: &Issuer, now: OffsetDateTime) -> Option<i64> {
        let ever = OffsetDateTime::UNIX_EPOCH;
        let rows = match self.parts.stores.leases.delegated_keys_in_force(ever) {
            Ok(rows) => rows,
            Err(error) => {
                tracing::error!(
                    %error,
                    "a row of the delegated token keys cannot be read, so it is not known since \
                     when the issuer key is in use: no certificate of a retired one is trusted"
                );
                return None;
            }
        };
        let own = issuer.key_id();
        let mut probe = issuer.without_delegated_keys();
        // They come by `not_before`: the first one that verifies is the earliest.
        let first = rows.iter().filter(|r| r.certified_by == own).find_map(|r| {
            let c = r.read_certificate().ok()?;
            let trusted = probe.trust_delegated_key(&c, self.tenant(), &[]);
            trusted.is_ok().then_some(c.not_before)
        });
        let now = now.unix_timestamp();
        Some(first.map_or(now, |first| first.min(now)))
    }

    /// Make a key that is first used at `first_use`: the steps of the [module](super)'s table.
    fn make(&self, state: &mut State, first_use: i64) -> Result<(), StepError> {
        let at = StepError::at;
        let times = self.schedule.key_used_from(first_use);
        // The authority is asked with no lock of the reload held: the key service may take
        // seconds, and a reload may be what replaces it.
        let (key, certificate) = self.certify(times).map_err(at(DelegatedKeyStep::Certify))?;
        let reloading = self.reloading();
        // From here to the end of this function, nothing more once the server ends.
        let _open = self.gate.enter().ok_or(StepError::Closed)?;
        let authority = self.parts.keys.snapshot().issuer.key_id();
        if authority != certificate.certified_by {
            return Err(at(DelegatedKeyStep::Certify)(anyhow::anyhow!(
                "the issuer key changed to {authority} while the key was certified"
            )));
        }
        self.record(&certificate)
            .map_err(at(DelegatedKeyStep::Record))?;
        self.insert(&certificate)
            .map_err(at(DelegatedKeyStep::Store))?;
        let held = Held {
            key: Arc::new(key),
            certificate: certificate.clone(),
        };
        // It has a row: every later change of keys lists it, whatever becomes of this one.
        let gone = self.now().unix_timestamp() - KEPT_AFTER;
        state.certificates.retain(|c| c.verify_until > gone);
        state.certificates.push(certificate);
        let now = self.now().unix_timestamp();
        let at_once = now >= first_use;
        let signs = if at_once {
            Some(&held)
        } else {
            state.signing.as_ref()
        };
        self.publish(&state.certificates, signs, &reloading)?;
        let c = &held.certificate;
        tracing::info!(
            kid = %c.kid,
            certified_by = %c.certified_by,
            first_use = %shown(first_use),
            not_after = %shown(c.not_after),
            verify_until = %shown(c.verify_until),
            "a new delegated token key is published"
        );
        if at_once {
            tracing::info!(kid = %c.kid, "it signs at once: no other key could");
            state.signing = Some(held);
            state.next = None;
        } else {
            let ahead = self.parts.times.publish_ahead().whole_seconds();
            if first_use - now < ahead {
                tracing::warn!(
                    kid = %c.kid,
                    seconds = first_use - now,
                    wanted = ahead,
                    "it was made late: a verifier that keeps the JWKS for longer than this may \
                     refuse its first tokens until it reads the JWKS again"
                );
            }
            state.next = Some(held);
        }
        Ok(())
    }

    /// A new key and the authority's certificate for it, which was checked
    /// ([`Issuer::certify`]).
    fn certify(&self, times: Times) -> anyhow::Result<(DelegatedKey, KeyCertificate)> {
        let key = DelegatedKey::generate()?;
        let time = |t| OffsetDateTime::from_unix_timestamp(t).context("a time out of range");
        let certificate = self.parts.keys.snapshot().issuer.certify(
            &key,
            self.tenant(),
            &self.parts.node,
            time(times.not_before)?,
            time(times.not_after)?,
            time(times.verify_until)?,
        )?;
        Ok((key, certificate))
    }

    /// The audit record of a key, written before anybody else hears of it. Its arguments are the
    /// certificate, signature included, so the digest in the record names the very certificate
    /// that the table holds and the published list shows.
    fn record(&self, certificate: &KeyCertificate) -> anyhow::Result<()> {
        let mut record = crate::routes::admin_record(
            &crate::operators::AdminIdentity::legacy(),
            TOOL,
            Decision::Allow,
            REASON,
            Vec::new(),
            serde_json::to_value(certificate)?,
            self.now(),
        );
        record.originating_subject = SUBJECT.to_owned();
        self.parts
            .metrics
            .time_audit_append(|| AuditSink::append(&*self.parts.stores.audit, record))?;
        Ok(())
    }

    fn insert(&self, certificate: &KeyCertificate) -> anyhow::Result<()> {
        let tenant = self.parts.stores.leases.tenant();
        // The only node: it has no leader epoch.
        let row = DelegatedKeyRow::new(tenant, certificate, None, self.now())?;
        if !self.parts.stores.leases.insert_delegated_key(&row)? {
            anyhow::bail!("the store holds a delegated key {} already", row.kid);
        }
        Ok(())
    }

    /// Put a new set of token keys in force: every key of `certificates`, and `signs` to sign
    /// with. The issuer is built anew from the one in force, since an issuer keeps every
    /// delegated key it was given.
    fn publish(
        &self,
        certificates: &[KeyCertificate],
        signs: Option<&Held>,
        _reloading: &Reloading,
    ) -> Result<(), StepError> {
        let at = StepError::at;
        let new = self
            .keys_with(certificates, signs)
            .map_err(at(DelegatedKeyStep::Publish))?;
        self.parts
            .leadership
            .change_memory(|c| self.parts.keys.swap(new, c))
            .map_err(|e| at(DelegatedKeyStep::Publish)(anyhow::anyhow!("{}", e.detail)))?;
        Ok(())
    }

    fn keys_with(
        &self,
        certificates: &[KeyCertificate],
        signs: Option<&Held>,
    ) -> anyhow::Result<IssuerKeys> {
        let now = self.now();
        let current = self.parts.keys.snapshot();
        let mut issuer = current.issuer.without_delegated_keys();
        let earlier = issuer.previous_public_keys();
        for certificate in certificates {
            issuer.trust_delegated_key(certificate, self.tenant(), &earlier)?;
        }
        // A key outside its times stays listed and signs nothing.
        if let Some(held) = signs.filter(|h| h.times().sign_at(now.unix_timestamp())) {
            let key = Arc::clone(&held.key);
            issuer.use_delegated_key(key, &held.certificate, self.tenant(), now)?;
        }
        let ahead = self.parts.times.publish_ahead();
        Ok(IssuerKeys::new(issuer)?
            .with_paths(current.paths().clone())
            .with_max_ttl(current.max_ttl())
            .with_certificates(certificates.to_vec(), ahead))
    }

    /// Take the lock of the keys reload. At a start nobody else holds it, so the runtime a
    /// start may run on is not blocked.
    fn reloading(&self) -> Reloading {
        let lock = Arc::clone(&self.parts.reload);
        Reloading(
            Arc::clone(&lock)
                .try_lock_owned()
                .unwrap_or_else(|_| lock.blocking_lock_owned()),
        )
    }
}

/// The certificate of the delegated key that signs at `now`, if one does.
fn signing_certificate(keys: &IssuerKeys, now: OffsetDateTime) -> Option<&KeyCertificate> {
    let kid = keys.issuer.token_key_id()?;
    keys.certificates(now)
        .into_iter()
        .find(|c| c.kid == kid && Times::of(c).sign_at(now.unix_timestamp()))
}

/// `seconds` as a date, for the log.
fn shown(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| seconds.to_string())
}

/// The certificates of `rows` that `issuer` trusts for the tokens of `tenant`. The store does not
/// check a signature, so each is checked here: it must be signed by the authority, or by a
/// retired key `issuer` still trusts, and be for this issuer and tenant.
///
/// A certificate of a retired authority must also not reach past `changed`, the time from which
/// the authority in force was used, by more than one key lifetime, the longest there may be:
/// whoever kept the old authority cannot have new keys certified by it for as long as its file
/// stays in the config. Without that time none of them is trusted.
///
/// What is left out is named in the log. Its tokens are refused, and every other key goes on.
fn admit(
    issuer: &Issuer,
    tenant: &str,
    rows: &[DelegatedKeyRow],
    changed: Option<i64>,
) -> Vec<KeyCertificate> {
    let own = issuer.key_id();
    let earlier = issuer.previous_public_keys();
    let retired: Vec<String> = earlier.iter().map(|k| Issuer::public_key_id(*k)).collect();
    let mut probe = issuer.without_delegated_keys();
    let latest = changed.map(|t| t + longest_key_lifetime());
    let mut admitted = Vec::new();
    for row in rows {
        if row.certified_by != own {
            if !retired.contains(&row.certified_by) {
                tracing::warn!(
                    kid = %row.kid,
                    certified_by = %row.certified_by,
                    "a delegated token key is not trusted: the issuer key that certified it is \
                     not among the keys of [issuer]"
                );
                continue;
            }
            if latest.is_none_or(|latest| row.not_after > latest) {
                tracing::error!(
                    kid = %row.kid,
                    certified_by = %row.certified_by,
                    not_after = %shown(row.not_after),
                    "a delegated token key is not trusted: a retired issuer key certified it \
                     for a time too long after the issuer key was changed"
                );
                continue;
            }
        }
        admitted.extend(checked(&mut probe, row, tenant, &earlier));
    }
    admitted
}

/// The certificate of `row`, once `probe` trusts it.
fn checked(
    probe: &mut Issuer,
    row: &DelegatedKeyRow,
    tenant: &str,
    earlier: &[[u8; 32]],
) -> Option<KeyCertificate> {
    let trusted = row.read_certificate().map_err(anyhow::Error::from);
    let trusted = trusted.and_then(|c| {
        probe.trust_delegated_key(&c, tenant, earlier)?;
        Ok(c)
    });
    trusted
        .inspect_err(|error| {
            tracing::error!(
                kid = %row.kid,
                certified_by = %row.certified_by,
                error = %format!("{error:#}"),
                "a row of the delegated token keys is not trusted, and neither is what its key \
                 signed"
            );
        })
        .ok()
}

fn longest_key_lifetime() -> i64 {
    i64::try_from(DELEGATED_KEY_LIFETIME_RANGE.1).unwrap_or(i64::MAX)
}
