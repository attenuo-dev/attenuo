//! What each chain still owes the checkpoint sink, read from the log and queued by a job of its
//! own: a chain's newest checkpoint and the anchors of its prunes that no delivery is known of
//! ([`attenuo_audit::AuditChainsIn::chains_owed`]).
//!
//! **Why.** A checkpoint is queued in memory when it is signed. One that was not delivered when
//! its node stopped, lost the lead or stopped serving its tenant is in no queue any more, and
//! an idle chain signs no later one that would cover it. The sink then holds less of the chain
//! than the log signed, so the rollback check, which compares the log with the sink, would not
//! see the loss of the entries in between.
//!
//! **When.** At once when the node starts to serve (a start, or a takeover) and every
//! [`EVERY`] after that, in the term served, behind the fence. So a read that failed, a
//! checkpoint signed inside a takeover and a tenant that is served again need no path of their
//! own.
//!
//! **Which chains.** The default chain; with tenancy on, the platform chain and the chain of
//! every tenant served with keys now. They are taken a page at a time in that order, tenants by
//! name, and the next page waits until the queues have settled what the last one put in them,
//! at most [`SETTLE`]: after an outage of the sink the chains do not all start to send at once,
//! and a receiver that refuses one chain does not hold up the others for long.
//!
//! **What is sent once.** Nothing that the chain's queue holds in this term. An item that was
//! delivered in this term, whose record could not be written, is recorded again and not sent
//! again. SQLite keeps no record of the checkpoints delivered, so there a start sends each
//! chain's newest once more; a second copy of one is harmless (`attenuo_audit::cross_check`).

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{BackgroundJob, ShippedAnchor, ShippedCheckpoint};
use attenuo_core::TenantId;

use super::{CheckpointSink, Mark, Put, QueueItem as _, Shipped, Term};
use crate::cluster::{Job, JobTimer, Scope};
use crate::state::AppState;

/// How often the chains are looked at in a term.
const EVERY: Duration = Duration::from_secs(60);

/// How long the next page waits, at most, for the items of the last one to be delivered.
const SETTLE: Duration = Duration::from_secs(10);

/// How often that wait looks at the queues.
const SETTLE_POLL: Duration = Duration::from_millis(50);

/// Tenants' chains of one page.
const PAGE: usize = 256;

/// Tenants that one log line names, at most.
const NAMED_MAX: usize = 8;

/// How the job is paced: tests make it shorter.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    pub(crate) every: Duration,
    pub(crate) settle: Duration,
    pub(crate) page: usize,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            every: EVERY,
            settle: SETTLE,
            page: PAGE,
        }
    }
}

/// An item this job queued: its chain (`None`: the default chain) and what it ships.
type Queued = (Option<String>, Mark);

/// Run the job until `stop` resolves (see the module docs). `stop` is looked at between the
/// pages and while one settles, never while the store is read.
pub(crate) async fn owed_ticks(
    state: Arc<AppState>,
    pace: Pace,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut timer = JobTimer::new(pace.every, &state.leadership);
    // A node that serves already, as the only node of a store does, waits for no tick.
    state.leadership.ensure_ready().await;
    let mut now = state.leadership.serving();
    loop {
        let term = match now.take() {
            Some(term) => term,
            None => tokio::select! {
                () = &mut stop => return,
                scope = timer.next(&state.leadership) => match scope {
                    Some(Scope::Term { term, epoch }) => (term, epoch),
                    _ => continue,
                },
            },
        };
        state.leadership.counters().job_ran(Job::SinkOwed);
        for page in pages(&state, pace.page) {
            if state.leadership.serving() != Some(term) {
                break;
            }
            let queued = queue_page(&state, page, term).await;
            tokio::select! {
                () = &mut stop => return,
                () = settled(&state, &queued, term) => {}
                () = tokio::time::sleep(pace.settle) => {}
            }
        }
    }
}

/// The chains to look at now, a page at a time: the default chain and the platform chain, then
/// the tenants' by name.
fn pages(state: &AppState, size: usize) -> Vec<Vec<TenantId>> {
    let mut first = vec![TenantId::default_tenant()];
    if state.tenancy().is_none() {
        return vec![first];
    }
    first.push(TenantId::platform());
    let others = state.tenants().others();
    let tenants: Vec<TenantId> = others
        .entries
        .keys()
        .filter(|n| crate::tenancy::workers::runs(state, &others, n))
        .filter_map(|n| TenantId::parse(n).ok())
        .collect();
    std::iter::once(first)
        .chain(tenants.chunks(size.max(1)).map(<[_]>::to_vec))
        .collect()
}

/// Read what the chains of `page` owe in `term`, and queue it. A chain whose read failed is
/// read again at the next run.
async fn queue_page(state: &Arc<AppState>, page: Vec<TenantId>, term: Term) -> Vec<Queued> {
    let scope = Some(Scope::Term {
        term: term.0,
        epoch: term.1,
    });
    let work =
        state.blocking(move |s| BackgroundJob::Delivery.run(|| read_and_queue(s, &page, term)));
    crate::cluster::scoped(scope, work).await
}

fn read_and_queue(state: &AppState, page: &[TenantId], term: Term) -> Vec<Queued> {
    let Some(sink) = &state.checkpoint_sink else {
        return Vec::new();
    };
    let keys = state.tenants().default_tenant().keys();
    let read = state
        .unscoped_audit()
        .chains_owed(page, &keys.checkpoint_keys);
    let chains = match read {
        Ok(chains) => chains,
        Err(e) => {
            // One term's fence refuses the read once another node leads.
            if state.leadership.serving() == Some(term) {
                tracing::error!(
                    error = %e,
                    chains = page.len(),
                    "[audit.sink] what the log holds for the sink could not be read: tried again \
                     within a minute"
                );
            }
            return Vec::new();
        }
    };
    let mut queued = Vec::new();
    let mut failed = Vec::new();
    for (tenant, owed) in page.iter().zip(chains) {
        match owed {
            Ok(owed) => queue_chain(sink, owed, term, &mut queued),
            Err(e) => failed.push((tenant, e)),
        }
    }
    if let Some((_, first)) = failed.first() {
        let named: Vec<&str> = failed
            .iter()
            .take(NAMED_MAX)
            .map(|(t, _)| t.as_str())
            .collect();
        tracing::error!(
            error = %first,
            chains = ?named,
            more_chains = failed.len() - named.len(),
            "[audit.sink] what these chains hold for the sink could not be read (the error is \
             the first one's): tried again within a minute"
        );
    }
    if !queued.is_empty() {
        tracing::info!(
            items = queued.len(),
            "[audit.sink] queued what the log holds and no delivery is known of"
        );
    }
    queued
}

/// Queue what one chain owes: its anchors, oldest first, then its newest checkpoint.
fn queue_chain(
    sink: &CheckpointSink,
    owed: attenuo_audit::ChainOwed,
    term: Term,
    queued: &mut Vec<Queued>,
) {
    let handle = sink.handle();
    let url = sink.public_url();
    let anchors = owed
        .anchors
        .iter()
        .map(|a| Shipped::Anchor(ShippedAnchor::new(&a.anchor, url.clone())));
    let checkpoint = owed
        .checkpoint
        .iter()
        .map(|cp| Shipped::Checkpoint(ShippedCheckpoint::new(cp, url.clone())));
    for item in anchors.chain(checkpoint) {
        let of = (item.tenant().map(str::to_owned), item.mark());
        if handle.push_owed(item, term) == Put::Queued {
            if let (tenant, Some(mark)) = of {
                queued.push((tenant, mark));
            }
        }
    }
}

/// Resolves when none of `queued` waits any more: each was delivered, or its term or its lane
/// is gone.
async fn settled(state: &AppState, queued: &[Queued], term: Term) {
    let Some(sink) = &state.checkpoint_sink else {
        return;
    };
    let handle = sink.handle();
    while state.leadership.serving() == Some(term)
        && queued
            .iter()
            .any(|(tenant, mark)| handle.holds(tenant.as_deref(), mark, term))
    {
        tokio::time::sleep(SETTLE_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{Config, TenancySection};

    /// Tenancy on over a SQLite store in `root`, with the tenants `alpha` and `off` (not
    /// enabled), and a file sink.
    fn config(root: &std::path::Path) -> Config {
        for d in ["tenants/alpha", "tenants/off", "keys", "store"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let tenant = |name: &str, more: &str| {
            std::fs::write(
                root.join("tenants")
                    .join(name)
                    .join(crate::tenancy::spec::TENANT_FILE),
                format!("display_name = \"{name}\"\n{more}"),
            )
            .unwrap();
        };
        tenant("alpha", "");
        tenant("off", "enabled = false\n");
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\n[audit]\ncheckpoint_every = 1000\n",
            root.join("issuer.pem").display().to_string()
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(root.join("tenants")),
            keys_directory: Some(root.join("keys")),
            egress_allow: vec!["10.0.0.0/8".into()],
            ..TenancySection::default()
        });
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(
            &mut config,
            &root.join("store"),
        );
        config
    }

    /// A start whose sink is the file `lines`.
    fn start(config: &Config, lines: &std::path::Path) -> Arc<AppState> {
        let mut config = config.clone();
        let sink = format!(
            "kind = \"file\"\npath = {:?}\n",
            lines.display().to_string()
        );
        config.audit.sink = Some(toml::from_str(&sink).unwrap());
        Arc::new(AppState::from_config_accepting_tenancy_for_tests(&config).unwrap())
    }

    /// How often each checkpoint is in the file `lines`, or in the one of its name that a
    /// tenant's chain has, by its chain ("" for the default one) and seq.
    fn shipped(lines: &std::path::Path) -> BTreeMap<(String, u64), usize> {
        let (dir, name) = (lines.parent().unwrap(), lines.file_name().unwrap());
        let mut out = BTreeMap::new();
        for of in ["", "alpha", "off", "platform"] {
            let text = std::fs::read_to_string(dir.join(of).join(name)).unwrap_or_default();
            for l in text.lines() {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let c = &v["checkpoint"];
                assert_eq!(c["tenant"].as_str().unwrap_or_default(), of);
                let seq = c["seq"].as_u64().unwrap();
                *out.entry((of.to_owned(), seq)).or_default() += 1;
            }
        }
        out
    }

    /// A start on SQLite, which keeps no record of the checkpoints delivered, ships the newest
    /// checkpoint of each chain once: the default chain's, the platform chain's and those of
    /// the tenants served, though nothing new is signed. The runs after it send nothing more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_ships_the_newest_checkpoint_of_each_chain_again() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let config = config(&root);
        let alpha = TenantId::parse("alpha").unwrap();
        let platform = TenantId::platform();

        let state = start(&config, &root.join("first.jsonl"));
        let log = state.unscoped_audit();
        let record = || {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                "admin.policies.reload",
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                serde_json::json!({}),
                state.now(),
            )
        };
        let opts = attenuo_audit::ChainOptions {
            slack: false,
            synced: false,
        };
        for _ in 0..2 {
            log.append(record()).unwrap();
            log.checkpoint_signed(state.now()).unwrap();
            log.chain_append(&alpha, record(), opts).unwrap();
            log.chain_checkpoint_signed(&alpha, state.now()).unwrap();
        }
        drop(state);

        let lines = root.join("second.jsonl");
        let state = start(&config, &lines);
        let log = state.unscoped_audit();
        let newest = [
            (
                String::new(),
                log.checkpoints_before(u64::MAX, 1).unwrap()[0].seq,
            ),
            ("alpha".to_owned(), 2),
            (
                "platform".to_owned(),
                log.chain_checkpoints_before(&platform, u64::MAX, 1)
                    .unwrap()[0]
                    .seq,
            ),
        ];
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let pace = Pace {
            every: Duration::from_millis(50),
            ..Pace::default()
        };
        let job = tokio::spawn(owed_ticks(state.clone(), pace, async move {
            let _ = stopped.await;
        }));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let runs = || state.leadership.counters().job_runs(Job::SinkOwed);
        while !newest.iter().all(|n| shipped(&lines).contains_key(n)) || runs() < 4 {
            let now = tokio::time::Instant::now();
            assert!(now < deadline, "{newest:?}: {:?}", shipped(&lines));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop.send(()).unwrap();
        job.await.unwrap();
        let of = shipped(&lines);
        for n in &newest {
            assert_eq!(of.get(n), Some(&1), "{n:?}: {of:?}");
        }
        assert!(!of.contains_key(&("alpha".to_owned(), 1)), "{of:?}");
    }
}
