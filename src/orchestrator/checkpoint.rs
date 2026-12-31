//! Periodic rootfs checkpoints.
//!
//! One loop per node looks at every running sandbox. When a sandbox's
//! writable rootfs upper is large enough, or has been growing long enough,
//! the loop seals it into a new local lower while the guest keeps running,
//! then uploads the sealed layer to the snapshot repository and records it in
//! the sandbox's checkpoint document.
//!
//! The seal holds only the sandbox's runtime lock, so a pause, capture, or
//! fork waits for it instead of failing. Uploads run outside the lock, at
//! most `max_concurrent_uploads` at a time, and a sandbox is sealed only when
//! an upload slot is free, so sealed-but-unuploaded layers cannot pile up.
//! The sealed layer stays on local disk as a lower of the live runtime.
//!
//! A local ledger lists the sandboxes this node may have written a record
//! for. A sandbox enters it before its first record write and leaves it once
//! the record is deleted, so a restart (which may change the node id) still
//! deletes the records of sandboxes that went away while the node was down.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use crate::cfg::{CheckpointConfig, ConfigManager};
use crate::local_store::{LocalKvStore, LocalStoreDurability};
use crate::repository::{Repository, RepositoryError};
use crate::sandbox::{RootfsCheckpoint, RootfsUpperUsage, SandboxBackendFactory};
use crate::snapshot::checkpoint_upload::{upload_checkpoint_layer, StoredCheckpointLayer};
use crate::snapshot::checkpoints::{
    delete_sandbox_checkpoints, record_checkpoint_layer, CheckpointLayer,
};
use crate::types::SandboxId;

use super::super::persistence::SandboxPersister;
use super::super::store::MetadataStore;
use super::super::types::SandboxState;
use super::Orchestrator;

const MIB: u64 = 1024 * 1024;
const RETRY_BASE: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(600);
/// One runtime-owned lower slot for this checkpoint and one for the next
/// pause or capture, so that capture does not have to compact.
const MIN_LOWER_HEADROOM: usize = 2;
/// Under `$AENV_HOME`, which outlives the process and the node id.
const LEDGER_DIR: &str = "checkpoint-records";

pub(super) struct CheckpointScheduler {
    config: CheckpointConfig,
    repository: Arc<dyn Repository>,
    node_id: String,
    ledger: LocalKvStore,
    uploads: Arc<Semaphore>,
    entries: HashMap<SandboxId, CheckpointEntry>,
}

impl CheckpointScheduler {
    pub(super) fn new(
        config: CheckpointConfig,
        repository: Arc<dyn Repository>,
        node_id: String,
        ledger: LocalKvStore,
    ) -> Self {
        let uploads = Arc::new(Semaphore::new(config.max_concurrent_uploads));
        Self {
            config,
            repository,
            node_id,
            ledger,
            uploads,
            entries: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct CheckpointEntry {
    /// This sandbox may have a checkpoint document and a ledger entry to
    /// delete with it: set before its first upload starts.
    has_record: bool,
    /// The backend cannot checkpoint this sandbox's rootfs.
    unsupported: bool,
    /// Upper allocation right after the last checkpoint.
    baseline_bytes: u64,
    /// When the upper was first seen growing past `baseline_bytes`.
    dirty_since: Option<Instant>,
    upload: Option<JoinHandle<UploadResult>>,
    /// A sealed checkpoint whose upload failed, awaiting retry.
    pending: Option<PendingUpload>,
    failures: u32,
    retry_at: Option<Instant>,
}

impl CheckpointEntry {
    fn fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Some(now + retry_delay(self.failures));
    }
}

struct PendingUpload {
    /// Names the stored layer, so a retry replaces an earlier attempt.
    checkpoint_id: uuid::Uuid,
    checkpoint: RootfsCheckpoint,
    created_at_unix: u64,
    /// Set once the layer is stored, so a retry only rewrites the record.
    stored: Option<StoredCheckpointLayer>,
}

struct UploadResult {
    pending: PendingUpload,
    outcome: std::result::Result<(), UploadFailure>,
}

struct UploadFailure {
    stage: &'static str,
    error: RepositoryError,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Wait,
    Checkpoint,
    Skip(&'static str),
}

fn decide(
    config: &CheckpointConfig,
    usage: RootfsUpperUsage,
    dirty_since: Option<Instant>,
    now: Instant,
) -> Decision {
    let by_size = usage.allocated_bytes >= config.size_threshold_mb.saturating_mul(MIB);
    let by_age = dirty_since.is_some_and(|since| {
        now.saturating_duration_since(since) >= Duration::from_secs(config.max_age_secs)
    }) && usage.allocated_bytes >= config.min_size_mb.saturating_mul(MIB);
    if !by_size && !by_age {
        return Decision::Wait;
    }
    if usage.runtime_lower_headroom < MIN_LOWER_HEADROOM {
        return Decision::Skip("budget");
    }
    Decision::Checkpoint
}

fn retry_delay(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(16);
    RETRY_BASE.saturating_mul(1 << exponent).min(RETRY_MAX)
}

fn expires_soon(expires_at: Option<SystemTime>, now: SystemTime, window: Duration) -> bool {
    expires_at.is_some_and(|expires_at| {
        !matches!(expires_at.duration_since(now), Ok(remaining) if remaining >= window)
    })
}

fn skipped(reason: &'static str) {
    metrics::counter!("agentenv_rootfs_checkpoint_skipped_total", "reason" => reason).increment(1);
}

fn finished(result: &'static str) {
    metrics::counter!("agentenv_rootfs_checkpoint_total", "result" => result).increment(1);
}

impl<S, F, P> Orchestrator<S, F, P>
where
    S: MetadataStore + 'static,
    F: SandboxBackendFactory,
    P: SandboxPersister + 'static,
{
    /// Starts the rootfs checkpoint loop when `[checkpoint]` is enabled.
    pub async fn start_checkpoint_task(
        self: &Arc<Self>,
        repository: Arc<dyn Repository>,
        node_id: String,
    ) {
        let global = ConfigManager::global_config();
        let config = global.checkpoint.clone();
        if !config.enabled {
            return;
        }
        let ledger_path = global.home_path.join(LEDGER_DIR);
        let ledger = match LocalKvStore::open(ledger_path.clone(), LocalStoreDurability::Sync).await
        {
            Ok(ledger) => ledger,
            Err(error) => {
                // Without the ledger, deleted sandboxes could leave records behind.
                warn!(path = %ledger_path.display(), error = %format_args!("{error:#}"), "rootfs checkpoints disabled: failed to open checkpoint record ledger");
                return;
            }
        };
        let interval = Duration::from_secs(config.scan_interval_secs);
        info!(
            ?interval,
            size_threshold_mb = config.size_threshold_mb,
            max_age_secs = config.max_age_secs,
            max_concurrent_uploads = config.max_concurrent_uploads,
            "rootfs checkpoint task started"
        );
        let mut scheduler = CheckpointScheduler::new(config, repository, node_id, ledger);
        self.reconcile_checkpoint_records(&mut scheduler).await;

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let this = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            debug!("rootfs checkpoint task stopping because orchestrator is shutting down");
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let Some(this) = this.upgrade() else {
                            debug!("rootfs checkpoint task stopping because orchestrator was dropped");
                            break;
                        };
                        this.run_checkpoint_scan(&mut scheduler).await;
                    }
                }
            }
        });
    }

    /// Deletes the records of ledger sandboxes that no longer exist, and
    /// tracks the rest so their records are deleted with them.
    pub(super) async fn reconcile_checkpoint_records(&self, scheduler: &mut CheckpointScheduler) {
        let keys = match scheduler.ledger.entries().await {
            Ok(entries) => entries.into_iter().map(|(key, _)| key),
            Err(error) => {
                warn!(error = %format_args!("{error:#}"), "failed to read checkpoint record ledger at startup");
                return;
            }
        };
        for key in keys {
            let Some(sandbox_id) = std::str::from_utf8(&key)
                .ok()
                .and_then(|key| SandboxId::parse_str(key).ok())
            else {
                warn!(key = %String::from_utf8_lossy(&key), "dropping malformed checkpoint record ledger key");
                let _ = scheduler.ledger.delete(key).await;
                continue;
            };
            match self.store.get(&sandbox_id).await {
                Ok(Some(_)) => {
                    scheduler.entries.entry(sandbox_id).or_default().has_record = true;
                }
                Ok(None) => {
                    forget_record(&*scheduler.repository, &scheduler.ledger, sandbox_id).await;
                }
                Err(error) => {
                    warn!(%sandbox_id, %error, "failed to look up sandbox for rootfs checkpoint record");
                }
            }
        }
    }

    /// One pass of the checkpoint loop.
    pub(super) async fn run_checkpoint_scan(self: &Arc<Self>, scheduler: &mut CheckpointScheduler) {
        let CheckpointScheduler {
            config,
            repository,
            node_id,
            ledger,
            uploads,
            entries,
        } = scheduler;
        let now = Instant::now();

        // Collect finished uploads.
        for (sandbox_id, entry) in entries.iter_mut() {
            if !entry.upload.as_ref().is_some_and(JoinHandle::is_finished) {
                continue;
            }
            let upload = entry.upload.take().expect("checked upload");
            match upload.await {
                Ok(UploadResult {
                    outcome: Ok(()), ..
                }) => {
                    entry.has_record = true;
                    finished("success");
                }
                Ok(UploadResult {
                    pending,
                    outcome: Err(failure),
                }) => {
                    warn!(%sandbox_id, stage = failure.stage, error = %failure.error, "rootfs checkpoint upload failed; will retry");
                    finished(failure.stage);
                    entry.pending = Some(pending);
                    entry.fail(now);
                }
                Err(error) => {
                    warn!(%sandbox_id, %error, "rootfs checkpoint upload task failed");
                    finished("upload_failed");
                    entry.fail(now);
                }
            }
        }

        let handles = self
            .sandboxes
            .read()
            .await
            .iter()
            .map(|(sandbox_id, handle)| (*sandbox_id, Arc::clone(handle)))
            .collect::<Vec<_>>();
        let template_builds = self.template_build_ids.read().await.clone();
        let sandboxes = match self.store.list().await {
            Ok(sandboxes) => sandboxes
                .into_iter()
                .map(|metadata| (metadata.id, metadata))
                .collect::<HashMap<_, _>>(),
            Err(error) => {
                warn!(%error, "rootfs checkpoint scan failed to list sandboxes");
                return;
            }
        };

        // Forget deleted sandboxes once nothing is uploading for them.
        let gone = entries
            .iter()
            .filter(|(sandbox_id, entry)| {
                !sandboxes.contains_key(sandbox_id) && entry.upload.is_none()
            })
            .map(|(sandbox_id, _)| *sandbox_id)
            .collect::<Vec<_>>();
        for sandbox_id in gone {
            let has_record = entries
                .get(&sandbox_id)
                .is_some_and(|entry| entry.has_record);
            if has_record && !forget_record(&**repository, ledger, sandbox_id).await {
                if let Some(entry) = entries.get_mut(&sandbox_id) {
                    entry.pending = None;
                }
                continue;
            }
            entries.remove(&sandbox_id);
        }

        // Retry failed uploads; they never reseal.
        for (sandbox_id, entry) in entries.iter_mut() {
            if entry.upload.is_some()
                || entry.pending.is_none()
                || entry.retry_at.is_some_and(|retry_at| retry_at > now)
            {
                continue;
            }
            let Ok(permit) = Arc::clone(uploads).try_acquire_owned() else {
                break;
            };
            let pending = entry.pending.take().expect("checked pending");
            entry.upload = Some(spawn_upload(
                Arc::clone(repository),
                ledger.clone(),
                node_id.clone(),
                *sandbox_id,
                pending,
                permit,
            ));
        }

        let system_now = SystemTime::now();
        let ttl_window = Duration::from_secs(config.skip_if_ttl_remaining_secs);
        for (sandbox_id, handle) in handles {
            let Some(metadata) = sandboxes.get(&sandbox_id) else {
                continue;
            };
            if metadata.state != SandboxState::Running
                || metadata.template_builder
                || template_builds.contains(&sandbox_id)
            {
                continue;
            }
            let entry = entries.entry(sandbox_id).or_default();
            if entry.unsupported {
                continue;
            }
            if entry.upload.is_some() || entry.pending.is_some() {
                skipped("previous_pending");
                continue;
            }
            if entry.retry_at.is_some_and(|retry_at| retry_at > now) {
                skipped("backoff");
                continue;
            }
            if expires_soon(metadata.expires_at, system_now, ttl_window) {
                skipped("ttl");
                continue;
            }
            let Ok(mut backend) = handle.try_lock() else {
                skipped("busy");
                continue;
            };
            // Lifecycle operations change state before taking the lock.
            if !matches!(
                self.store.get(&sandbox_id).await,
                Ok(Some(ref current)) if current.state == SandboxState::Running
            ) {
                skipped("not_running");
                continue;
            }
            let usage = match backend.rootfs_upper_usage() {
                None => {
                    entry.unsupported = true;
                    skipped("unsupported");
                    continue;
                }
                Some(Err(error)) => {
                    debug!(%sandbox_id, %error, "failed to probe rootfs upper usage");
                    skipped("probe_error");
                    continue;
                }
                Some(Ok(usage)) => usage,
            };
            if usage.allocated_bytes > entry.baseline_bytes && entry.dirty_since.is_none() {
                entry.dirty_since = Some(now);
            }
            match decide(config, usage, entry.dirty_since, now) {
                Decision::Wait => continue,
                Decision::Skip(reason) => {
                    skipped(reason);
                    continue;
                }
                Decision::Checkpoint => {}
            }
            let Ok(permit) = Arc::clone(uploads).try_acquire_owned() else {
                skipped("upload_slots");
                continue;
            };

            let started = Instant::now();
            let sealed = backend.checkpoint_rootfs().await;
            let seal_duration = started.elapsed();
            metrics::histogram!("agentenv_rootfs_checkpoint_seal_duration_seconds")
                .record(seal_duration.as_secs_f64());
            match sealed {
                Ok(Some(checkpoint)) => {
                    entry.baseline_bytes = backend
                        .rootfs_upper_usage()
                        .and_then(|usage| usage.ok())
                        .map_or(0, |usage| usage.allocated_bytes);
                    drop(backend);
                    entry.dirty_since = None;
                    entry.failures = 0;
                    entry.retry_at = None;
                    metrics::counter!("agentenv_rootfs_checkpoint_bytes_total", "kind" => "raw")
                        .increment(usage.allocated_bytes);
                    info!(
                        %sandbox_id,
                        allocated_bytes = usage.allocated_bytes,
                        seal_ms = seal_duration.as_millis() as u64,
                        "sealed rootfs checkpoint"
                    );
                    let pending = PendingUpload {
                        checkpoint_id: uuid::Uuid::now_v7(),
                        checkpoint,
                        created_at_unix: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_or(0, |elapsed| elapsed.as_secs()),
                        stored: None,
                    };
                    entry.has_record = true;
                    entry.upload = Some(spawn_upload(
                        Arc::clone(repository),
                        ledger.clone(),
                        node_id.clone(),
                        sandbox_id,
                        pending,
                        permit,
                    ));
                }
                Ok(None) => {
                    entry.unsupported = true;
                    skipped("unsupported");
                }
                Err(error) if error.is_terminal() => {
                    drop(backend);
                    finished("seal_terminal");
                    warn!(%sandbox_id, %error, "rootfs checkpoint failed terminally; deleting sandbox");
                    if let Err(error) = self.delete_sandbox(sandbox_id).await {
                        warn!(%sandbox_id, %error, "failed to delete sandbox after terminal rootfs checkpoint failure");
                    }
                }
                Err(error) => {
                    drop(backend);
                    finished("seal_failed");
                    warn!(%sandbox_id, %error, "rootfs checkpoint seal failed; will retry");
                    entry.fail(now);
                }
            }
        }

        metrics::gauge!("agentenv_rootfs_checkpoint_pending").set(
            entries
                .values()
                .filter(|entry| entry.upload.is_some() || entry.pending.is_some())
                .count() as f64,
        );
    }
}

/// Deletes the sandbox's record, then its ledger entry. Returns false when
/// the record is still there, to retry on a later scan.
async fn forget_record(
    repository: &dyn Repository,
    ledger: &LocalKvStore,
    sandbox_id: SandboxId,
) -> bool {
    if let Err(error) = delete_sandbox_checkpoints(repository, sandbox_id).await {
        warn!(%sandbox_id, %error, "failed to delete rootfs checkpoint record; will retry");
        return false;
    }
    // A leftover entry only repeats this (idempotent) delete at the next startup.
    if let Err(error) = ledger.delete(ledger_key(sandbox_id)).await {
        warn!(%sandbox_id, error = %format_args!("{error:#}"), "failed to remove checkpoint record ledger entry");
    }
    true
}

fn ledger_key(sandbox_id: SandboxId) -> Vec<u8> {
    sandbox_id.to_string().into_bytes()
}

fn spawn_upload(
    repository: Arc<dyn Repository>,
    ledger: LocalKvStore,
    node_id: String,
    sandbox_id: SandboxId,
    mut pending: PendingUpload,
    permit: OwnedSemaphorePermit,
) -> JoinHandle<UploadResult> {
    tokio::spawn(async move {
        let _permit = permit;
        let started = Instant::now();
        let outcome =
            upload_checkpoint(&repository, &ledger, &node_id, sandbox_id, &mut pending).await;
        metrics::histogram!("agentenv_rootfs_checkpoint_upload_duration_seconds")
            .record(started.elapsed().as_secs_f64());
        if let (Ok(()), Some(stored)) = (&outcome, &pending.stored) {
            info!(
                %sandbox_id,
                checkpoint_id = %pending.checkpoint_id,
                key = %stored.key,
                source_bytes = stored.source_size,
                stored_bytes = stored.size,
                produce_ms = stored.produce_ms,
                upload_ms = started.elapsed().as_millis() as u64,
                "uploaded rootfs checkpoint"
            );
        }
        UploadResult { pending, outcome }
    })
}

async fn upload_checkpoint(
    repository: &Arc<dyn Repository>,
    ledger: &LocalKvStore,
    node_id: &str,
    sandbox_id: SandboxId,
    pending: &mut PendingUpload,
) -> std::result::Result<(), UploadFailure> {
    // Before any layer or record exists, so no crash can leave either unlisted.
    ledger
        .put(ledger_key(sandbox_id), Vec::new())
        .await
        .map_err(|error| UploadFailure {
            stage: "upload_failed",
            error: RepositoryError::backend("list sandbox in checkpoint record ledger", error),
        })?;
    let layer = match pending.stored.clone() {
        Some(layer) => layer,
        None => {
            let layer = upload_checkpoint_layer(
                Arc::clone(repository),
                sandbox_id,
                pending.checkpoint_id,
                pending.checkpoint.upload_path(),
            )
            .await
            .map_err(|error| UploadFailure {
                stage: "upload_failed",
                error,
            })?;
            metrics::counter!("agentenv_rootfs_checkpoint_bytes_total", "kind" => "uploaded")
                .increment(layer.size);
            pending.stored = Some(layer.clone());
            layer
        }
    };
    let descriptor = pending.checkpoint.descriptor();
    record_checkpoint_layer(
        repository.as_ref(),
        sandbox_id,
        node_id,
        CheckpointLayer {
            checkpoint_id: pending.checkpoint_id.to_string(),
            key: Some(layer.key),
            digest: layer.digest,
            size: layer.size,
            raw_digest: descriptor.map(|(digest, _)| digest.to_owned()),
            raw_size: descriptor.map(|(_, size)| size),
            created_at_unix: pending.created_at_unix,
        },
    )
    .await
    .map_err(|error| UploadFailure {
        stage: "record_failed",
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> CheckpointConfig {
        CheckpointConfig {
            enabled: true,
            scan_interval_secs: 15,
            size_threshold_mb: 1024,
            max_age_secs: 600,
            min_size_mb: 64,
            skip_if_ttl_remaining_secs: 300,
            max_concurrent_uploads: 2,
        }
    }

    fn usage(mb: u64, headroom: usize) -> RootfsUpperUsage {
        RootfsUpperUsage {
            allocated_bytes: mb * MIB,
            runtime_lower_headroom: headroom,
        }
    }

    #[test]
    fn decide_triggers_on_size_or_age_above_minimum() {
        let config = config();
        let now = Instant::now();
        let old = now - Duration::from_secs(601);
        let recent = now - Duration::from_secs(10);

        assert_eq!(
            decide(&config, usage(1024, 10), None, now),
            Decision::Checkpoint
        );
        assert_eq!(decide(&config, usage(1023, 10), None, now), Decision::Wait);
        assert_eq!(
            decide(&config, usage(64, 10), Some(old), now),
            Decision::Checkpoint
        );
        assert_eq!(
            decide(&config, usage(63, 10), Some(old), now),
            Decision::Wait
        );
        assert_eq!(
            decide(&config, usage(512, 10), Some(recent), now),
            Decision::Wait
        );
    }

    #[test]
    fn decide_keeps_lower_headroom_for_the_next_capture() {
        let config = config();
        let now = Instant::now();
        assert_eq!(
            decide(&config, usage(2048, 1), None, now),
            Decision::Skip("budget")
        );
        assert_eq!(
            decide(&config, usage(2048, 2), None, now),
            Decision::Checkpoint
        );
        assert_eq!(decide(&config, usage(10, 0), None, now), Decision::Wait);
    }

    #[test]
    fn retry_delay_doubles_up_to_the_cap() {
        assert_eq!(retry_delay(1), Duration::from_secs(30));
        assert_eq!(retry_delay(2), Duration::from_secs(60));
        assert_eq!(retry_delay(5), Duration::from_secs(480));
        assert_eq!(retry_delay(6), RETRY_MAX);
        assert_eq!(retry_delay(u32::MAX), RETRY_MAX);
    }

    #[test]
    fn expires_soon_skips_short_and_past_deadlines() {
        let now = SystemTime::now();
        let window = Duration::from_secs(300);
        assert!(!expires_soon(None, now, window));
        assert!(!expires_soon(
            Some(now + Duration::from_secs(301)),
            now,
            window
        ));
        assert!(expires_soon(
            Some(now + Duration::from_secs(299)),
            now,
            window
        ));
        assert!(expires_soon(
            Some(now - Duration::from_secs(1)),
            now,
            window
        ));
    }
}
