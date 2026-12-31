//! Single-pass upload of one sealed rootfs checkpoint layer.
//!
//! The layer is read and compressed into a zfile, and the zfile is hashed and
//! uploaded while it is produced: no staging file is written or read back.
//! Because the digest is known only after the last byte, the object is keyed
//! by checkpoint ([`BlobKey::CheckpointData`]) and the digest is returned for
//! the sandbox's checkpoint record.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use overlaybd::backend::local::LocalFile;
use overlaybd::config::LayerConfig;
use overlaybd::virtual_file::VirtualFile;
use overlaybd::zfile::is_zfile;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

use crate::overlaybd::{compact_layers_to_zfile, OverlaybdCompactOutput};
use crate::repository::{BlobKey, BlobStream, Repository, RepositoryError, RepositoryResult};
use crate::types::SandboxId;

/// Bytes read from the layer and compressed per round. The round is split
/// across the compression workers.
const COMPACT_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Compaction chunks read ahead of compression.
const COMPACT_CONCURRENCY: usize = 8;
/// Bytes hashed and handed to the upload at a time.
const UPLOAD_CHUNK_SIZE: usize = 8 * 1024 * 1024;
/// Upload chunks queued between compression and upload.
const UPLOAD_QUEUE_DEPTH: usize = 4;

/// One checkpoint layer as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredCheckpointLayer {
    /// The object's key, relative to the repository root.
    pub(crate) key: String,
    /// Digest and size of the stored bytes.
    pub(crate) digest: String,
    pub(crate) size: u64,
    /// Size of the sealed layer read.
    pub(crate) source_size: u64,
    /// How long reading and compressing took; the upload overlaps it.
    pub(crate) produce_ms: u64,
}

/// Uploads the sealed layer at `layer` to the sandbox's checkpoint data in one
/// pass. Compressed as `[snapshot.publish_compression]` says, unless the layer
/// already is a zfile. An earlier attempt for the same checkpoint is replaced.
pub(crate) async fn upload_checkpoint_layer(
    repository: Arc<dyn Repository>,
    sandbox_id: SandboxId,
    checkpoint_id: Uuid,
    layer: &Path,
) -> RepositoryResult<StoredCheckpointLayer> {
    let key = BlobKey::CheckpointData {
        sandbox_id,
        checkpoint_id,
    };
    let compress = match OverlaybdCompactOutput::from_publish_compression_config(
        &repository.publish_policy().compression,
    ) {
        OverlaybdCompactOutput::Raw => None,
        OverlaybdCompactOutput::ZFile { algorithm, workers } => {
            (!is_zfile_layer(layer).await?).then_some((algorithm, workers))
        }
    };
    let source_size = tokio::fs::metadata(layer)
        .await
        .map_err(|error| {
            RepositoryError::backend(format!("stat layer '{}'", layer.display()), error)
        })?
        .len();

    let (sender, receiver) = mpsc::channel(UPLOAD_QUEUE_DEPTH);
    let digest = Arc::new(std::sync::Mutex::new(None));
    let upload = {
        let repository = Arc::clone(&repository);
        let key = key.clone();
        let body = hashed_stream(receiver, Arc::clone(&digest));
        tokio::spawn(async move { repository.put_blob_stream(&key, body).await })
    };

    let started = Instant::now();
    let sink = Arc::new(UploadSink::new(sender));
    let produced: Result<()> = async {
        match compress {
            Some((algorithm, workers)) => {
                let layers = [LayerConfig {
                    file: layer.display().to_string(),
                    ..LayerConfig::default()
                }];
                compact_layers_to_zfile(
                    &layers,
                    sink.clone(),
                    algorithm,
                    workers,
                    COMPACT_CHUNK_SIZE,
                    COMPACT_CONCURRENCY,
                )
                .await?;
            }
            None => copy_file_to(layer, sink.as_ref()).await?,
        }
        sink.finish().await
    }
    .await;
    let produce_ms = started.elapsed().as_millis() as u64;
    // A failed producer drops the sender without finishing, which fails the
    // upload instead of completing a truncated object.
    drop(sink);

    let uploaded = upload
        .await
        .map_err(|error| RepositoryError::backend("checkpoint upload task failed", error))?;
    match (produced, uploaded) {
        (Ok(()), Ok(())) => {}
        // The producer only fails to send once the upload has given up, so
        // the upload's error says why.
        (Err(error), Err(upload_error)) if error.is::<UploadClosed>() => return Err(upload_error),
        (Err(error), _) => {
            return Err(RepositoryError::backend(
                format!("compress checkpoint layer '{}'", layer.display()),
                error,
            ))
        }
        (Ok(()), Err(error)) => return Err(error),
    }
    let (digest, size) = digest
        .lock()
        .expect("checkpoint digest lock poisoned")
        .take()
        .ok_or_else(|| RepositoryError::Backend {
            message: "checkpoint upload finished without a digest".to_owned(),
            source: None,
        })?;
    Ok(StoredCheckpointLayer {
        key: key.path(),
        digest,
        size,
        source_size,
        produce_ms,
    })
}

async fn is_zfile_layer(layer: &Path) -> RepositoryResult<bool> {
    let probe: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(layer).map_err(|error| {
        RepositoryError::backend(format!("open layer '{}'", layer.display()), error)
    })?);
    let flag = is_zfile(probe).await.map_err(|error| {
        RepositoryError::backend(
            format!("probe zfile header of '{}'", layer.display()),
            error,
        )
    })?;
    Ok(flag == 1)
}

/// Streams `layer` unchanged into `sink`, in upload-sized reads.
async fn copy_file_to(layer: &Path, sink: &UploadSink) -> Result<()> {
    let mut file = tokio::fs::File::open(layer)
        .await
        .with_context(|| format!("open layer '{}'", layer.display()))?;
    let mut buffer = vec![0_u8; UPLOAD_CHUNK_SIZE];
    let mut offset = 0_u64;
    loop {
        let read = file
            .read(&mut buffer)
            .await
            .with_context(|| format!("read layer '{}'", layer.display()))?;
        if read == 0 {
            return Ok(());
        }
        sink.write_at(offset, &buffer[..read]).await?;
        offset += read as u64;
    }
}

enum Message {
    Chunk(Bytes),
    /// Every chunk has been sent.
    Done,
}

/// The upload body: each chunk is hashed before it is uploaded, and the digest
/// and size land in `digest` once the producer says it is done. The stream
/// fails, so the upload is abandoned, if the producer stops without saying so.
fn hashed_stream(
    receiver: mpsc::Receiver<Message>,
    digest: Arc<std::sync::Mutex<Option<(String, u64)>>>,
) -> BlobStream {
    let state = (receiver, Some(Sha256::new()), 0_u64, digest);
    Box::pin(futures::stream::unfold(
        state,
        |(mut receiver, hasher, size, digest)| async move {
            let mut hasher = hasher?;
            match receiver.recv().await {
                Some(Message::Chunk(chunk)) => {
                    let size = size + chunk.len() as u64;
                    let hashed = tokio::task::spawn_blocking(move || {
                        hasher.update(&chunk);
                        (hasher, chunk)
                    })
                    .await;
                    match hashed {
                        Ok((hasher, chunk)) => {
                            Some((Ok(chunk), (receiver, Some(hasher), size, digest)))
                        }
                        Err(error) => Some((
                            Err(std::io::Error::other(error)),
                            (receiver, None, size, digest),
                        )),
                    }
                }
                Some(Message::Done) => {
                    *digest.lock().expect("checkpoint digest lock poisoned") =
                        Some((format!("sha256:{:x}", hasher.finalize()), size));
                    None
                }
                None => Some((
                    Err(std::io::Error::other(
                        "checkpoint layer producer stopped before finishing",
                    )),
                    (receiver, None, size, digest),
                )),
            }
        },
    ))
}

/// The upload went away, so nothing more can be sent to it.
#[derive(Debug, thiserror::Error)]
#[error("checkpoint upload stopped accepting data")]
struct UploadClosed;

/// A write-only file that forwards strictly sequential writes to the upload in
/// [`UPLOAD_CHUNK_SIZE`] chunks. The zfile writer only appends, so it can
/// write here as it would to a file.
struct UploadSink {
    state: Mutex<SinkState>,
}

struct SinkState {
    buffer: Vec<u8>,
    next_offset: u64,
    sender: Option<mpsc::Sender<Message>>,
}

impl UploadSink {
    fn new(sender: mpsc::Sender<Message>) -> Self {
        Self {
            state: Mutex::new(SinkState {
                buffer: Vec::with_capacity(UPLOAD_CHUNK_SIZE),
                next_offset: 0,
                sender: Some(sender),
            }),
        }
    }

    /// Sends what is buffered and tells the upload that the blob is complete.
    async fn finish(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        let buffer = std::mem::take(&mut state.buffer);
        let sender = state
            .sender
            .take()
            .context("upload sink already finished")?;
        if !buffer.is_empty() {
            send(&sender, Message::Chunk(Bytes::from(buffer))).await?;
        }
        send(&sender, Message::Done).await
    }
}

async fn send(sender: &mpsc::Sender<Message>, message: Message) -> Result<()> {
    sender.send(message).await.map_err(|_| UploadClosed.into())
}

#[async_trait]
impl VirtualFile for UploadSink {
    async fn read_at(&self, _offset: u64, _len: usize) -> Result<Bytes> {
        bail!("checkpoint upload sink is write-only")
    }

    /// Bytes written so far.
    async fn size(&self) -> Result<u64> {
        Ok(self.state.lock().await.next_offset)
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let mut state = self.state.lock().await;
        ensure!(
            offset == state.next_offset,
            "checkpoint upload sink received offset {offset}, expected {}",
            state.next_offset
        );
        let sender = state
            .sender
            .clone()
            .context("upload sink already finished")?;
        let mut rest = data;
        while !rest.is_empty() {
            let take = (UPLOAD_CHUNK_SIZE - state.buffer.len()).min(rest.len());
            state.buffer.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if state.buffer.len() == UPLOAD_CHUNK_SIZE {
                let chunk =
                    std::mem::replace(&mut state.buffer, Vec::with_capacity(UPLOAD_CHUNK_SIZE));
                send(&sender, Message::Chunk(Bytes::from(chunk))).await?;
            }
        }
        state.next_offset += data.len() as u64;
        Ok(data.len())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use futures::TryStreamExt;
    use overlaybd::index_file::{CommitArgs, LSMTFile};
    use tempfile::TempDir;

    use super::*;
    use crate::cfg::{
        OverlaybdCompressionAlgorithm, SnapshotImageStoragePolicy, SnapshotPublishCompressionConfig,
    };
    use crate::digest::FileDigest;
    use crate::repository::backends::PosixFsRepository;
    use crate::repository::{BlobBody, BlobLocation, DocumentKey, DocumentUpdate, PublishPolicy};

    /// A sealed raw layer of `pages` 4 KiB pages that compress to about half:
    /// half of each page is pseudo-random.
    async fn sealed_layer(dir: &Path, pages: u64) -> std::path::PathBuf {
        let data = Arc::new(LocalFile::new(dir.join("layer.data")).unwrap());
        let index = Arc::new(LocalFile::new(dir.join("layer.index")).unwrap());
        let layer = LSMTFile::create(data, Some(index), 64 << 20, false)
            .await
            .unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for page in 0..pages {
            let mut content = vec![(page % 251) as u8; 4096];
            for word in content[..2048].chunks_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                word.copy_from_slice(&seed.to_le_bytes());
            }
            layer.write_at(page * 4096, &content).await.unwrap();
        }
        let path = dir.join("layer.commit");
        let output: Arc<dyn VirtualFile> = Arc::new(LocalFile::new(&path).unwrap());
        layer
            .commit_with_args(CommitArgs::new(output))
            .await
            .unwrap();
        path
    }

    /// Wraps a POSIX repository with a chosen publish policy, and fails the
    /// streamed upload when `fail_upload` is set.
    struct TestRepository {
        inner: PosixFsRepository,
        compression: bool,
        fail_upload: AtomicBool,
    }

    #[async_trait]
    impl Repository for TestRepository {
        fn publish_policy(&self) -> PublishPolicy {
            PublishPolicy {
                compression: SnapshotPublishCompressionConfig {
                    enabled: self.compression,
                    algorithm: OverlaybdCompressionAlgorithm::Lz4,
                    workers: 2,
                },
                image_storage: SnapshotImageStoragePolicy::default(),
            }
        }

        async fn put_blob_stream(&self, key: &BlobKey, body: BlobStream) -> RepositoryResult<()> {
            if self.fail_upload.load(Ordering::SeqCst) {
                return Err(RepositoryError::Backend {
                    message: "injected upload failure".to_owned(),
                    source: None,
                });
            }
            self.inner.put_blob_stream(key, body).await
        }

        async fn put_blob(&self, key: &BlobKey, body: BlobBody<'_>) -> RepositoryResult<()> {
            self.inner.put_blob(key, body).await
        }

        fn locate_blob(&self, key: &BlobKey) -> RepositoryResult<BlobLocation> {
            self.inner.locate_blob(key)
        }

        async fn update_document(
            &self,
            key: DocumentKey,
            update: DocumentUpdate,
        ) -> RepositoryResult<Option<Vec<u8>>> {
            self.inner.update_document(key, update).await
        }
    }

    fn repository(root: &Path, compression: bool) -> Arc<TestRepository> {
        Arc::new(TestRepository {
            inner: PosixFsRepository::new(root.to_path_buf()),
            compression,
            fail_upload: AtomicBool::new(false),
        })
    }

    fn stored_path(
        repository: &TestRepository,
        sandbox_id: SandboxId,
        checkpoint_id: Uuid,
    ) -> std::path::PathBuf {
        let key = BlobKey::CheckpointData {
            sandbox_id,
            checkpoint_id,
        };
        let BlobLocation::Local(path) = repository.locate_blob(&key).unwrap() else {
            panic!("POSIX blobs are local");
        };
        path
    }

    #[tokio::test]
    async fn compressed_upload_stores_a_zfile_whose_digest_matches() {
        let work = TempDir::new().unwrap();
        let repo_root = TempDir::new().unwrap();
        // Several upload chunks' worth, so chunking and ordering are exercised.
        let layer = sealed_layer(work.path(), 10_000).await;
        let repository = repository(repo_root.path(), true);
        let sandbox_id = SandboxId::new();
        let checkpoint_id = Uuid::now_v7();

        let stored = upload_checkpoint_layer(repository.clone(), sandbox_id, checkpoint_id, &layer)
            .await
            .unwrap();

        assert_eq!(
            stored.key,
            format!("checkpoints/data/{sandbox_id}/{checkpoint_id}")
        );
        let path = stored_path(&repository, sandbox_id, checkpoint_id);
        let described = FileDigest::describe_blocking(&path).unwrap();
        assert_eq!(described.sha256, stored.digest);
        assert_eq!(described.size, stored.size);
        assert_eq!(stored.source_size, std::fs::metadata(&layer).unwrap().len());
        let file: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(&path).unwrap());
        assert_eq!(is_zfile(file).await.unwrap(), 1);
        assert!(stored.size < stored.source_size);
        // Nothing left in the repository's staging area.
        let staging = repo_root.path().join(BlobKey::POSIX_STAGING_DIR);
        assert_eq!(std::fs::read_dir(staging).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn compressed_upload_matches_the_staged_compaction() {
        let work = TempDir::new().unwrap();
        let repo_root = TempDir::new().unwrap();
        let layer = sealed_layer(work.path(), 3000).await;
        let repository = repository(repo_root.path(), true);

        let (sandbox_id, checkpoint_id) = (SandboxId::new(), Uuid::now_v7());
        upload_checkpoint_layer(repository.clone(), sandbox_id, checkpoint_id, &layer)
            .await
            .unwrap();

        // The file-based compaction of the same layer gives the same bytes.
        let staged = work.path().join("staged.zfile");
        let layers = [LayerConfig {
            file: layer.display().to_string(),
            ..LayerConfig::default()
        }];
        crate::overlaybd::compact_layers(
            &layers,
            &staged,
            OverlaybdCompactOutput::ZFile {
                algorithm: OverlaybdCompressionAlgorithm::Lz4,
                workers: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(stored_path(&repository, sandbox_id, checkpoint_id)).unwrap(),
            std::fs::read(staged).unwrap()
        );
    }

    #[tokio::test]
    async fn uncompressed_upload_stores_the_layer_unchanged() {
        let work = TempDir::new().unwrap();
        let repo_root = TempDir::new().unwrap();
        let layer = sealed_layer(work.path(), 3000).await;
        let repository = repository(repo_root.path(), false);

        let (sandbox_id, checkpoint_id) = (SandboxId::new(), Uuid::now_v7());
        let stored = upload_checkpoint_layer(repository.clone(), sandbox_id, checkpoint_id, &layer)
            .await
            .unwrap();

        assert_eq!(
            std::fs::read(stored_path(&repository, sandbox_id, checkpoint_id)).unwrap(),
            std::fs::read(&layer).unwrap()
        );
        assert_eq!(
            stored.digest,
            FileDigest::describe_blocking(&layer).unwrap().sha256
        );
    }

    #[tokio::test]
    async fn failed_upload_reports_the_upload_error_and_stores_nothing() {
        let work = TempDir::new().unwrap();
        let repo_root = TempDir::new().unwrap();
        let layer = sealed_layer(work.path(), 3000).await;
        let repository = repository(repo_root.path(), true);
        repository.fail_upload.store(true, Ordering::SeqCst);
        let sandbox_id = SandboxId::new();

        let error = upload_checkpoint_layer(repository.clone(), sandbox_id, Uuid::now_v7(), &layer)
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("injected upload failure"),
            "{error}"
        );
        assert!(!repo_root
            .path()
            .join(BlobKey::checkpoint_data_dir(sandbox_id))
            .exists());
    }

    #[tokio::test]
    async fn stream_without_done_fails_instead_of_ending() {
        let (sender, receiver) = mpsc::channel(1);
        let digest = Arc::new(std::sync::Mutex::new(None));
        let stream = hashed_stream(receiver, Arc::clone(&digest));
        sender
            .send(Message::Chunk(Bytes::from_static(b"partial")))
            .await
            .unwrap();
        drop(sender);

        let error = stream.try_collect::<Vec<_>>().await.unwrap_err();
        assert!(error.to_string().contains("stopped before finishing"));
        assert!(digest.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn sink_rejects_out_of_order_writes() {
        let (sender, _receiver) = mpsc::channel(1);
        let sink = UploadSink::new(sender);
        sink.write_at(0, b"abc").await.unwrap();
        let error = sink.write_at(10, b"def").await.unwrap_err();
        assert!(error.to_string().contains("expected 3"));
    }
}
