//! The rootfs checkpoint ownership catalog: one repository document per
//! sandbox listing the checkpoint layers it uploaded.
//!
//! Records hold only logical layer references (digests), never node paths.
//! Nothing reads them for liveness yet; they exist so a later repository
//! layer GC can tell checkpoint layers from orphans.

use serde::{Deserialize, Serialize};

use crate::repository::{
    DocumentChange, DocumentCollection, DocumentKey, Repository, RepositoryError, RepositoryResult,
};
use crate::types::SandboxId;

const RECORD_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SandboxCheckpointRecord {
    pub(crate) version: u32,
    pub(crate) sandbox_id: SandboxId,
    pub(crate) node_id: String,
    pub(crate) layers: Vec<CheckpointLayer>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CheckpointLayer {
    pub(crate) checkpoint_id: String,
    /// Digest and size of the stored bytes: the managed layer's key.
    pub(crate) digest: String,
    pub(crate) size: u64,
    /// The local lower's descriptor, when the seal produced one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) raw_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) raw_size: Option<u64>,
    pub(crate) created_at_unix: u64,
}

/// Appends `layer` to the sandbox's record, creating it if needed. Recording
/// the same `checkpoint_id` twice keeps the first entry.
pub(crate) async fn record_checkpoint_layer<R>(
    repository: &R,
    sandbox_id: SandboxId,
    node_id: &str,
    layer: CheckpointLayer,
) -> RepositoryResult<()>
where
    R: Repository + ?Sized,
{
    let node_id = node_id.to_owned();
    repository
        .update_document(
            DocumentKey::SandboxCheckpoints(sandbox_id),
            Box::new(move |current| {
                let mut record = match current {
                    Some(bytes) => decode(bytes)?,
                    None => SandboxCheckpointRecord {
                        version: RECORD_VERSION,
                        sandbox_id,
                        node_id: node_id.clone(),
                        layers: Vec::new(),
                    },
                };
                if record
                    .layers
                    .iter()
                    .any(|existing| existing.checkpoint_id == layer.checkpoint_id)
                {
                    return Ok(DocumentChange::Keep);
                }
                record.node_id = node_id.clone();
                record.layers.push(layer.clone());
                Ok(DocumentChange::Put(encode(&record)?))
            }),
        )
        .await?;
    Ok(())
}

/// Removes the sandbox's record. A missing record is success.
pub(crate) async fn delete_sandbox_checkpoints<R>(
    repository: &R,
    sandbox_id: SandboxId,
) -> RepositoryResult<()>
where
    R: Repository + ?Sized,
{
    repository
        .delete_document(DocumentKey::SandboxCheckpoints(sandbox_id))
        .await
}

/// The sandboxes whose records name `node_id` as their owner.
pub(crate) async fn node_checkpoint_owners<R>(
    repository: &R,
    node_id: &str,
) -> RepositoryResult<Vec<SandboxId>>
where
    R: Repository + ?Sized,
{
    let documents = repository
        .read_documents(DocumentCollection::SandboxCheckpoints)
        .await?;
    let mut owners = Vec::new();
    for (_, bytes) in documents {
        let record = decode(&bytes)?;
        if record.node_id == node_id {
            owners.push(record.sandbox_id);
        }
    }
    Ok(owners)
}

fn decode(bytes: &[u8]) -> RepositoryResult<SandboxCheckpointRecord> {
    serde_json::from_slice(bytes)
        .map_err(|error| RepositoryError::backend("parse sandbox checkpoint record", error))
}

fn encode(record: &SandboxCheckpointRecord) -> RepositoryResult<Vec<u8>> {
    serde_json::to_vec_pretty(record)
        .map_err(|error| RepositoryError::backend("serialize sandbox checkpoint record", error))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::repository::backends::PosixFsRepository;

    fn layer(id: &str) -> CheckpointLayer {
        CheckpointLayer {
            checkpoint_id: id.to_owned(),
            digest: format!("sha256:{id}"),
            size: 42,
            raw_digest: None,
            raw_size: None,
            created_at_unix: 1,
        }
    }

    async fn read(repository: &PosixFsRepository, id: SandboxId) -> SandboxCheckpointRecord {
        let bytes = repository
            .get_document(DocumentKey::SandboxCheckpoints(id))
            .await
            .unwrap()
            .expect("record exists");
        decode(&bytes).unwrap()
    }

    #[tokio::test]
    async fn records_append_and_ignore_duplicate_checkpoints() {
        let tempdir = TempDir::new().unwrap();
        let repository = PosixFsRepository::new(tempdir.path().to_path_buf());
        let id = SandboxId::new();

        record_checkpoint_layer(&repository, id, "node-a", layer("a"))
            .await
            .unwrap();
        record_checkpoint_layer(&repository, id, "node-a", layer("b"))
            .await
            .unwrap();
        record_checkpoint_layer(&repository, id, "node-a", layer("a"))
            .await
            .unwrap();

        let record = read(&repository, id).await;
        assert_eq!(record.version, RECORD_VERSION);
        assert_eq!(record.sandbox_id, id);
        assert_eq!(record.node_id, "node-a");
        assert_eq!(record.layers, vec![layer("a"), layer("b")]);
    }

    #[tokio::test]
    async fn delete_removes_record_and_tolerates_missing() {
        let tempdir = TempDir::new().unwrap();
        let repository = PosixFsRepository::new(tempdir.path().to_path_buf());
        let id = SandboxId::new();
        record_checkpoint_layer(&repository, id, "node-a", layer("a"))
            .await
            .unwrap();

        delete_sandbox_checkpoints(&repository, id).await.unwrap();
        delete_sandbox_checkpoints(&repository, id).await.unwrap();

        assert!(repository
            .get_document(DocumentKey::SandboxCheckpoints(id))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn owners_are_filtered_by_node() {
        let tempdir = TempDir::new().unwrap();
        let repository = PosixFsRepository::new(tempdir.path().to_path_buf());
        let mine = SandboxId::new();
        let theirs = SandboxId::new();
        record_checkpoint_layer(&repository, mine, "node-a", layer("a"))
            .await
            .unwrap();
        record_checkpoint_layer(&repository, theirs, "node-b", layer("b"))
            .await
            .unwrap();

        assert_eq!(
            node_checkpoint_owners(&repository, "node-a").await.unwrap(),
            vec![mine]
        );
    }
}
