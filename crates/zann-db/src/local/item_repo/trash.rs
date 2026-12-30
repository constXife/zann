use super::*;
use crate::local::{HistorySource, HistorySyncStatus, LocalPendingChange, PendingChangeRepo};
use chrono::{DateTime, Utc};
use zann_core::{ChangeType, SyncStatus};

impl LocalItemRepo<'_> {
    pub(crate) async fn deletion_snapshot<'e>(
        executor: impl sqlx_core::executor::Executor<'e, Database = crate::Sqlite>,
        item: &LocalItem,
    ) -> Result<Option<(Vec<u8>, String)>, sqlx_core::Error> {
        query_as!((Vec<u8>,String),"SELECT payload_enc,checksum FROM (
            SELECT payload_enc,checksum,change_type FROM item_history
            WHERE storage_id=? AND vault_id=? AND item_id=? AND source=? AND sync_status=?
            ORDER BY version DESC LIMIT 1) WHERE change_type=? AND length(payload_enc) BETWEEN 1 AND ?",
            item.storage_id,item.vault_id,item.id,HistorySource::Server.as_i32(),HistorySyncStatus::Confirmed.as_i32(),
            ChangeType::Delete.as_i32(),MAX_ITEM_CIPHERTEXT_BYTES).fetch_optional(executor).await
    }

    /// Snapshot only identifiers and revisions for the confirmation. Independent
    /// of the search, date filter and loaded list window.
    pub async fn trash_targets(
        &self,
        storage: Uuid,
        vault: Uuid,
    ) -> Result<Vec<(Uuid, DateTime<Utc>)>, sqlx_core::Error> {
        let mut tx = self.pool.begin().await?;
        let mut all = Vec::new();
        let mut after = None;
        loop {
            let batch=query_as!((Uuid,DateTime<Utc>),"SELECT i.id,i.updated_at FROM items_cache i
                WHERE i.storage_id=?1 AND i.vault_id=?2 AND i.deleted_at IS NOT NULL
                AND (?3 IS NULL OR i.id>?3) AND NOT EXISTS (
                  SELECT 1 FROM pending_changes p WHERE p.storage_id=i.storage_id AND p.item_id=i.id AND p.operation=5)
                ORDER BY i.id LIMIT 256",storage,vault,after).fetch_all(&mut *tx).await?;
            let Some(last) = batch.last() else { break };
            after = Some(last.0);
            all.extend(batch);
        }
        tx.commit().await?;
        Ok(all)
    }

    /// Erase the confirmed revisions atomically. Only a scrubbed CAS proof
    /// remains for the next sync. A never-published item needs no remote work.
    pub async fn purge_confirmed(
        &self,
        storage: Uuid,
        vault: Uuid,
        targets: &[(Uuid, DateTime<Utc>)],
    ) -> Result<(), sqlx_core::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = Utc::now();
        for &(id, stamp) in targets {
            let row=query_as!((i64,i32,String,Option<i64>,Option<i32>),
                "SELECT i.version,i.sync_status,i.type_id,p.base_seq,p.operation FROM items_cache i
                LEFT JOIN pending_changes p ON p.item_id=i.id AND p.storage_id=i.storage_id
                WHERE i.storage_id=? AND i.vault_id=? AND i.id=? AND i.updated_at=? AND i.deleted_at IS NOT NULL",
                storage,vault,id,stamp).fetch_one(&mut *tx).await?;
            let (version, status, kind, base, op) = row;
            let local = status == SyncStatus::LocalDeleted.as_i32() && op.is_none();
            if !(local
                || (status == SyncStatus::Synced.as_i32() && op.is_none())
                || (status == SyncStatus::Tombstone.as_i32()
                    && op == Some(ChangeType::DELETE)
                    && base.is_some()))
            {
                return Err(sqlx_core::Error::Protocol("trash revision changed".into()));
            }
            query!(
                "DELETE FROM item_history WHERE storage_id=? AND vault_id=? AND item_id=?",
                storage,
                vault,
                id
            )
            .execute(&mut *tx)
            .await?;
            if local {
                query!(
                    "DELETE FROM items_cache WHERE storage_id=? AND vault_id=? AND id=?",
                    storage,
                    vault,
                    id
                )
                .execute(&mut *tx)
                .await?;
                continue;
            }
            let revision = version
                .checked_add(1)
                .ok_or_else(|| sqlx_core::Error::Protocol("invalid revision".into()))?;
            let path = id.to_string();
            let metadata = zann_core::ItemMetadata::default();
            query!("UPDATE items_cache SET path=?1,name=?1,metadata=?2,payload_enc=x'',checksum=?3,version=?4,
                sync_status=?5,updated_at=?6,deleted_at=?6 WHERE storage_id=?7 AND vault_id=?8 AND id=?9",
                &path,sqlx_core::types::Json(&metadata),zann_crypto::payload_checksum(&[]),revision,
                SyncStatus::Tombstone.as_i32(),now,storage,vault,id).execute(&mut *tx).await?;
            query!(
                "DELETE FROM pending_changes WHERE storage_id=? AND vault_id=? AND item_id=?",
                storage,
                vault,
                id
            )
            .execute(&mut *tx)
            .await?;
            PendingChangeRepo::create_in(
                &mut tx,
                &LocalPendingChange {
                    id: Uuid::now_v7(),
                    storage_id: storage,
                    vault_id: vault,
                    item_id: id,
                    operation: ChangeType::Purge,
                    payload_enc: None,
                    checksum: None,
                    path: Some(path.clone()),
                    name: Some(path),
                    type_id: Some(kind),
                    metadata: Some(metadata),
                    base_seq: Some(base.unwrap_or(version)),
                    created_at: now,
                },
            )
            .await?;
        }
        tx.commit().await
    }
}
