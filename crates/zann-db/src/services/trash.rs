use super::*;
use crate::local::{LocalItem, PendingChangeRepo};
use chrono::DateTime;

impl LocalServices<'_> {
    /// A pulled Delete has no live payload. Only its latest confirmed server
    /// snapshot can represent the item at deletion, never an older local edit.
    pub(super) async fn materialize_trash(&self, item: &mut LocalItem) -> ServiceResult<()> {
        if item.deleted_at.is_none() || !item.payload_enc.is_empty() {
            return Ok(());
        }
        let (payload, checksum) = LocalItemRepo::new(self.pool)
            .deletion_snapshot(item)
            .await
            .map_err(|e| ServiceError::new("history_get_failed", e.to_string()))?
            .ok_or_else(|| ServiceError::new("history_not_found", "missing deletion snapshot"))?;
        if Self::payload_checksum(&payload) != checksum {
            return Err(ServiceError::new(
                "payload_checksum",
                "invalid deletion snapshot",
            ));
        }
        item.payload_enc = payload;
        item.checksum = checksum;
        Ok(())
    }

    pub async fn restore_item(&self, storage: Uuid, id: Uuid) -> ServiceResult<()> {
        self.change_trash(storage, id, None, true).await
    }

    pub async fn change_trash(
        &self,
        storage: Uuid,
        id: Uuid,
        target: Option<(Uuid, DateTime<Utc>)>,
        restore: bool,
    ) -> ServiceResult<()> {
        let repo = LocalItemRepo::new(self.pool);
        let expected = repo
            .get_by_id(storage, id)
            .await
            .map_err(|e| ServiceError::new("item_lookup_failed", e.to_string()))?
            .ok_or_else(|| ServiceError::new("item_not_found", "item not found"))?;
        if target.is_some_and(|t| t != (expected.vault_id, expected.updated_at))
            || expected.deleted_at.is_some() != restore
        {
            return Err(ServiceError::new("item_conflict", "item changed"));
        }
        let mut item = expected.clone();
        self.materialize_trash(&mut item).await?;
        self.decrypt_payload(storage, item.vault_id, id, &item.payload_enc)
            .await?;
        if restore
            && repo
                .get_active_by_vault_path(storage, item.vault_id, &item.path)
                .await
                .map_err(|e| ServiceError::new("item_lookup_failed", e.to_string()))?
                .is_some()
        {
            item.path = self
                .unique_restored_path(storage, item.vault_id, id, &item.path)
                .await?;
            item.name = Self::name_from_path(&item.path);
        }
        let pending = PendingChangeRepo::new(self.pool)
            .list_by_item(storage, id)
            .await
            .map_err(|e| ServiceError::new("pending_change_failed", e.to_string()))?;
        let local = expected.sync_status == SyncStatus::LocalDeleted
            || pending
                .iter()
                .any(|row| row.operation == ChangeType::Create && row.base_seq.is_none());
        let now = Utc::now();
        item.updated_at = now;
        item.deleted_at = (!restore).then_some(now);
        // Undoing an unsent restore leaves the server tombstone untouched.
        // Its sequence, not the speculative local edit number, is the base
        // for the next restore or purge.
        if !restore {
            if let Some(row) = pending
                .iter()
                .find(|row| row.operation == ChangeType::Restore)
            {
                item.version = row
                    .base_seq
                    .ok_or_else(|| ServiceError::new("invalid_version", "missing restore base"))?;
                item.sync_status = SyncStatus::Synced;
                return self.commit_item_edit(&expected, &item, None, None).await;
            }
        }
        item.version = expected
            .version
            .checked_add(1)
            .ok_or_else(|| ServiceError::new("invalid_version", "invalid item version"))?;
        item.sync_status = if restore {
            SyncStatus::Modified
        } else if local {
            SyncStatus::LocalDeleted
        } else {
            SyncStatus::Tombstone
        };
        let change = (restore || !local).then(|| LocalPendingChange {
            id: Uuid::now_v7(),
            storage_id: storage,
            vault_id: item.vault_id,
            item_id: id,
            operation: if !restore {
                ChangeType::Delete
            } else if local {
                ChangeType::Create
            } else {
                ChangeType::Restore
            },
            payload_enc: restore.then(|| item.payload_enc.clone()),
            checksum: restore.then(|| item.checksum.clone()),
            base_seq: (!local).then_some(expected.version),
            path: Some(item.path.clone()),
            name: Some(item.name.clone()),
            type_id: Some(item.type_id.clone()),
            metadata: item.metadata.clone(),
            created_at: now,
        });
        self.commit_item_edit(&expected, &item, None, change.as_ref())
            .await
    }
}
