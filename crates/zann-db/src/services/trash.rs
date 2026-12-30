use super::*;
use crate::local::{LocalItem, PendingChangeRepo};
use chrono::DateTime;

impl LocalServices<'_> {
    /// A pulled Delete has no live payload. Only its latest confirmed server
    /// snapshot can represent the item at deletion, never an older local edit.
    pub(super) async fn materialize_trash(&self, item: &mut LocalItem) -> ServiceResult<()> {
        Self::load_snapshot(self.pool, item).await
    }

    async fn load_snapshot<'e>(
        executor: impl sqlx_core::executor::Executor<'e, Database = crate::Sqlite>,
        item: &mut LocalItem,
    ) -> ServiceResult<()> {
        if item.deleted_at.is_none() || !item.payload_enc.is_empty() {
            return Ok(());
        }
        let (payload, checksum) = LocalItemRepo::deletion_snapshot(executor, item)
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
        self.change_trash(storage, id, true).await
    }

    pub(super) async fn change_trash(
        &self,
        storage: Uuid,
        id: Uuid,
        restore: bool,
    ) -> ServiceResult<()> {
        let row = LocalItemRepo::new(self.pool)
            .get_by_id(storage, id)
            .await
            .map_err(|e| ServiceError::new("item_lookup_failed", e.to_string()))?
            .ok_or_else(|| ServiceError::new("item_not_found", "item not found"))?;
        self.change_trash_batch(storage, row.vault_id, &[(id, row.updated_at)], restore)
            .await
    }

    /// Pin one vault and one writer for the whole selection. All reads use
    /// that connection, so later restores also see paths claimed by earlier ones.
    pub async fn change_trash_batch(
        &self,
        storage: Uuid,
        vault: Uuid,
        targets: &[(Uuid, DateTime<Utc>)],
        restore: bool,
    ) -> ServiceResult<()> {
        let write_error =
            |e: sqlx_core::Error| ServiceError::new("item_update_failed", e.to_string());
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(write_error)?;
        let row = LocalVaultRepo::get_by_id_in_bounded(&mut tx, storage, vault)
            .await
            .map_err(|e| ServiceError::new("vault_lookup_failed", e.to_string()))?
            .ok_or_else(|| ServiceError::new("vault_not_found", "vault not found"))?;
        let keys = self.payload_keys_for_vault(row)?;
        for &(id, stamp) in targets {
            let expected = LocalItemRepo::get_by_id_in(&mut *tx, storage, id)
                .await
                .map_err(|e| ServiceError::new("item_lookup_failed", e.to_string()))?
                .ok_or_else(|| ServiceError::new("item_not_found", "item not found"))?;
            if expected.vault_id != vault
                || expected.updated_at != stamp
                || expected.deleted_at.is_some() != restore
            {
                return Err(ServiceError::new("item_conflict", "item changed"));
            }
            let mut item = expected.clone();
            Self::load_snapshot(&mut *tx, &mut item).await?;
            self.open_payload(&keys, id, &item.payload_enc)?;
            if restore
                && LocalItemRepo::get_active_by_vault_path_in(&mut *tx, storage, vault, &item.path)
                    .await
                    .map_err(|e| ServiceError::new("item_lookup_failed", e.to_string()))?
                    .is_some()
            {
                item.path =
                    Self::unique_restored_path(&mut tx, storage, vault, id, &item.path).await?;
                item.name = Self::name_from_path(&item.path);
            }
            let pending = PendingChangeRepo::list_by_item_in(&mut *tx, storage, id)
                .await
                .map_err(|e| ServiceError::new("pending_change_failed", e.to_string()))?;
            let change = Self::trash_change(&mut item, &pending, restore)?;
            if !LocalItemRepo::commit_edit_in(&mut tx, &expected, &item, None, change.as_ref())
                .await
                .map_err(write_error)?
            {
                return Err(ServiceError::new(
                    "item_conflict",
                    "item changed during the edit",
                ));
            }
        }
        tx.commit().await.map_err(write_error)
    }

    fn trash_change(
        item: &mut LocalItem,
        pending: &[LocalPendingChange],
        restore: bool,
    ) -> ServiceResult<Option<LocalPendingChange>> {
        let version = item.version;
        let local = item.sync_status == SyncStatus::LocalDeleted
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
                return Ok(None);
            }
        }
        item.version = version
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
            storage_id: item.storage_id,
            vault_id: item.vault_id,
            item_id: item.id,
            operation: if !restore {
                ChangeType::Delete
            } else if local {
                ChangeType::Create
            } else {
                ChangeType::Restore
            },
            payload_enc: restore.then(|| item.payload_enc.clone()),
            checksum: restore.then(|| item.checksum.clone()),
            base_seq: (!local).then_some(version),
            path: Some(item.path.clone()),
            name: Some(item.name.clone()),
            type_id: Some(item.type_id.clone()),
            metadata: item.metadata.clone(),
            created_at: now,
        });
        Ok(change)
    }
}
