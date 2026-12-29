use chrono::{Duration as ChronoDuration, Utc};
use uuid::Uuid;

use zann_core::{ChangeType, EncryptedPayload, ServiceError, ServiceResult, SyncStatus, VaultKind};
use zann_crypto::crypto::SecretKey;
use zann_crypto::vault_crypto as core_crypto;
use zeroize::Zeroizing;

use crate::local::{
    HistorySource, HistorySyncStatus, KeyWrapType, LocalItemHistory, LocalItemHistoryRepo,
    LocalItemRepo, LocalPendingChange, LocalVault, LocalVaultRepo, PendingChangeRepo,
};
use crate::SqlitePool;

pub struct LocalServices<'a> {
    pool: &'a SqlitePool,
    master_key: &'a SecretKey,
}

/// A vault with the key its payloads open with; see `vault_payload_keys`.
struct VaultPayloadKeys {
    vault: LocalVault,
    primary: SecretKey,
}

pub const MAX_ITEM_NAME_LEN: usize = 200;
pub const MAX_ITEM_PATH_LEN: usize = 500;
pub const MAX_ITEM_PATH_SEGMENTS: usize = 32;
pub const MAX_ITEM_PAYLOAD_BYTES: usize = 262_144;

impl<'a> LocalServices<'a> {
    fn key_fingerprint(key: &SecretKey) -> String {
        core_crypto::cache_key_fingerprint(key)
    }

    fn item_debug(_args: std::fmt::Arguments<'_>) {}

    pub fn new(pool: &'a SqlitePool, master_key: &'a SecretKey) -> Self {
        Self { pool, master_key }
    }

    fn name_from_path(path: &str) -> String {
        path.split('/')
            .rfind(|part| !part.is_empty())
            .unwrap_or(path)
            .to_string()
    }

    fn normalize_path(path: &str) -> ServiceResult<String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(ServiceError::new("path_required", "path is required"));
        }
        let mut segments: Vec<String> = Vec::new();
        for raw in trimmed.split('/') {
            let part = raw.trim();
            if part.is_empty() {
                continue;
            }
            if part == "." {
                continue;
            }
            if part == ".." {
                return Err(ServiceError::new("path_invalid", "path cannot include .."));
            }
            if part.starts_with('.') {
                return Err(ServiceError::new(
                    "path_segment_invalid",
                    "path segment is reserved",
                ));
            }
            if part.len() > MAX_ITEM_NAME_LEN {
                return Err(ServiceError::new("name_too_long", "name is too long"));
            }
            segments.push(part.to_string());
        }
        if segments.is_empty() {
            return Err(ServiceError::new("path_required", "path is required"));
        }
        if segments.len() > MAX_ITEM_PATH_SEGMENTS {
            return Err(ServiceError::new(
                "path_segments_limit",
                "path has too many segments",
            ));
        }
        let normalized = segments.join("/");
        if normalized.len() > MAX_ITEM_PATH_LEN {
            return Err(ServiceError::new("path_too_long", "path is too long"));
        }
        Ok(normalized)
    }

    fn validate_payload_size(payload: &EncryptedPayload) -> ServiceResult<()> {
        let bytes = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|err| ServiceError::new("payload_encode_failed", err.to_string()))?,
        );
        if bytes.len() > MAX_ITEM_PAYLOAD_BYTES {
            return Err(ServiceError::new(
                "payload_too_large",
                "payload exceeds size limit",
            ));
        }
        Ok(())
    }

    fn split_path(path: &str) -> (String, String) {
        match path.rsplit_once('/') {
            Some((folder, name)) => (folder.to_string(), name.to_string()),
            None => ("".to_string(), path.to_string()),
        }
    }

    fn join_path(folder: &str, name: &str) -> String {
        if folder.is_empty() {
            name.to_string()
        } else {
            format!("{}/{}", folder, name)
        }
    }

    async fn unique_restored_path(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        item_id: Uuid,
        base_path: &str,
    ) -> ServiceResult<String> {
        let repo = LocalItemRepo::new(self.pool);
        let (folder, name) = Self::split_path(base_path);
        for idx in 0..50 {
            let suffix = if idx == 0 {
                " (restored)".to_string()
            } else {
                format!(" (restored {})", idx + 1)
            };
            let max_name_len = MAX_ITEM_NAME_LEN.saturating_sub(suffix.len());
            if max_name_len == 0 {
                return Err(ServiceError::new("name_too_long", "name is too long"));
            }
            let base_name = if name.chars().count() > max_name_len {
                name.chars().take(max_name_len).collect::<String>()
            } else {
                name.clone()
            };
            let candidate_name = format!("{base_name}{suffix}");
            let candidate_path = Self::join_path(&folder, &candidate_name);
            if candidate_path.len() > MAX_ITEM_PATH_LEN {
                continue;
            }
            let existing = repo
                .get_active_by_vault_path(storage_id, vault_id, &candidate_path)
                .await
                .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?;
            if existing.is_none_or(|item| item.id == item_id) {
                return Ok(candidate_path);
            }
        }
        Err(ServiceError::new(
            "item_conflict",
            "could not generate unique restore path",
        ))
    }

    async fn commit_item_edit(
        &self,
        expected: &crate::local::LocalItem,
        item: &crate::local::LocalItem,
        history: Option<&LocalItemHistory>,
        pending: Option<&LocalPendingChange>,
    ) -> ServiceResult<()> {
        let committed = LocalItemRepo::new(self.pool)
            .commit_edit(expected, item, history, pending)
            .await
            .map_err(|err| ServiceError::new("item_update_failed", err.to_string()))?;
        if !committed {
            return Err(ServiceError::new(
                "item_conflict",
                "item changed during the edit",
            ));
        }
        Ok(())
    }

    /// Unwrap a vault key with the master key held by this service.
    ///
    /// Public because verification in `zann-app` has to reach the same answer:
    /// a second reading of `key_wrap_type` elsewhere is exactly the kind of
    /// divergence the shared-client architecture forbids.
    pub fn decrypt_vault_key(&self, vault: &LocalVault) -> ServiceResult<SecretKey> {
        if vault.key_wrap_type == KeyWrapType::RemoteServer {
            return Ok(SecretKey::from_bytes(*self.master_key.as_bytes()));
        }
        match core_crypto::decrypt_vault_key(self.master_key, vault.id, &vault.vault_key_enc) {
            Ok(key) => Ok(key),
            Err(core_crypto::VaultCryptoError::InvalidBlob)
            | Err(core_crypto::VaultCryptoError::InvalidKeyLength) => {
                Err(ServiceError::new("vault_key_invalid", "invalid vault key"))
            }
            Err(err) => Err(ServiceError::new(
                "vault_key_decrypt_failed",
                err.to_string(),
            )),
        }
    }

    async fn encrypt_payload(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        item_id: Uuid,
        payload: &EncryptedPayload,
    ) -> ServiceResult<(Vec<u8>, String)> {
        let keys = self.vault_payload_keys(storage_id, vault_id).await?;
        zann_core::item_policy::admit_item_type(
            &payload.type_id,
            keys.vault.kind,
            if keys.vault.key_wrap_type == KeyWrapType::RemoteServer {
                zann_core::VaultEncryptionType::Server
            } else {
                zann_core::VaultEncryptionType::Client
            },
        )?;
        let key = keys.primary;
        let bytes = Zeroizing::new(
            payload
                .to_bytes()
                .map_err(|err| ServiceError::new("payload_encode_failed", err.to_string()))?,
        );
        let key_fp = Self::key_fingerprint(&key);
        let payload_enc = core_crypto::encrypt_payload_bytes(&key, vault_id, item_id, &bytes)
            .map_err(|err| ServiceError::new("payload_encrypt_failed", err.to_string()))?;
        Ok((payload_enc, key_fp))
    }

    async fn decrypt_payload(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        item_id: Uuid,
        payload_enc: &[u8],
    ) -> ServiceResult<EncryptedPayload> {
        let keys = self.vault_payload_keys(storage_id, vault_id).await?;
        self.open_payload(&keys, item_id, payload_enc)
    }

    /// The vault and the key its payloads open with, resolved once so a page
    /// of items does not look the vault up and unwrap its key per item.
    async fn vault_payload_keys(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
    ) -> ServiceResult<VaultPayloadKeys> {
        let vault = LocalVaultRepo::new(self.pool)
            .get_by_id(storage_id, vault_id)
            .await
            .map_err(|err| ServiceError::new("vault_lookup_failed", err.to_string()))?
            .ok_or_else(|| ServiceError::new("vault_not_found", "vault not found"))?;
        self.payload_keys_for_vault(vault)
    }

    fn payload_keys_for_vault(&self, vault: LocalVault) -> ServiceResult<VaultPayloadKeys> {
        let primary = if vault.kind == VaultKind::Shared {
            SecretKey::from_bytes(*self.master_key.as_bytes())
        } else {
            self.decrypt_vault_key(&vault)?
        };
        Ok(VaultPayloadKeys { vault, primary })
    }

    /// Decrypts one item's payload with its vault's keys. A shared vault that
    /// also wraps a vault key retries with it when the master key fails.
    fn open_payload(
        &self,
        keys: &VaultPayloadKeys,
        item_id: Uuid,
        payload_enc: &[u8],
    ) -> ServiceResult<EncryptedPayload> {
        let vault = &keys.vault;
        let opened =
            core_crypto::decrypt_payload_bytes(&keys.primary, vault.id, item_id, payload_enc);
        let bytes = match opened {
            Ok(bytes) => bytes,
            Err(_) if vault.kind == VaultKind::Shared && !vault.vault_key_enc.is_empty() => {
                let fallback = self.decrypt_vault_key(vault)?;
                core_crypto::decrypt_payload_bytes(&fallback, vault.id, item_id, payload_enc)
                    .map_err(|err| ServiceError::new("payload_decrypt_failed", err.to_string()))?
            }
            Err(err) => return Err(ServiceError::new("payload_decrypt_failed", err.to_string())),
        };
        // The plaintext bytes are wiped once parsed; the payload zeroizes itself.
        let bytes = Zeroizing::new(bytes);
        EncryptedPayload::from_bytes(&bytes).map_err(|err| {
            let kind = match &err {
                zann_core::PayloadError::UnsupportedPayloadVersion(_) => {
                    "unsupported_payload_version"
                }
                zann_core::PayloadError::InvalidJson(_) => "payload_decode_failed",
            };
            ServiceError::new(kind, err.to_string())
        })
    }

    pub async fn decrypt_payload_for_item(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        item_id: Uuid,
        payload_enc: &[u8],
    ) -> ServiceResult<EncryptedPayload> {
        self.decrypt_payload(storage_id, vault_id, item_id, payload_enc)
            .await
    }

    async fn payload_key_for_id(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
    ) -> ServiceResult<SecretKey> {
        Ok(self.vault_payload_keys(storage_id, vault_id).await?.primary)
    }

    fn payload_checksum(payload_enc: &[u8]) -> String {
        core_crypto::payload_checksum(payload_enc)
    }

    pub(crate) fn payloads_equal(
        prev: &EncryptedPayload,
        next: &EncryptedPayload,
    ) -> Result<bool, ServiceError> {
        let prev_value = serde_json::to_value(prev)
            .map_err(|err| ServiceError::new("payload_encode_failed", err.to_string()))?;
        let next_value = serde_json::to_value(next)
            .map_err(|err| ServiceError::new("payload_encode_failed", err.to_string()))?;
        Ok(prev_value == next_value)
    }

    pub async fn update_item_by_id(
        &self,
        storage_id: Uuid,
        item_id: Uuid,
        path: String,
        type_id: String,
        payload: EncryptedPayload,
    ) -> ServiceResult<Uuid> {
        if type_id != payload.type_id {
            return Err(ServiceError::new("item_type_mismatch", "invalid item type"));
        }
        let normalized_path = Self::normalize_path(&path)?;
        Self::validate_payload_size(&payload)?;
        let repo = LocalItemRepo::new(self.pool);
        let Some(item) = repo
            .get_by_id(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
        else {
            return Err(ServiceError::new("item_not_found", "item not found"));
        };
        self.update_item_snapshot(item, normalized_path, type_id, payload)
            .await
    }

    /// Preserve the exact snapshot across a read-modify-write. A competing edit
    /// must invalidate the commit instead of replacing the caller's baseline.
    async fn update_item_snapshot(
        &self,
        mut item: crate::local::LocalItem,
        normalized_path: String,
        type_id: String,
        payload: EncryptedPayload,
    ) -> ServiceResult<Uuid> {
        let storage_id = item.storage_id;
        let item_id = item.id;
        let repo = LocalItemRepo::new(self.pool);
        if item.deleted_at.is_some() {
            return Err(ServiceError::new("item_deleted", "item is deleted"));
        }
        if item.path != normalized_path {
            if let Some(existing) = repo
                .get_active_by_vault_path(storage_id, item.vault_id, &normalized_path)
                .await
                .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
            {
                if existing.id != item_id {
                    return Err(ServiceError::new(
                        "item_conflict",
                        "item with same path exists",
                    ));
                }
            }
        }
        let expected = item.clone();
        let prev_version = item.version;
        let prev_payload_enc = item.payload_enc.clone();
        let prev_checksum = item.checksum.clone();
        let prev_payload = self
            .decrypt_payload(storage_id, item.vault_id, item.id, &item.payload_enc)
            .await?;
        let now = Utc::now();
        let (payload_enc, key_fp) = self
            .encrypt_payload(storage_id, item.vault_id, item.id, &payload)
            .await?;
        item.payload_enc = payload_enc;
        item.checksum = Self::payload_checksum(&item.payload_enc);
        item.cache_key_fp = Some(key_fp);
        item.version = item.version.saturating_add(1);
        item.updated_at = now;
        item.name = Self::name_from_path(&normalized_path);
        item.path = normalized_path.clone();
        item.type_id = type_id;
        item.sync_status = SyncStatus::Modified;
        let history = if !Self::payloads_equal(&prev_payload, &payload)? {
            let (source, sync_status) = (HistorySource::Local, HistorySyncStatus::Pending);
            let history = LocalItemHistory {
                id: Uuid::now_v7(),
                storage_id,
                vault_id: item.vault_id,
                item_id: item.id,
                payload_enc: prev_payload_enc,
                checksum: prev_checksum,
                version: prev_version,
                change_type: ChangeType::Update,
                changed_by_email: "local".to_string(),
                changed_by_name: None,
                changed_by_device_id: None,
                changed_by_device_name: None,
                source,
                sync_status,
                created_at: now,
            };
            Some(history)
        } else {
            None
        };
        self.commit_item_edit(
            &expected,
            &item,
            history.as_ref(),
            Some(&LocalPendingChange {
                metadata: item.metadata.clone(),
                id: Uuid::now_v7(),
                storage_id,
                vault_id: item.vault_id,
                item_id: item.id,
                operation: ChangeType::Update,
                payload_enc: Some(item.payload_enc.clone()),
                checksum: Some(item.checksum.clone()),
                path: Some(item.path.clone()),
                name: Some(item.name.clone()),
                type_id: Some(item.type_id.clone()),
                base_seq: Some(prev_version),
                created_at: now,
            }),
        )
        .await?;
        Ok(item.id)
    }

    pub async fn restore_item_version(
        &self,
        storage_id: Uuid,
        item_id: Uuid,
        entry_id: Uuid,
        expected_checksum: &str,
    ) -> ServiceResult<()> {
        let repo = LocalItemRepo::new(self.pool);
        let Some(mut item) = repo
            .get_by_id(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
        else {
            return Err(ServiceError::new("item_not_found", "item not found"));
        };

        let history_repo = LocalItemHistoryRepo::new(self.pool);
        let history = history_repo
            .get_by_item_entry(storage_id, item_id, entry_id)
            .await
            .map_err(|err| ServiceError::new("history_get_failed", err.to_string()))?
            .ok_or_else(|| ServiceError::new("history_not_found", "history not found"))?;

        if history.checksum != expected_checksum || history.vault_id != item.vault_id {
            return Err(ServiceError::new(
                "history_changed",
                "The selected history version changed.",
            ));
        }
        if history.checksum == item.checksum {
            return Err(ServiceError::new("history_no_changes", "no changes"));
        }

        // Both the current item and the replacement must be understood before
        // writing history, replacing ciphertext, or publishing a pending edit.
        self.decrypt_payload(storage_id, item.vault_id, item.id, &item.payload_enc)
            .await?;
        let restored = self
            .decrypt_payload(storage_id, item.vault_id, item.id, &history.payload_enc)
            .await?;

        let expected = item.clone();
        let prev_version = item.version;
        let now = Utc::now();
        let (source, sync_status) = (HistorySource::Local, HistorySyncStatus::Pending);
        let history_snapshot = LocalItemHistory {
            id: Uuid::now_v7(),
            storage_id,
            vault_id: item.vault_id,
            item_id: item.id,
            payload_enc: item.payload_enc.clone(),
            checksum: item.checksum.clone(),
            version: prev_version,
            change_type: ChangeType::Restore,
            changed_by_email: "local".to_string(),
            changed_by_name: None,
            changed_by_device_id: None,
            changed_by_device_name: None,
            source,
            sync_status,
            created_at: now,
        };

        let key = self.payload_key_for_id(storage_id, item.vault_id).await?;
        let key_fp = Self::key_fingerprint(&key);
        item.type_id = restored.type_id.clone();
        item.payload_enc = history.payload_enc;
        item.checksum = history.checksum;
        item.cache_key_fp = Some(key_fp);
        item.version = item.version.saturating_add(1);
        item.updated_at = now;
        item.deleted_at = None;
        item.sync_status = SyncStatus::Modified;
        self.commit_item_edit(
            &expected,
            &item,
            Some(&history_snapshot),
            Some(&LocalPendingChange {
                metadata: item.metadata.clone(),
                id: Uuid::now_v7(),
                storage_id,
                vault_id: item.vault_id,
                item_id: item.id,
                operation: ChangeType::Update,
                payload_enc: Some(item.payload_enc.clone()),
                checksum: Some(item.checksum.clone()),
                path: Some(item.path.clone()),
                name: Some(item.name.clone()),
                type_id: Some(item.type_id.clone()),
                base_seq: Some(prev_version),
                created_at: now,
            }),
        )
        .await?;

        Ok(())
    }

    pub async fn restore_item(&self, storage_id: Uuid, item_id: Uuid) -> ServiceResult<()> {
        let repo = LocalItemRepo::new(self.pool);
        let Some(mut item) = repo
            .get_by_id(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
        else {
            return Err(ServiceError::new("item_not_found", "item not found"));
        };
        if item.deleted_at.is_none() {
            return Err(ServiceError::new("item_not_deleted", "item is not deleted"));
        }
        self.decrypt_payload(storage_id, item.vault_id, item.id, &item.payload_enc)
            .await?;
        let expected = item.clone();
        let pending_repo = PendingChangeRepo::new(self.pool);
        let pending = pending_repo
            .list_by_item(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("pending_change_failed", err.to_string()))?;
        let has_pending_create = pending
            .iter()
            .any(|change| change.operation == ChangeType::Create && change.base_seq.is_none());
        let was_local_only_delete = item.sync_status == SyncStatus::LocalDeleted;
        if let Some(existing) = repo
            .get_active_by_vault_path(storage_id, item.vault_id, &item.path)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
        {
            if existing.id != item.id {
                let updated_path = self
                    .unique_restored_path(storage_id, item.vault_id, item.id, &item.path)
                    .await?;
                item.path = updated_path;
                item.name = Self::name_from_path(&item.path);
            }
        }
        let prev_version = item.version;
        item.deleted_at = None;
        item.sync_status = SyncStatus::Modified;
        item.updated_at = Utc::now();
        item.version = item.version.saturating_add(1);
        if has_pending_create || was_local_only_delete {
            self.commit_item_edit(
                &expected,
                &item,
                None,
                Some(&LocalPendingChange {
                    metadata: item.metadata.clone(),
                    id: Uuid::now_v7(),
                    storage_id,
                    vault_id: item.vault_id,
                    item_id: item.id,
                    operation: ChangeType::Create,
                    payload_enc: Some(item.payload_enc.clone()),
                    checksum: Some(item.checksum.clone()),
                    path: Some(item.path.clone()),
                    name: Some(item.name.clone()),
                    type_id: Some(item.type_id.clone()),
                    base_seq: None,
                    created_at: item.updated_at,
                }),
            )
            .await?;
        } else {
            self.commit_item_edit(
                &expected,
                &item,
                None,
                Some(&LocalPendingChange {
                    metadata: item.metadata.clone(),
                    id: Uuid::now_v7(),
                    storage_id,
                    vault_id: item.vault_id,
                    item_id: item.id,
                    operation: ChangeType::Restore,
                    payload_enc: Some(item.payload_enc.clone()),
                    checksum: Some(item.checksum.clone()),
                    path: Some(item.path.clone()),
                    name: Some(item.name.clone()),
                    type_id: Some(item.type_id.clone()),
                    base_seq: Some(prev_version),
                    created_at: item.updated_at,
                }),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn purge_item(&self, storage_id: Uuid, item_id: Uuid) -> ServiceResult<()> {
        let repo = LocalItemRepo::new(self.pool);
        let Some(item) = repo
            .get_by_id(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?
        else {
            return Err(ServiceError::new("item_not_found", "item not found"));
        };
        if item.deleted_at.is_none() {
            return Err(ServiceError::new("item_not_deleted", "item is not deleted"));
        }
        let pending_repo = PendingChangeRepo::new(self.pool);
        let _ = pending_repo.delete_by_item(storage_id, item_id).await;
        repo.delete_by_id(storage_id, item_id)
            .await
            .map_err(|err| ServiceError::new("item_delete_failed", err.to_string()))?;
        Ok(())
    }

    pub async fn purge_trash(
        &self,
        storage_id: Uuid,
        older_than_days: Option<u32>,
    ) -> ServiceResult<usize> {
        let cutoff = older_than_days.map(|days| Utc::now() - ChronoDuration::days(days as i64));
        let pending_repo = PendingChangeRepo::new(self.pool);
        let pending = pending_repo
            .list_by_storage(storage_id)
            .await
            .map_err(|err| ServiceError::new("pending_change_failed", err.to_string()))?;
        let pending_items: std::collections::HashSet<Uuid> =
            pending.into_iter().map(|p| p.item_id).collect();

        let repo = LocalItemRepo::new(self.pool);
        let items = repo
            .list_deleted_before(storage_id, cutoff)
            .await
            .map_err(|err| ServiceError::new("item_lookup_failed", err.to_string()))?;

        let mut removed = 0usize;
        for item in items {
            if pending_items.contains(&item.id) {
                continue;
            }
            if repo.delete_by_id(storage_id, item.id).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

mod app;
mod browser;
mod item_list;
mod items;
mod passkey;
mod site_icon_sync;
mod site_icons;
pub use browser::{BrowserLoginPage, BrowserLoginSnapshot, BrowserReadError, BrowserRevision};
pub use site_icon_sync::AmbiguousSiteIconCommit;
mod storages;
mod vaults;

mod create_item;

mod item_batch;
pub use item_batch::PreparedItemBatch;
