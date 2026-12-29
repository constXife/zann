use super::*;
use crate::local::{LocalItem, LocalProjectionReadError};

#[derive(Debug, thiserror::Error)]
pub enum BrowserReadError {
    #[error("browser page query failed")]
    Database(#[from] sqlx_core::Error),
    #[error("browser item read failed")]
    Item(#[from] LocalProjectionReadError),
    #[error("browser payload read failed")]
    Payload(#[from] ServiceError),
}

#[derive(Clone, Copy)]
pub struct BrowserRevision {
    pub epoch: Uuid,
    pub seq: i64,
    pub oldest: i64,
}

/// One read transaction binds the journal head, the key and both incremental
/// and candidate reads. No SQLite snapshot lives across a browser callback.
pub struct BrowserLoginPage<'a> {
    service: &'a LocalServices<'a>,
    tx: sqlx_core::transaction::Transaction<'static, sqlx_sqlite::Sqlite>,
    keys: VaultPayloadKeys,
    pub revision: BrowserRevision,
}

impl BrowserLoginPage<'_> {
    pub async fn changes(&mut self, since: i64) -> Result<Vec<(i64, Uuid)>, BrowserReadError> {
        let vault = &self.keys.vault;
        let rows = sqlx_core::query_as::query_as(
            "SELECT seq, item_id FROM browser_login_changes
             WHERE storage_id = ? AND vault_id = ? AND seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(vault.storage_id)
        .bind(vault.id)
        .bind(since)
        .bind(i64::from(zann_core::BROWSER_PAGE_LIMIT))
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows)
    }

    pub async fn scan(
        &mut self,
        after: Option<Uuid>,
    ) -> Result<(Vec<LocalItem>, Option<Uuid>), BrowserReadError> {
        let vault = &self.keys.vault;
        let mut rows =
            LocalItemRepo::browser_logins_in(&mut self.tx, vault.storage_id, vault.id, after, None)
                .await?;
        let next = if rows.len() > zann_core::BROWSER_PAGE_LIMIT as usize {
            rows.pop();
            rows.last().map(|row| row.id)
        } else {
            None
        };
        Ok((rows, next))
    }

    pub async fn select(&mut self, ids: &[Uuid]) -> Result<Vec<LocalItem>, BrowserReadError> {
        let vault = &self.keys.vault;
        Ok(LocalItemRepo::browser_logins_in(
            &mut self.tx,
            vault.storage_id,
            vault.id,
            None,
            Some(ids),
        )
        .await?)
    }

    pub async fn finish(self) -> Result<(), BrowserReadError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// A synced rewrap must invalidate matches even if no item changed.
    pub fn key_revision(&self) -> (VaultKind, KeyWrapType, String) {
        let vault = &self.keys.vault;
        (
            vault.kind,
            vault.key_wrap_type,
            core_crypto::payload_checksum(&vault.vault_key_enc),
        )
    }

    pub fn open(&self, row: &LocalItem) -> ServiceResult<EncryptedPayload> {
        let vault = &self.keys.vault;
        if row.storage_id != vault.storage_id || row.vault_id != vault.id {
            return Err(ServiceError::new(
                "vault_mismatch",
                "login outside selected vault",
            ));
        }
        self.service
            .open_payload(&self.keys, row.id, &row.payload_enc)
    }
}

/// Acquire the connection and validate the snapshot before asking the
/// session for an account key. A blocked pool must never pin the key.
pub struct BrowserLoginSnapshot {
    tx: sqlx_core::transaction::Transaction<'static, sqlx_sqlite::Sqlite>,
    selected: LocalVault,
    revision: BrowserRevision,
}

impl crate::ExistingSqliteDatabase {
    pub async fn browser_login_snapshot(
        &self,
        storage: Uuid,
        vault: Uuid,
    ) -> Result<BrowserLoginSnapshot, BrowserReadError> {
        let mut tx = self.pool.begin().await?;
        let selected = LocalVaultRepo::get_by_id_in_bounded(&mut tx, storage, vault)
            .await?
            .ok_or_else(|| ServiceError::new("vault_not_found", "vault not found"))?;
        let (epoch, seq, oldest, identity): (_, _, _, Option<Vec<u8>>) =
            sqlx_core::query_as::query_as(
                "SELECT epoch, seq, (SELECT MIN(seq) FROM browser_login_changes
              WHERE storage_id = ? AND vault_id = ?),
             (SELECT CASE WHEN typeof(instance_uuid) = 'blob' AND length(instance_uuid) = 16
                     THEN instance_uuid END FROM local_database_identity WHERE singleton = 1)
             FROM browser_login_changes WHERE storage_id = ? AND vault_id = ?
             ORDER BY seq DESC LIMIT 1",
            )
            .bind(storage)
            .bind(vault)
            .bind(storage)
            .bind(vault)
            .fetch_one(&mut *tx)
            .await?;
        if identity.as_deref() != Some(self.instance_id().0.as_slice()) {
            return Err(
                crate::invalid_sqlite_location("SQLite logical database identity changed").into(),
            );
        }
        Ok(BrowserLoginSnapshot {
            tx,
            selected,
            revision: BrowserRevision { epoch, seq, oldest },
        })
    }
}

impl LocalServices<'_> {
    pub fn browser_login_page(
        &self,
        snapshot: BrowserLoginSnapshot,
    ) -> ServiceResult<BrowserLoginPage<'_>> {
        Ok(BrowserLoginPage {
            service: self,
            tx: snapshot.tx,
            keys: self.payload_keys_for_vault(snapshot.selected)?,
            revision: snapshot.revision,
        })
    }

    /// Website linking never renames, moves, or changes the type of a login.
    pub async fn update_login_payload(
        &self,
        item: crate::local::LocalItem,
        payload: EncryptedPayload,
    ) -> ServiceResult<()> {
        if item.type_id != "login" || payload.type_id != item.type_id {
            return Err(ServiceError::new("item_type_mismatch", "invalid item type"));
        }
        Self::validate_payload_size(&payload)?;
        let path = item.path.clone();
        self.update_item_snapshot(item, path, "login".into(), payload)
            .await?;
        Ok(())
    }
}
