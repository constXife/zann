use super::*;
use zann_core::api::site_icons::{SiteIconBatch, SiteIconCommit};
use zann_db::services::{AmbiguousSiteIconCommit, LocalServices};

impl SqliteSyncStore {
    pub(super) async fn load_site_icon_batch(
        &self,
        scope: SyncScope,
        fingerprint: &str,
    ) -> Result<SiteIconBatch, SyncStoreError> {
        let generation = self
            .bound()?
            .generation
            .as_ref()
            .ok_or_else(|| store_error(SyncStoreErrorKind::StaleCheckpoint))?;
        let _lease = self
            .config
            .acquire_sync_commit_lease(generation)
            .await
            .map_err(map_config_lease_error)?;
        self.ensure_scope(scope).await?;
        LocalServices::new(self.database.pool(), &self.master_key)
            .prepare_site_icon_batch(scope.storage_id(), scope.vault_id(), fingerprint)
            .await
            .map_err(icon_store_error)
    }

    pub(super) async fn apply_site_icon_batch(
        &self,
        scope: SyncScope,
        fingerprint: &str,
        commit: SiteIconCommit,
    ) -> Result<(), SyncStoreError> {
        let generation = self
            .bound()?
            .generation
            .as_ref()
            .ok_or_else(|| store_error(SyncStoreErrorKind::StaleCheckpoint))?;
        let _lease = self
            .config
            .acquire_sync_commit_lease(generation)
            .await
            .map_err(map_config_lease_error)?;
        self.ensure_scope(scope).await?;
        LocalServices::new(self.database.pool(), &self.master_key)
            .commit_site_icon_batch(scope.storage_id(), scope.vault_id(), fingerprint, commit)
            .await
            .map_err(icon_store_error)?;
        self.database
            .verify_identity()
            .await
            .map_err(|_| store_error(SyncStoreErrorKind::CommitOutcomeUnknown))?;
        Ok(())
    }
}

fn icon_store_error(source: Box<dyn std::error::Error + Send + Sync>) -> SyncStoreError {
    // Preserve the originating SQLite or crypto error behind the redacted SPI.
    #[derive(Debug)]
    struct IconStoreError(Box<dyn std::error::Error + Send + Sync>);
    impl std::fmt::Display for IconStoreError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.0)
        }
    }
    impl std::error::Error for IconStoreError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }
    let kind = if source.is::<AmbiguousSiteIconCommit>() {
        SyncStoreErrorKind::CommitOutcomeUnknown
    } else {
        SyncStoreErrorKind::Internal
    };
    store_error(kind).with_source(IconStoreError(source))
}
