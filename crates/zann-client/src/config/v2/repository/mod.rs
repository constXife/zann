use super::*;

impl ConfigRepository {
    pub fn new(paths: ClientPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &ClientPaths {
        &self.paths
    }

    pub fn initialize(
        &self,
        credential_store: &dyn CredentialStore,
    ) -> Result<ConfigSnapshot, ConfigError> {
        self.validate_existing_replica_format()?;
        ensure_config_root(self.paths.root())?;
        if validate_regular_file_if_exists(&self.paths.credential_transaction_journal())? {
            let _recovery = self.reconcile_credentials(credential_store)?;
        }
        let _credential_operation = self.credential_operation_lock()?;
        let _lock = self.exclusive_lock()?;
        let primary_path = self.paths.config();
        if validate_regular_file_if_exists(&primary_path)? {
            let bytes = read_file(&primary_path, "read config")?;
            let config = parse_config(&primary_path, &bytes)?;
            return Ok(ConfigSnapshot { config });
        }
        self.ensure_no_pending_auth_operation_locked()?;
        self.ensure_no_unrecovered_backup()?;
        let config = ConfigV2::empty();
        let bytes = serialize_config(&config)?;
        atomic_write(&primary_path, &bytes)?;
        Ok(ConfigSnapshot { config })
    }

    pub(in crate::config::v2) fn ensure_no_unrecovered_backup(&self) -> Result<(), ConfigError> {
        let backup_path = self.paths.backup();
        if !validate_regular_file_if_exists(&backup_path)? {
            return Ok(());
        }
        let bytes = read_file(&backup_path, "read config backup")?;
        let backup = parse_config(&backup_path, &bytes)?;
        Err(ConfigError::RecoveryRequired {
            path: backup_path,
            revision: backup.revision,
        })
    }

    pub fn snapshot(&self) -> Result<ConfigSnapshot, ConfigError> {
        let _lock = self.exclusive_lock()?;
        let config = self.read_primary()?;
        Ok(ConfigSnapshot { config })
    }
}

mod auth_intent;
mod connection_remove;
mod connections;
mod credential_remove;
mod credential_transaction;
mod credentials;
mod generation;
mod intent_recovery;
mod locks;
mod login_commit;
#[cfg(feature = "remote")]
mod replica;
mod restore;
