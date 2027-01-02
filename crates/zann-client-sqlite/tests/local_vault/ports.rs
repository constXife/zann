//! A shell-composed vault: every platform port is injected, and the database
//! path is the shell's own native path rather than a SQLite URI.

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};

use crate::support::CanonicalTempDir;
use zann_client::config::{CredentialId, CredentialPortError, CredentialSecret, CredentialStore};
use zann_client_sqlite::local_vault::{open_vault_at_path, LocalVaultPorts};
use zann_keystore::{UnsupportedAuthenticator, UnsupportedKeystore};

#[derive(Default)]
struct MemoryCredentials(Mutex<BTreeMap<String, String>>);

impl MemoryCredentials {
    fn secrets(&self) -> Vec<String> {
        let mut secrets: Vec<_> = self.0.lock().unwrap().values().cloned().collect();
        secrets.sort();
        secrets
    }
}

impl CredentialStore for MemoryCredentials {
    fn put(&self, id: &CredentialId, secret: &CredentialSecret) -> Result<(), CredentialPortError> {
        self.0
            .lock()
            .unwrap()
            .insert(id.as_str().to_owned(), secret.expose_secret().to_owned());
        Ok(())
    }

    fn get(&self, id: &CredentialId) -> Result<Option<CredentialSecret>, CredentialPortError> {
        self.0
            .lock()
            .unwrap()
            .get(id.as_str())
            .map(|secret| CredentialSecret::new(secret.clone()))
            .transpose()
            .map_err(|error| CredentialPortError::new(error.to_string()))
    }

    fn delete(&self, id: &CredentialId) -> Result<(), CredentialPortError> {
        self.0.lock().unwrap().remove(id.as_str());
        Ok(())
    }
}

#[cfg(unix)]
#[test]
fn injected_credential_ports_open_a_vault_under_a_symlinked_container() {
    let temp = CanonicalTempDir::new();
    let container = temp.join("container");
    fs::create_dir_all(container.join("vault")).expect("container");
    std::os::unix::fs::symlink(&container, temp.join("container-link")).expect("symlink");
    let credentials = Arc::new(MemoryCredentials::default());
    let ports = LocalVaultPorts {
        backup_keys: Arc::new(zann_keystore::UnsupportedBiometricKeys),
        keystore: Arc::new(UnsupportedKeystore),
        authenticator: Arc::new(UnsupportedAuthenticator),
        credentials: credentials.clone(),
    };

    let core = open_vault_at_path(&temp.join("container-link/vault/local.sqlite"), ports)
        .expect("open through the symlinked container");
    assert!(
        core.initialize_master_password("new device password".into())
            .expect("device password is independent of server auth")
            .unlocked
    );
    assert!(core.app_status().expect("status").initialized);
    assert!(credentials.secrets().is_empty());
    assert!(container.join("vault/client-config.json").is_file());
}
