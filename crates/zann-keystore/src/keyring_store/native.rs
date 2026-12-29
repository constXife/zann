//! Build entries directly in the native store. Avoid a process-wide default
//! that could be changed by another consumer of keyring-core.
use super::{legacy_backend_entry, map_error, BackendEntry, KeyringBackend, KeystoreError};
use keyring_core::{api::CredentialStoreApi, Entry};
use std::collections::HashMap;

#[cfg(target_os = "macos")]
use apple_native_keyring_store::keychain::Store;
#[cfg(target_os = "windows")]
use windows_native_keyring_store::Store;
#[cfg(target_os = "linux")]
use zbus_secret_service_keyring_store::Store;

pub(super) struct OsKeyringBackend;

fn build_entry(
    store: &dyn CredentialStoreApi,
    identity: &BackendEntry,
) -> keyring_core::Result<Entry> {
    let modifiers = identity
        .target
        .as_deref()
        .map(|target| HashMap::from([("target", target)]));
    store.build(&identity.service, &identity.account, modifiers.as_ref())
}

fn native_entry(identity: &BackendEntry) -> keyring_core::Result<Entry> {
    build_entry(Store::new()?.as_ref(), identity)
}

impl KeyringBackend for OsKeyringBackend {
    fn set_password(&self, entry: &BackendEntry, password: &str) -> keyring_core::Result<()> {
        native_entry(entry)?.set_password(password)
    }

    fn get_password(&self, entry: &BackendEntry) -> keyring_core::Result<String> {
        native_entry(entry)?.get_password()
    }

    fn delete_password(&self, entry: &BackendEntry) -> keyring_core::Result<()> {
        native_entry(entry)?.delete_credential()
    }

    fn get_legacy_password(&self, service: &str, account: &str) -> Result<String, KeystoreError> {
        let entry = native_entry(&legacy_backend_entry(service, account)).map_err(map_error)?;
        #[cfg(target_os = "windows")]
        {
            // Credential Manager matches targets case-insensitively. Verify
            // the actual stored identity on both sides of the secret read.
            let check_identity = || {
                let attributes = entry.get_attributes().map_err(map_error)?;
                check_windows_attributes(service, account, &attributes)
            };
            check_identity()?;
            let mut secret = zeroize::Zeroizing::new(entry.get_password().map_err(map_error)?);
            check_identity()?;
            Ok(std::mem::take(&mut *secret))
        }
        #[cfg(not(target_os = "windows"))]
        entry.get_password().map_err(map_error)
    }
}

#[cfg(any(target_os = "windows", test))]
fn check_windows_attributes(
    service: &str,
    account: &str,
    attributes: &HashMap<String, String>,
) -> Result<(), KeystoreError> {
    let target = attributes
        .get("target_name")
        .ok_or(KeystoreError::InvalidNamespace)?;
    let user = attributes
        .get("username")
        .ok_or(KeystoreError::InvalidNamespace)?;
    super::validate_windows_legacy_identity(service, account, target, user)
}

#[cfg(test)]
mod tests {
    use super::super::{generic_backend_entry, GenericNamespaceStrategy};
    use super::*;

    #[test]
    fn generic_and_legacy_entries_keep_distinct_service_account_pairs() {
        let store = keyring_core::mock::Store::new().unwrap();
        for identity in [
            generic_backend_entry(
                "service",
                "account",
                GenericNamespaceStrategy::VersionedService,
            ),
            legacy_backend_entry("service", "account"),
        ] {
            let entry = build_entry(store.as_ref(), &identity).unwrap();
            assert_eq!(
                entry.get_specifiers(),
                Some((identity.service.clone(), identity.account.clone()))
            );
            #[cfg(target_os = "macos")]
            assert_eq!(
                native_entry(&identity).unwrap().get_specifiers(),
                entry.get_specifiers()
            );
        }
    }

    #[test]
    fn windows_legacy_metadata_must_be_complete_and_exact() {
        let mut attributes = HashMap::from([("target_name".into(), "User.service".into())]);
        assert!(check_windows_attributes("service", "User", &attributes).is_err());
        attributes.insert("username".into(), "User".into());
        check_windows_attributes("service", "User", &attributes).unwrap();
        assert!(check_windows_attributes("service", "user", &attributes).is_err());
        attributes.remove("target_name");
        assert!(check_windows_attributes("service", "User", &attributes).is_err());
    }
}
