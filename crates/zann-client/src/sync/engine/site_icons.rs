use std::collections::BTreeMap;

use zann_autofill::SiteUrl;
use zann_core::{
    api::site_icons::{self, SiteIconCommit, SiteIconExchange, SiteIconPacket, SiteIconPage},
    VaultEncryptionType, SITE_ICON_RGBA_BYTES,
};
use zann_crypto::{decrypt_blob, encrypt_blob, synced_site_icon_tag, EncryptedBlob};
use zeroize::Zeroizing;

use super::*;
use crate::sync::model::ResolvedSyncVault;

impl SyncEngine {
    pub(super) async fn sync_site_icons(
        &self,
        remote: &dyn SyncRemote,
        access: &SessionAccess,
        vault: &ResolvedSyncVault,
        operation: &SessionOperation,
    ) -> Result<bool, SyncError> {
        let stage = SyncStage::SiteIcons;
        let operation_id = operation.operation_id();
        let failure = |kind| SyncError::new(operation_id, kind, stage);
        let account = access
            .account_subject()
            .and_then(|subject| Uuid::parse_str(subject).ok())
            .filter(|account| !account.is_nil())
            .ok_or_else(|| failure(SyncErrorKind::AccountBindingRequired))?;
        let scope = vault.scope();
        let fingerprint = vault.payload_key().cache_key_fingerprint();
        let batch = self
            .local
            .prepare_site_icons(scope, fingerprint)
            .await
            .map_err(|error| map_store_error(operation_id, stage, error))?;
        if batch.after < 0 || batch.upload.len() > site_icons::PAGE_LIMIT {
            return Err(failure(SyncErrorKind::Local));
        }
        let encryption_type = match vault.plane() {
            VaultPlane::PersonalClient => VaultEncryptionType::Client,
            VaultPlane::SharedServer => VaultEncryptionType::Server,
        };
        let uploaded_hosts = batch.upload.keys().cloned().collect::<Vec<_>>();
        let upload = batch
            .upload
            .into_iter()
            .map(|(host, rgba)| seal_for_exchange(vault, account, host, rgba).map_err(failure))
            .collect::<Result<Vec<_>, _>>()?;
        let request = SiteIconExchange {
            vault_id: scope.vault_id(),
            encryption_type,
            after: batch.after,
            upload,
        };
        self.ensure_dispatchable(operation, stage)?;
        let timeout = request_timeout(operation, stage)?.min(Duration::from_secs(5));
        let page = await_remote(
            operation,
            stage,
            remote.exchange_site_icons(access, &request, timeout),
        )
        .await?;
        let (next, downloaded) = open_page(vault, account, request.after, page).map_err(failure)?;
        let changed = !downloaded.is_empty();
        if changed || !uploaded_hosts.is_empty() {
            self.ensure_dispatchable(operation, stage)?;
            let commit = SiteIconCommit {
                after: request.after,
                next,
                uploaded_hosts,
                downloaded,
            };
            tokio::spawn(Arc::clone(&self.local).commit_site_icons(
                scope,
                fingerprint.to_owned(),
                commit,
            ))
            .await
            .map_err(|_| failure(SyncErrorKind::CommitOutcomeUnknown))?
            .map_err(|error| map_store_error(operation_id, stage, error))?;
        }
        Ok(changed)
    }
}

fn seal_for_exchange(
    vault: &ResolvedSyncVault,
    account: Uuid,
    host: String,
    rgba: Vec<u8>,
) -> Result<SiteIconPacket, SyncErrorKind> {
    if rgba.len() != SITE_ICON_RGBA_BYTES || !SiteUrl::is_canonical_host(&host) {
        return Err(SyncErrorKind::Local);
    }
    match vault.plane() {
        VaultPlane::SharedServer => Ok(SiteIconPacket::Shared { host, rgba }),
        VaultPlane::PersonalClient => {
            let key = vault.payload_key().expose();
            let tag = synced_site_icon_tag(key, account, vault.scope().vault_id(), &host);
            let plaintext = Zeroizing::new(site_icons::pack(&host, &rgba));
            let sealed = encrypt_blob(key, &plaintext, tag.as_bytes())
                .map_err(|_| SyncErrorKind::Crypto)?
                .to_bytes();
            Ok(SiteIconPacket::Personal { tag, sealed })
        }
    }
}

fn open_page(
    vault: &ResolvedSyncVault,
    account: Uuid,
    after: i64,
    page: SiteIconPage,
) -> Result<(i64, site_icons::SiteIconRasters), SyncErrorKind> {
    if page.icons.len() > site_icons::PAGE_LIMIT {
        return Err(SyncErrorKind::Protocol);
    }
    let mut next = after;
    let mut icons = BTreeMap::new();
    for entry in page.icons {
        if entry.seq <= next {
            return Err(SyncErrorKind::Protocol);
        }
        let (host, rgba) = match (vault.plane(), entry.icon) {
            (VaultPlane::SharedServer, SiteIconPacket::Shared { host, rgba }) => (host, rgba),
            (VaultPlane::PersonalClient, SiteIconPacket::Personal { tag, sealed })
                if site_icons::valid_tag(&tag) && sealed.len() <= site_icons::MAX_SEALED_BYTES =>
            {
                let blob = EncryptedBlob::from_bytes(&sealed).map_err(|_| SyncErrorKind::Crypto)?;
                let key = vault.payload_key().expose();
                let plaintext = Zeroizing::new(
                    decrypt_blob(key, &blob, tag.as_bytes()).map_err(|_| SyncErrorKind::Crypto)?,
                );
                let (host, rgba) = site_icons::unpack(&plaintext).ok_or(SyncErrorKind::Protocol)?;
                if synced_site_icon_tag(key, account, vault.scope().vault_id(), host) != tag {
                    return Err(SyncErrorKind::Crypto);
                }
                (host.to_owned(), rgba.to_vec())
            }
            _ => return Err(SyncErrorKind::Protocol),
        };
        if rgba.len() != SITE_ICON_RGBA_BYTES
            || !SiteUrl::is_canonical_host(&host)
            || icons.insert(host, rgba).is_some()
        {
            return Err(SyncErrorKind::Protocol);
        }
        next = entry.seq;
    }
    Ok((next, icons))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::model::{SyncScope, VaultPayloadKey};
    use zann_core::api::site_icons::SequencedSiteIcon;

    #[test]
    fn personal_icons_are_authenticated_to_the_account_and_vault() {
        let storage = Uuid::new_v4();
        let key = [7; 32];
        let make_vault = |id| {
            ResolvedSyncVault::new(
                SyncScope::new(storage, id).unwrap(),
                VaultPlane::PersonalClient,
                VaultPayloadKey::from_bytes(key),
            )
        };
        let vault = make_vault(Uuid::new_v4());
        let other_vault = make_vault(Uuid::new_v4());
        let account = Uuid::new_v4();
        let host = "login.example.test";
        let pixels = vec![255; SITE_ICON_RGBA_BYTES];
        let response = || SiteIconPage {
            icons: vec![SequencedSiteIcon {
                seq: 1,
                icon: seal_for_exchange(&vault, account, host.into(), pixels.clone()).unwrap(),
            }],
        };
        assert_eq!(
            open_page(&vault, account, 0, response()).unwrap(),
            (1, BTreeMap::from([(host.into(), pixels.clone())]))
        );
        assert_eq!(
            open_page(&vault, Uuid::new_v4(), 0, response()).unwrap_err(),
            SyncErrorKind::Crypto
        );
        assert_eq!(
            open_page(&other_vault, account, 0, response()).unwrap_err(),
            SyncErrorKind::Crypto
        );
        assert_eq!(
            open_page(&vault, account, 1, response()).unwrap_err(),
            SyncErrorKind::Protocol
        );
    }
}
