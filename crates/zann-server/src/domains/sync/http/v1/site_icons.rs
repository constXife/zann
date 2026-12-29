//! Read-authorized, account-private replication of decorative site icons.
use std::collections::BTreeMap;

use axum::{extract::State, response::IntoResponse, Extension, Json};
use sqlx_core::{query_as::query_as, query_scalar::query_scalar};
use uuid::Uuid;
use zann_autofill::SiteUrl;
use zann_core::{
    api::site_icons::{self, SequencedSiteIcon, SiteIconExchange, SiteIconPacket, SiteIconPage},
    CachePolicy, Identity, VaultEncryptionType, VaultKind, SITE_ICON_RGBA_BYTES,
};
use zann_crypto::{
    decrypt_blob, decrypt_vault_key, encrypt_blob, synced_site_icon_tag, EncryptedBlob, SecretKey,
};
use zeroize::Zeroizing;

use crate::app::AppState;
use crate::domains::sync::service::{prepare_sync, SyncError};

use super::handlers::map_sync_error;

pub(super) async fn exchange(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(request): Json<SiteIconExchange>,
) -> impl IntoResponse {
    match exchange_for_account(&state, &identity, request).await {
        Ok(page) => Json(page).into_response(),
        Err(error) => map_sync_error(error),
    }
}

async fn exchange_for_account(
    state: &AppState,
    identity: &Identity,
    request: SiteIconExchange,
) -> Result<SiteIconPage, SyncError> {
    if identity.service_account_id.is_some() || identity.user_id.is_nil() {
        return Err(SyncError::ForbiddenNoBody);
    }
    if request.after < 0 || request.upload.len() > site_icons::PAGE_LIMIT {
        return Err(SyncError::BadRequest("invalid_site_icon_page"));
    }
    let (kind, resource) = match request.encryption_type {
        VaultEncryptionType::Client => (VaultKind::Personal, "sync/pull"),
        VaultEncryptionType::Server => (VaultKind::Shared, "sync/shared/pull"),
    };
    let vault = prepare_sync(state, identity, request.vault_id, "read", resource)
        .await?
        .vault;
    if vault.kind != kind
        || vault.encryption_type != request.encryption_type
        || vault.cache_policy != CachePolicy::Full
    {
        return Err(SyncError::BadRequest("invalid_site_icon_vault"));
    }
    let server_key = match kind {
        VaultKind::Personal => None,
        VaultKind::Shared => {
            let smk = state
                .server_master_key
                .as_deref()
                .ok_or(SyncError::Internal("smk_missing"))?;
            Some(decrypt_vault_key(smk, vault.id, &vault.vault_key_enc).map_err(crypto_error)?)
        }
    };
    let server_key = server_key.as_ref();
    let account = identity.user_id;
    let mut uploads = BTreeMap::new();
    for packet in request.upload {
        let (tag, sealed) = encode_for_storage(server_key, account, vault.id, packet)?;
        if uploads.insert(tag, sealed).is_some() {
            return Err(SyncError::BadRequest("duplicate_site_icon"));
        }
    }
    if !uploads.is_empty() {
        publish(state, account, vault.id, uploads).await?;
    }
    let rows: Vec<(i64, String, Vec<u8>)> = query_as(
        "SELECT seq, host_tag, sealed FROM account_site_icons
         WHERE user_id=$1 AND vault_id=$2 AND seq>$3 ORDER BY seq LIMIT $4",
    )
    .bind(account)
    .bind(vault.id)
    .bind(request.after)
    .bind(site_icons::PAGE_LIMIT as i64)
    .fetch_all(&state.db)
    .await
    .map_err(database_error)?;
    let icons = rows
        .into_iter()
        .map(|(seq, tag, sealed)| {
            let icon = match server_key {
                None => SiteIconPacket::Personal { tag, sealed },
                Some(key) => {
                    let blob = EncryptedBlob::from_bytes(&sealed).map_err(crypto_error)?;
                    let plaintext = Zeroizing::new(
                        decrypt_blob(key, &blob, tag.as_bytes()).map_err(crypto_error)?,
                    );
                    let (host, rgba) = site_icons::unpack(&plaintext)
                        .ok_or(SyncError::Internal("site_icon_open"))?;
                    if synced_site_icon_tag(key, account, vault.id, host) != tag {
                        return Err(SyncError::Internal("site_icon_open"));
                    }
                    SiteIconPacket::Shared {
                        host: host.to_owned(),
                        rgba: rgba.to_vec(),
                    }
                }
            };
            Ok(SequencedSiteIcon { seq, icon })
        })
        .collect::<Result<_, SyncError>>()?;
    Ok(SiteIconPage { icons })
}

fn encode_for_storage(
    server_key: Option<&SecretKey>,
    account: Uuid,
    vault: Uuid,
    packet: SiteIconPacket,
) -> Result<(String, Vec<u8>), SyncError> {
    match (server_key, packet) {
        (None, SiteIconPacket::Personal { tag, sealed })
            if site_icons::valid_tag(&tag)
                && (SITE_ICON_RGBA_BYTES + 1..=site_icons::MAX_SEALED_BYTES)
                    .contains(&sealed.len())
                && EncryptedBlob::from_bytes(&sealed).is_ok() =>
        {
            Ok((tag, sealed))
        }
        (Some(key), SiteIconPacket::Shared { host, rgba })
            if rgba.len() == SITE_ICON_RGBA_BYTES && SiteUrl::is_canonical_host(&host) =>
        {
            let tag = synced_site_icon_tag(key, account, vault, &host);
            let plaintext = Zeroizing::new(site_icons::pack(&host, &rgba));
            let sealed = encrypt_blob(key, &plaintext, tag.as_bytes()).map_err(crypto_error)?;
            Ok((tag, sealed.to_bytes()))
        }
        _ => Err(SyncError::BadRequest("invalid_site_icon")),
    }
}

async fn publish(
    state: &AppState,
    account: Uuid,
    vault: Uuid,
    uploads: BTreeMap<String, Vec<u8>>,
) -> Result<(), SyncError> {
    let mut tx = state.db.begin().await.map_err(database_error)?;
    // Allocate sequence numbers only while holding the account lock. A
    // reader cannot advance past an older concurrent commit for that account.
    query_scalar::<_, Uuid>("SELECT id FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE")
        .bind(account)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?
        .ok_or(SyncError::ForbiddenNoBody)?;
    let (tags, sealed): (Vec<String>, Vec<Vec<u8>>) = uploads.into_iter().unzip();
    let added: i64 = query_scalar(
        "SELECT count(*) FROM unnest($3::text[]) AS upload(tag)
         WHERE NOT EXISTS (SELECT 1 FROM account_site_icons
           WHERE user_id=$1 AND vault_id=$2 AND host_tag=upload.tag)",
    )
    .bind(account)
    .bind(vault)
    .bind(&tags)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_error)?;
    if added > 0 {
        let count: i64 = query_scalar(
            "SELECT count(*) FROM account_site_icons WHERE user_id=$1 AND vault_id=$2",
        )
        .bind(account)
        .bind(vault)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_error)?;
        if count + added > site_icons::MAX_ICONS_PER_VAULT {
            return Err(SyncError::PayloadTooLarge("site_icon_quota"));
        }
        sqlx_core::query::query(
            "INSERT INTO account_site_icons (user_id, vault_id, host_tag, sealed)
             SELECT $1, $2, tag, sealed FROM unnest($3::text[], $4::bytea[]) AS upload(tag,sealed)
             ON CONFLICT (user_id, vault_id, host_tag) DO NOTHING",
        )
        .bind(account)
        .bind(vault)
        .bind(tags)
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    }
    tx.commit().await.map_err(database_error)?;
    Ok(())
}

fn database_error(error: sqlx_core::Error) -> SyncError {
    tracing::error!(error = %error, "Account site icon database operation failed");
    SyncError::DbError
}

fn crypto_error(error: impl std::fmt::Display) -> SyncError {
    tracing::error!(error = %error, "Account site icon envelope operation failed");
    SyncError::Internal("site_icon_crypto")
}
