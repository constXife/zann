//! Projection, migration and checkpoint for the account-private icon exchange.
use super::site_icons::{icon_host_aad, seal_icon_host};
use super::{LocalItemRepo, LocalServices, Uuid, VaultPayloadKeys};
use sqlx_core::{query::query, query_as::query_as, query_scalar::query_scalar};
use zann_autofill::{LoginMatcher, SiteUrl};
use zann_core::{
    api::site_icons::{SiteIconBatch, SiteIconCommit, PAGE_LIMIT},
    SITE_ICON_RGBA_BYTES,
};
use zann_crypto::{decrypt_blob, encrypt_blob, site_icon_tag, EncryptedBlob};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
#[error("site icon transaction outcome is unknown")]
pub struct AmbiguousSiteIconCommit(#[source] sqlx_core::Error);

impl LocalServices<'_> {
    pub async fn prepare_site_icon_batch(
        &self,
        storage: Uuid,
        vault: Uuid,
        fingerprint: &str,
    ) -> Result<SiteIconBatch, Error> {
        let keys = self.vault_payload_keys(storage, vault).await?;
        if keys.vault.cache_key_fp.as_deref() != Some(fingerprint)
            || Self::key_fingerprint(&keys.primary) != fingerprint
        {
            return Err("stale site icon key binding".into());
        }
        self.migrate_site_icon_page(storage, vault, fingerprint, &keys)
            .await?;
        let after =
            query_scalar("SELECT remote_seq FROM site_icon_sync WHERE storage_id=? AND vault_id=?")
                .bind(storage)
                .bind(vault)
                .fetch_optional(self.pool)
                .await?
                .unwrap_or(0);
        let rows: Vec<(String, Vec<u8>, Vec<u8>)> = query_as(
            "SELECT host_tag,host_enc,pixels_enc FROM site_icons
             WHERE storage_id=? AND vault_id=? AND published=0 AND host_enc IS NOT NULL
             ORDER BY host_tag LIMIT ?",
        )
        .bind(storage)
        .bind(vault)
        .bind(PAGE_LIMIT as i64)
        .fetch_all(self.pool)
        .await?;
        let mut upload = std::collections::BTreeMap::new();
        for (tag, host_enc, pixels_enc) in rows {
            let host = Zeroizing::new(decrypt_blob(
                &keys.primary,
                &EncryptedBlob::from_bytes(&host_enc)?,
                &icon_host_aad(&tag),
            )?);
            let host = std::str::from_utf8(&host)?;
            let pixels = decrypt_blob(
                &keys.primary,
                &EncryptedBlob::from_bytes(&pixels_enc)?,
                tag.as_bytes(),
            )?;
            if !SiteUrl::is_canonical_host(host)
                || site_icon_tag(&keys.primary, storage, vault, host) != tag
                || pixels.len() != SITE_ICON_RGBA_BYTES
            {
                return Err("invalid cached site icon".into());
            }
            upload.insert(host.to_owned(), pixels);
        }
        Ok(SiteIconBatch { after, upload })
    }

    async fn migrate_site_icon_page(
        &self,
        storage: Uuid,
        vault: Uuid,
        fingerprint: &str,
        keys: &VaultPayloadKeys,
    ) -> Result<(), Error> {
        let checkpoint: Option<(Option<Uuid>, bool)> = query_as(
            "SELECT legacy_after,legacy_done FROM site_icon_sync WHERE storage_id=? AND vault_id=?",
        )
        .bind(storage)
        .bind(vault)
        .fetch_optional(self.pool)
        .await?;
        if checkpoint.is_some_and(|(_, done)| done) {
            return Ok(());
        }
        let after = checkpoint.and_then(|(after, _)| after);
        let has_legacy: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM site_icons
             WHERE storage_id=? AND vault_id=? AND host_enc IS NULL)",
        )
        .bind(storage)
        .bind(vault)
        .fetch_one(self.pool)
        .await?;
        let mut page = if has_legacy {
            LocalItemRepo::new(self.pool)
                .browser_login_page(storage, vault, after)
                .await?
        } else {
            Vec::new()
        };
        let done = page.len() <= zann_core::BROWSER_PAGE_LIMIT as usize;
        if !done {
            page.pop();
        }
        let next = page.last().map(|item| item.id);
        let mut tags = std::collections::BTreeMap::new();
        for row in page {
            let payload = self.open_payload(keys, row.id, &row.payload_enc)?;
            if let Ok(site) = LoginMatcher::login_site(&payload) {
                let tag = site_icon_tag(&keys.primary, storage, vault, site.host());
                let host_enc = seal_icon_host(&keys.primary, &tag, site.host())?;
                tags.insert(tag, host_enc);
            }
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        check_key(&mut tx, storage, vault, fingerprint).await?;
        let advanced = query(
            "INSERT INTO site_icon_sync(storage_id,vault_id,legacy_after,legacy_done)
             VALUES(?,?,?,?) ON CONFLICT(storage_id,vault_id) DO UPDATE SET
             legacy_after=excluded.legacy_after,legacy_done=excluded.legacy_done
             WHERE site_icon_sync.legacy_done=0 AND site_icon_sync.legacy_after IS ?",
        )
        .bind(storage)
        .bind(vault)
        .bind(next)
        .bind(done)
        .bind(after)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if advanced == 1 && !tags.is_empty() {
            let mut update =
                sqlx_core::query_builder::QueryBuilder::new("WITH learned(host_tag,host_enc) AS (");
            update.push_values(tags, |mut row, (tag, host_enc)| {
                row.push_bind(tag).push_bind(host_enc);
            });
            update
                .push(
                    ") UPDATE site_icons SET host_enc=learned.host_enc FROM learned
                     WHERE site_icons.host_tag=learned.host_tag
                       AND site_icons.host_enc IS NULL AND storage_id=",
                )
                .push_bind(storage)
                .push(" AND vault_id=")
                .push_bind(vault)
                .build()
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await.map_err(AmbiguousSiteIconCommit)?;
        Ok(())
    }

    pub async fn commit_site_icon_batch(
        &self,
        storage: Uuid,
        vault: Uuid,
        fingerprint: &str,
        commit: SiteIconCommit,
    ) -> Result<(), Error> {
        let keys = self.vault_payload_keys(storage, vault).await?;
        if Self::key_fingerprint(&keys.primary) != fingerprint
            || commit.after < 0
            || commit.next < commit.after
            || commit.uploaded_hosts.len() > PAGE_LIMIT
            || commit.downloaded.len() > PAGE_LIMIT
        {
            return Err("invalid site icon commit".into());
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        check_key(&mut tx, storage, vault, fingerprint).await?;
        let advanced = query(
            "UPDATE site_icon_sync SET remote_seq=? WHERE storage_id=? AND vault_id=? AND remote_seq=?",
        )
        .bind(commit.next)
        .bind(storage)
        .bind(vault)
        .bind(commit.after)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if advanced != 1 {
            return Err("stale site icon checkpoint".into());
        }
        if !commit.uploaded_hosts.is_empty() {
            let tags = commit
                .uploaded_hosts
                .iter()
                .map(|host| site_icon_tag(&keys.primary, storage, vault, host))
                .collect::<Vec<_>>();
            query(
                "UPDATE site_icons SET published=1 WHERE storage_id=? AND vault_id=?
                 AND host_tag IN (SELECT value FROM json_each(?))",
            )
            .bind(storage)
            .bind(vault)
            .bind(serde_json::to_string(&tags)?)
            .execute(&mut *tx)
            .await?;
        }
        if !commit.downloaded.is_empty() {
            let rows = commit
                .downloaded
                .into_iter()
                .map(|(host, pixels)| {
                    if !SiteUrl::is_canonical_host(&host) || pixels.len() != SITE_ICON_RGBA_BYTES {
                        return Err("invalid synced site icon".into());
                    }
                    let tag = site_icon_tag(&keys.primary, storage, vault, &host);
                    let host_enc = seal_icon_host(&keys.primary, &tag, &host)?;
                    let pixels_enc =
                        encrypt_blob(&keys.primary, &pixels, tag.as_bytes())?.to_bytes();
                    Ok((tag, host_enc, pixels_enc))
                })
                .collect::<Result<Vec<_>, Error>>()?;
            let mut insert = sqlx_core::query_builder::QueryBuilder::new(
                "INSERT INTO site_icons(storage_id,vault_id,host_tag,host_enc,pixels_enc,published) ",
            );
            insert.push_values(rows, |mut row, (tag, host, pixels)| {
                row.push_bind(storage)
                    .push_bind(vault)
                    .push_bind(tag)
                    .push_bind(host)
                    .push_bind(pixels)
                    .push_bind(true);
            });
            insert.push(
                " ON CONFLICT(storage_id,vault_id,host_tag) DO UPDATE SET
                host_enc=excluded.host_enc,pixels_enc=excluded.pixels_enc,published=1",
            );
            insert.build().execute(&mut *tx).await?;
        }
        tx.commit().await.map_err(AmbiguousSiteIconCommit)?;
        Ok(())
    }
}

async fn check_key(
    db: &mut sqlx_sqlite::SqliteConnection,
    storage: Uuid,
    vault: Uuid,
    fingerprint: &str,
) -> Result<(), Error> {
    let has_key: bool = query_scalar(
        "SELECT EXISTS(SELECT 1 FROM local_vaults
         WHERE storage_id=? AND id=? AND cache_key_fp=?)",
    )
    .bind(storage)
    .bind(vault)
    .bind(fingerprint)
    .fetch_one(db)
    .await?;
    if !has_key {
        return Err("stale site icon key binding".into());
    }
    Ok(())
}
