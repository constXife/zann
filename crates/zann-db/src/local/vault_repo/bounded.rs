//! A single bounded vault read, including its scalar preflight.
use super::*;
use sqlx_core::from_row::FromRow;
use std::sync::LazyLock;

// Only fixed SQL fragments are composed here. SQLite checks record metadata
// before any dynamically sized columns can cross the driver boundary.
const INVALID_IDENTIFIER: &str = r#"
SELECT 1
FROM local_vaults
WHERE CASE
    WHEN typeof(id) NOT IN ('blob', 'text') THEN 1
    WHEN octet_length(id) NOT IN (16, 36) THEN 1
    WHEN typeof(storage_id) NOT IN ('blob', 'text') THEN 1
    WHEN octet_length(storage_id) NOT IN (16, 36) THEN 1
    ELSE 0
END
LIMIT 1
"#;

const VALID_VAULT: &str = r#"
CASE WHEN
    CASE WHEN typeof(id) IN ('blob', 'text')
        THEN octet_length(id) IN (16, 36) ELSE 0 END
    AND CASE WHEN typeof(storage_id) IN ('blob', 'text')
        THEN octet_length(storage_id) IN (16, 36) ELSE 0 END
    AND CASE WHEN typeof(slug) = 'text'
        THEN octet_length(slug) BETWEEN 1 AND ?2 ELSE 0 END
    AND CASE WHEN typeof(name) = 'text'
        THEN octet_length(name) BETWEEN 1 AND ?3 ELSE 0 END
    AND CASE WHEN typeof(kind) = 'integer'
        THEN kind IN (1, 2) ELSE 0 END
    AND CASE WHEN typeof(is_default) = 'integer'
        THEN is_default IN (0, 1) ELSE 0 END
    AND CASE WHEN typeof(vault_key_enc) = 'blob'
        THEN length(vault_key_enc) BETWEEN CASE WHEN key_wrap_type = 2 THEN 0 ELSE 1 END AND ?4 ELSE 0 END
    AND CASE WHEN typeof(key_wrap_type) = 'integer'
        THEN key_wrap_type IN (1, 2, 3) ELSE 0 END
    AND (cache_key_fp IS NULL OR CASE WHEN typeof(cache_key_fp) = 'text'
        THEN octet_length(cache_key_fp) = ?5 ELSE 0 END)
    AND (last_synced_at IS NULL OR typeof(last_synced_at) = 'integer')
THEN 1 ELSE 0 END
"#;

// Preserve all three outcomes: invalid identifier/body (0), absent (NULL),
// and present with bounded fields (1). Invalid IDs anywhere fail closed.
static CHECK_ONE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT CASE WHEN EXISTS ({INVALID_IDENTIFIER}) THEN 0
        ELSE (SELECT {VALID_VAULT} FROM local_vaults WHERE storage_id = ?1 AND id = ?6)
     END AS valid"
    )
});

static CHECK_STORAGE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT CASE WHEN EXISTS ({INVALID_IDENTIFIER}) THEN 0
        WHEN NOT EXISTS (SELECT 1 FROM local_vaults WHERE storage_id = ?1) THEN NULL
        ELSE NOT EXISTS (SELECT 1 FROM local_vaults WHERE storage_id = ?1 AND ({VALID_VAULT}) = 0)
     END AS valid"
    )
});

// Materialize only the scalar. The join cannot return an unvalidated body.
static READ_ONE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH checked AS MATERIALIZED ({})
     SELECT checked.valid, v.id, v.storage_id, v.slug, v.name, v.kind,
            v.is_default, v.vault_key_enc, v.key_wrap_type, v.cache_key_fp, v.last_synced_at
     FROM checked LEFT JOIN local_vaults v
       ON checked.valid = 1 AND v.storage_id = ?1 AND v.id = ?6",
        &*CHECK_ONE
    )
});

fn bounded_query(
    sql: &'static str,
    storage: Uuid,
) -> sqlx_core::query::Query<'static, Sqlite, sqlx_sqlite::SqliteArguments<'static>> {
    query!(
        sql,
        storage,
        MAX_LOCAL_VAULT_SLUG_BYTES as i64,
        MAX_LOCAL_VAULT_NAME_BYTES as i64,
        MAX_LOCAL_VAULT_KEY_ENVELOPE_BYTES as i64,
        LOCAL_VAULT_CACHE_KEY_FP_BYTES as i64
    )
}

impl LocalVaultRepo<'_> {
    pub(crate) async fn get_by_id_in_bounded(
        tx: &mut Transaction<'static, Sqlite>,
        storage_id: Uuid,
        vault_id: Uuid,
    ) -> Result<Option<LocalVault>, LocalProjectionReadError> {
        if storage_id.is_nil() || vault_id.is_nil() {
            return Err(LocalProjectionReadError::InvalidInput);
        }
        let row = bounded_query(&READ_ONE, storage_id)
            .bind(vault_id)
            .fetch_one(&mut **tx)
            .await?;
        match row.try_get::<Option<i64>, _>("valid")? {
            None => Ok(None),
            Some(1) => Ok(Some(LocalVault::from_row(&row)?)),
            Some(_) => Err(LocalProjectionReadError::CorruptProjection),
        }
    }
}

pub(crate) async fn bounded_vault_preflight(
    tx: &mut Transaction<'static, Sqlite>,
    storage_id: Uuid,
    vault_id: Option<Uuid>,
) -> Result<Option<bool>, sqlx_core::Error> {
    let query = match vault_id {
        Some(id) => bounded_query(&CHECK_ONE, storage_id).bind(id),
        None => bounded_query(&CHECK_STORAGE, storage_id),
    };
    let row = query.fetch_one(&mut **tx).await?;
    Ok(row
        .try_get::<Option<i64>, _>("valid")?
        .map(|value| value == 1))
}

pub(crate) async fn bounded_vault_scope_membership(
    tx: &mut Transaction<'static, Sqlite>,
    storage_id: Uuid,
    vault_id: Uuid,
) -> Result<Option<bool>, sqlx_core::Error> {
    if !vault_identifiers_are_bounded(tx).await? {
        return Ok(Some(false));
    }
    query!(
        r#"SELECT 1 FROM local_vaults WHERE storage_id = ?1 AND id = ?2"#,
        storage_id,
        vault_id
    )
    .fetch_optional(&mut **tx)
    .await
    .map(|row| row.map(|_| true))
}

pub(super) async fn vault_identifiers_are_bounded(
    tx: &mut Transaction<'static, Sqlite>,
) -> Result<bool, sqlx_core::Error> {
    query!(INVALID_IDENTIFIER)
        .fetch_optional(&mut **tx)
        .await
        .map(|row| row.is_none())
}
