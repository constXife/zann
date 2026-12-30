use super::*;

/// Retain the generation for disconnected replicas. Drop all recoverable
/// payloads and user-provided identifiers in the same transaction.
pub(super) async fn apply(
    conn: &mut PgConnection,
    item: &Item,
    user: Uuid,
    device: Uuid,
    now: chrono::DateTime<Utc>,
) -> Result<i64, ApplyChangeError> {
    let version = next_item_version(item.version).map_err(contract_error)?;
    let checksum = zann_crypto::payload_checksum(&[]);
    let result = query!(
        r#"WITH history AS (DELETE FROM item_history WHERE item_id=$1),
         files AS (DELETE FROM attachments WHERE item_id=$1),
         usage AS (DELETE FROM item_usage WHERE item_id=$1)
         UPDATE items SET path=id::text,name=id::text,tags=NULL,favorite=false,
            payload_enc=''::bytea,checksum=$2,version=$3,row_version=row_version+1,
            device_id=$4,sync_status=2,deleted_at=$5,deleted_by_user_id=$6,
            deleted_by_device_id=$4,updated_at=$5,
            rotation_state=NULL,rotation_candidate_enc=NULL,rotation_started_at=NULL,
            rotation_started_by=NULL,rotation_expires_at=NULL,rotation_recover_until=NULL,
            rotation_aborted_reason=NULL
         WHERE id=$1 AND vault_id=$7 AND row_version=$8"#,
        item.id,
        checksum,
        version,
        device,
        now,
        user,
        item.vault_id,
        item.row_version
    )
    .execute(&mut *conn)
    .await
    .map_err(|err| {
        tracing::error!(event="sync_purge_failed", error=%err);
        db_error()
    })?;
    if result.rows_affected() != 1 {
        return Err(db_error());
    }
    Ok(version)
}
