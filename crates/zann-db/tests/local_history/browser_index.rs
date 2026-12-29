use super::*;
use sqlx_core::{query::query, query_as::query_as};

async fn changes(pool: &SqlitePool, storage: Uuid, vault: Uuid) -> Vec<(i64, Uuid)> {
    query_as("SELECT seq, item_id FROM browser_login_changes WHERE storage_id=? AND vault_id=? AND seq>0 ORDER BY seq")
        .bind(storage).bind(vault).fetch_all(pool).await.unwrap()
}

#[tokio::test]
async fn only_committed_membership_title_or_payload_changes_reach_each_vault() {
    let (pool, storage, first, key) = setup_local().await;
    let repo = LocalVaultRepo::new(&pool);
    let mut vault = repo.get_by_id(storage, first).await.unwrap().unwrap();
    vault.id = Uuid::now_v7();
    vault.slug = "other".into();
    repo.create(&vault).await.unwrap();
    let id = LocalServices::new(&pool, &key)
        .put_item(
            storage,
            first,
            "login".into(),
            "login".into(),
            login_payload("fixture"),
        )
        .await
        .unwrap();

    let mut tx = pool.begin().await.unwrap();
    query("DELETE FROM items_cache WHERE id=?")
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    query("UPDATE items_cache SET version=version+1, payload_enc=payload_enc WHERE id=?")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(changes(&pool, storage, first).await, [(1, id)]);
    query("UPDATE items_cache SET vault_id=? WHERE id=?")
        .bind(vault.id)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(changes(&pool, storage, first).await, [(1, id), (2, id)]);
    assert_eq!(changes(&pool, storage, vault.id).await, [(1, id)]);
    for update in [
        "deleted_at=CURRENT_TIMESTAMP",
        "deleted_at=NULL",
        "name='renamed'",
        "type_id='note'",
        "type_id='login'",
        "payload_enc=randomblob(64)",
    ] {
        query(&format!("UPDATE items_cache SET {update} WHERE id=?"))
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    query("DELETE FROM items_cache WHERE id=?")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        changes(&pool, storage, vault.id).await,
        (1..=8).map(|seq| (seq, id)).collect::<Vec<_>>()
    );
    assert_eq!(changes(&pool, storage, first).await, [(1, id), (2, id)]);
}

#[tokio::test]
async fn stream_trims_old_events_and_recreated_vault_gets_a_new_epoch() {
    let (pool, storage, id, _) = setup_local().await;
    let repo = LocalVaultRepo::new(&pool);
    let vault = repo.get_by_id(storage, id).await.unwrap().unwrap();
    let head = || async {
        query_as::<_, (Uuid,i64,i64)>("SELECT epoch, MIN(seq), MAX(seq) FROM browser_login_changes WHERE storage_id=? AND vault_id=? GROUP BY epoch")
            .bind(storage).bind(id).fetch_one(&pool).await.unwrap()
    };
    let (epoch, _, _) = head().await;
    query(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<8193)
        INSERT INTO browser_login_touch SELECT ?, ?, randomblob(16) FROM n",
    )
    .bind(storage)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(head().await, (epoch, 2, 8193));
    query("DELETE FROM local_vaults WHERE storage_id=? AND id=?")
        .bind(storage)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    repo.create(&vault).await.unwrap();
    let (new_epoch, first, last) = head().await;
    assert_ne!(epoch, new_epoch);
    assert_eq!((first, last), (0, 0));
}
