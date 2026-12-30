//! Independent SQLite replicas over real authenticated HTTP and PostgreSQL.
use super::*;
use zann_client::app::local::{ItemsFilter, LocalVaultService, Page, TrashAction, TrashTarget};
use zann_core::VaultKind;

fn rows(core: &LocalVault) -> Vec<zann_client::app::local::ItemSummary> {
    core.items_list(
        ItemsFilter {
            query: None,
            updated: None,
            include_deleted: true,
        },
        Page {
            cursor: None,
            limit: 8,
        },
    )
    .unwrap()
    .items
}

fn target(core: &LocalVault, deleted: bool) -> TrashTarget {
    let mut list = rows(core);
    assert_eq!(list.len(), 1);
    let row = list.pop().unwrap();
    assert_eq!(row.deleted, deleted);
    TrashTarget {
        id: row.id,
        revision: row.revision,
    }
}

fn queue(core: &LocalVault, action: TrashAction) {
    core.change_trash(
        core.current_storage_id().unwrap(),
        core.current_vault_id().unwrap(),
        action,
    )
    .unwrap();
}

fn apply(core: &LocalVault, action: TrashAction) {
    queue(core, action);
    core.remote_sync(None, None).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trash_restore_and_purge_across_devices() {
    let app = server_app::TestApp::new_with_smk().await;
    let owner = "trash-sync@example.test";
    let login = app.register(owner, "Test password 123!").await;
    let shared = app
        .create_shared_vault(login["access_token"].as_str().unwrap(), "trash-sync")
        .await;
    let shared = shared["id"].as_str().unwrap().to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = app.router();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    tokio::task::spawn_blocking(move || exercise_devices(url, shared, owner))
        .await
        .unwrap();
    server.abort();
}

fn exercise_devices(url: String, shared: String, owner: &str) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let first = tempdir();
    let second = tempdir();
    let a = enroll(&runtime, first.path(), &url, owner);
    let b = enroll(&runtime, second.path(), &url, owner);
    let personal = a
        .list_vaults()
        .unwrap()
        .into_iter()
        .find(|v| v.kind == VaultKind::Personal)
        .unwrap()
        .id;
    for vault in [personal, shared] {
        a.set_current_vault(vault.clone()).unwrap();
        b.set_current_vault(vault.clone()).unwrap();
        let payload = json!({"v":1,"typeId":"login","fields":{
            "username":{"kind":"text","value":"fixture"}
        }});
        let created = a
            .item_create(ItemCreate {
                title: "Entry".into(),
                path: "Entry".into(),
                type_id: "login".into(),
                payload_json: payload.to_string(),
            })
            .unwrap();
        a.remote_sync(None, None).unwrap();
        b.remote_sync(None, None).unwrap();
        let live = target(&a, false);
        assert_eq!(target(&b, false).id, live.id);
        apply(&a, TrashAction::Move(vec![live]));
        b.remote_sync(None, None).unwrap();
        let deleted = target(&b, true);
        assert!(b.item_get(deleted.id.clone()).unwrap().payload_json == created.payload_json);
        queue(&b, TrashAction::Restore(vec![deleted]));
        queue(&b, TrashAction::Move(vec![target(&b, false)]));
        apply(&b, TrashAction::Restore(vec![target(&b, true)]));
        a.remote_sync(None, None).unwrap();
        let restored = target(&a, false);
        assert!(a.item_get(restored.id.clone()).unwrap().payload_json == created.payload_json);
        queue(&a, TrashAction::Move(vec![restored]));
        apply(&a, TrashAction::Restore(vec![target(&a, true)]));
        apply(&a, TrashAction::Move(vec![target(&a, false)]));
        b.remote_sync(None, None).unwrap();
        let purge = target(&b, true);
        apply(&b, TrashAction::Purge(vec![purge]));
        a.remote_sync(None, None).unwrap();
        // A confirmed Empty Trash can include several pending deletes.
        // The receiving device can miss the whole intermediate trash state.
        for title in ["Offline A", "Offline B"] {
            a.item_create(ItemCreate {
                title: title.into(),
                path: title.into(),
                type_id: "login".into(),
                payload_json: payload.to_string(),
            })
            .unwrap();
        }
        a.remote_sync(None, None).unwrap();
        b.remote_sync(None, None).unwrap();
        assert_eq!(rows(&b).len(), 2);
        let batch = |core: &LocalVault| {
            rows(core)
                .into_iter()
                .map(|row| TrashTarget {
                    id: row.id,
                    revision: row.revision,
                })
                .collect()
        };
        apply(&a, TrashAction::Move(batch(&a)));
        b.remote_sync(None, None).unwrap();
        assert!(rows(&b).iter().all(|item| item.deleted));
        apply(&b, TrashAction::Restore(batch(&b)));
        a.remote_sync(None, None).unwrap();
        assert!(rows(&a).iter().all(|item| !item.deleted));
        queue(&a, TrashAction::Move(batch(&a)));
        let targets = a
            .trash_targets(a.current_storage_id().unwrap(), vault.clone())
            .unwrap();
        assert_eq!(targets.len(), 2);
        queue(&a, TrashAction::Purge(targets));
        assert!(rows(&a).is_empty());
        a.remote_sync(None, None).unwrap();
        b.remote_sync(None, None).unwrap();
        for core in [&a, &b] {
            assert!(rows(core).is_empty());
            assert!(core.item_get(created.id.clone()).is_err());
            assert!(core.item_history_list(created.id.clone(), 5).is_err());
        }
    }
}
