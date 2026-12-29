//! Browser cache upgrade, real authenticated sync, and shared-vault isolation.
use super::account_replicas::{add_account, client};
use super::*;
use zann_client::app::local::{ItemsFilter, Page};
use zann_client::browser_ipc::BrowserContext;
use zann_core::{VaultKind, VaultMemberRole, SITE_ICON_RGBA_BYTES};

const OWNER: &str = "icon-owner@example.test";
const READER: &str = "icon-reader@example.test";
const HOST: &str = "login.example.test";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrated_icons_reach_the_same_accounts_devices_only() {
    let app = server_app::TestApp::new_with_smk().await;
    let login = app.register(OWNER, "Test password 123!").await;
    app.register(READER, "Test password 123!").await;
    let vault = app
        .create_shared_vault(login["access_token"].as_str().unwrap(), "site-icon-test")
        .await;
    let shared = vault["id"].as_str().unwrap().to_owned();
    let shared_id = uuid::Uuid::parse_str(&shared).unwrap();
    app.add_vault_member(shared_id, READER, VaultMemberRole::Readonly)
        .await;
    let router = app.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let pool = app.pool.clone();
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = tempdir();
        let writer = enroll(&runtime, source.path(), &url, OWNER);
        let personal = writer
            .list_vaults()
            .unwrap()
            .into_iter()
            .find(|vault| vault.kind == VaultKind::Personal)
            .unwrap()
            .id;
        for vault in [&shared, &personal] {
            writer.set_current_vault(vault.clone()).unwrap();
            writer
                .item_create(ItemCreate {
                    title: "Login".into(),
                    path: "Login".into(),
                    type_id: "login".into(),
                    payload_json: json!({"v":1,"typeId":"login","fields":{
                        "url":{"kind":"url","value":format!("https://{HOST}/login")},
                        "password":{"kind":"password","value":"synthetic"}
                    }})
                    .to_string(),
                })
                .unwrap();
        }
        writer.remote_sync(None, None).unwrap();
        for vault in [&shared, &personal] {
            writer.set_current_vault(vault.clone()).unwrap();
            capture(&writer, true);
        }
        let local = runtime
            .block_on(zann_db::open_existing_sqlite(
                &source.path().join("local.sqlite"),
            ))
            .unwrap();
        // Reconstruct the projection left by migration 0012. The next sync
        // must publish the icons without any more browser interaction.
        runtime.block_on(async {
            sqlx_core::query::query("UPDATE site_icons SET host_enc=NULL")
                .execute(local.pool())
                .await
                .unwrap();
            sqlx_core::query::query("DELETE FROM site_icon_sync")
                .execute(local.pool())
                .await
                .unwrap();
        });
        let credential_head = runtime.block_on(app.last_seq_for_vault(shared_id));
        writer.remote_sync(None, None).unwrap();
        writer.remote_sync(None, None).unwrap();
        assert_eq!(
            runtime.block_on(app.last_seq_for_vault(shared_id)),
            credential_head,
            "icon exchange must not mutate login revisions"
        );
        let destination = tempdir();
        let other_device = enroll(&runtime, destination.path(), &url, OWNER);
        for vault in [&shared, &personal] {
            other_device.set_current_vault(vault.clone()).unwrap();
            assert!(
                icon(&other_device).is_some_and(|pixels| pixels == [255; SITE_ICON_RGBA_BYTES]),
                "the other device should project the migrated icon in vault {vault}"
            );
        }
        let other_account = tempdir();
        let reader = enroll(&runtime, other_account.path(), &url, READER);
        reader.set_current_vault(shared.clone()).unwrap();
        assert_eq!(icon(&reader), None);
        capture(&reader, false);
        reader.remote_sync(None, None).unwrap();
        other_device.remote_sync(None, None).unwrap();
        other_device.set_current_vault(shared).unwrap();
        assert!(icon(&reader).is_some_and(|pixels| pixels == [0; SITE_ICON_RGBA_BYTES]));
        assert!(icon(&other_device).is_some_and(|pixels| pixels == [255; SITE_ICON_RGBA_BYTES]));
        let stored: Vec<Vec<u8>> = runtime.block_on(async {
            sqlx_core::query_scalar::query_scalar("SELECT sealed FROM account_site_icons")
                .fetch_all(&pool)
                .await
                .unwrap()
        });
        assert_eq!(stored.len(), 3, "replays must not insert duplicates");
        assert!(stored
            .iter()
            .all(|sealed| !sealed.windows(HOST.len()).any(|w| w == HOST.as_bytes())));
    })
    .await
    .unwrap();
    server.abort();
}

fn enroll(
    runtime: &tokio::runtime::Runtime,
    root: &Path,
    endpoint: &str,
    email: &str,
) -> Arc<LocalVault> {
    let credentials = Arc::new(Credentials::default());
    let core = open_with_credentials(root, credentials.clone());
    core.initialize_master_password("test device unlock password".into())
        .unwrap();
    add_account(
        runtime,
        &client(root, credentials),
        &core,
        endpoint,
        email,
        "test account encryption password",
    );
    core
}

fn capture(core: &LocalVault, white: bool) {
    let url = format!("https://{HOST}/login");
    let mut scope = None;
    core.browser_query(
        BrowserContext {
            top_level_url: url.clone(),
            frame_url: url,
        },
        None,
        &mut |page| {
            assert_eq!(page.items.len(), 1);
            scope = Some(page.scope);
            Ok(())
        },
    )
    .unwrap();
    let (triplet, tail) = if white {
        ("////", "/w==")
    } else {
        ("AAAA", "AA==")
    };
    let pixels = format!("{}{tail}", triplet.repeat(SITE_ICON_RGBA_BYTES / 3));
    core.browser_site_icons(
        scope.unwrap(),
        BTreeMap::from([(HOST.to_owned(), Some(pixels))]),
        &mut |_| Ok(()),
    )
    .unwrap();
}

fn icon(core: &LocalVault) -> Option<Vec<u8>> {
    let mut page = core
        .items_list(
            ItemsFilter {
                query: None,
                updated: None,
                include_deleted: false,
            },
            Page {
                cursor: None,
                limit: 8,
            },
        )
        .unwrap();
    assert_eq!(page.items.len(), 1, "the login itself must be visible");
    page.items.pop().unwrap().favicon_rgba
}
