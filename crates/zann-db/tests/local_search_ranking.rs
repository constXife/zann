#![cfg(feature = "sqlite")]

use std::collections::BTreeMap;

use chrono::{DateTime, TimeZone, Utc};
use uuid::Uuid;
use zann_core::{
    vault_search::VaultQuery, EncryptedPayload, FieldKind, FieldValue, ItemListParams,
    ItemsService, StorageKind, SyncStatus, VaultKind,
};
use zann_crypto::{encrypt_payload_bytes, payload_checksum, SecretKey};
use zann_db::local::{
    KeyWrapType, LocalItem, LocalItemRepo, LocalStorage, LocalStorageRepo, LocalVault,
    LocalVaultRepo,
};
use zann_db::services::LocalServices;

fn ts(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + secs, 0)
        .single()
        .expect("valid timestamp")
}

fn query(text: &str) -> Option<VaultQuery> {
    VaultQuery::new(text, BTreeMap::new())
}

struct Fixture {
    _dir: tempfile::TempDir,
    pool: zann_db::SqlitePool,
    storage: Uuid,
    vault: Uuid,
    key: SecretKey,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir
            .path()
            .canonicalize()
            .expect("canonical root")
            .join("local.sqlite");
        let pool = zann_db::connect_sqlite_with_max(&format!("sqlite://{}", path.display()), 1)
            .await
            .expect("SQLite");
        zann_db::migrate_local(&pool).await.expect("migrate");
        let storage = Uuid::now_v7();
        let vault = Uuid::now_v7();
        let key = SecretKey::generate();
        LocalStorageRepo::new(&pool)
            .upsert(&LocalStorage {
                id: storage,
                kind: StorageKind::Remote,
                name: "Fixture".into(),
                server_url: Some("https://fixture.example.test".into()),
                server_name: None,
                server_fingerprint: None,
                account_subject: None,
                personal_vaults_enabled: true,
                auth_method: None,
            })
            .await
            .expect("storage");
        LocalVaultRepo::new(&pool)
            .create(&LocalVault {
                id: vault,
                storage_id: storage,
                slug: "shared".into(),
                name: "Shared".into(),
                kind: VaultKind::Shared,
                is_default: false,
                vault_key_enc: Vec::new(),
                key_wrap_type: KeyWrapType::RemoteServer,
                cache_key_fp: None,
                last_synced_at: None,
            })
            .await
            .expect("vault");
        Self {
            _dir: dir,
            pool,
            storage,
            vault,
            key,
        }
    }

    async fn insert_item(
        &self,
        id: Uuid,
        name: &str,
        path: &str,
        type_id: &str,
        updated_at: DateTime<Utc>,
        deleted_at: Option<DateTime<Utc>>,
    ) {
        self.insert_item_with_payload(
            id,
            name,
            path,
            type_id,
            EncryptedPayload::new(type_id),
            updated_at,
            deleted_at,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_item_with_payload(
        &self,
        id: Uuid,
        name: &str,
        path: &str,
        type_id: &str,
        payload: EncryptedPayload,
        updated_at: DateTime<Utc>,
        deleted_at: Option<DateTime<Utc>>,
    ) {
        let bytes = payload.to_bytes().expect("payload bytes");
        let payload_enc =
            encrypt_payload_bytes(&self.key, self.vault, id, &bytes).expect("encrypt payload");
        let checksum = payload_checksum(&payload_enc);
        LocalItemRepo::new(&self.pool)
            .create(&LocalItem {
                id,
                storage_id: self.storage,
                vault_id: self.vault,
                path: path.to_string(),
                name: name.to_string(),
                type_id: type_id.to_string(),
                metadata: Some(Default::default()),
                payload_enc,
                checksum,
                cache_key_fp: None,
                version: 1,
                deleted_at,
                updated_at,
                sync_status: SyncStatus::Synced,
            })
            .await
            .expect("insert item");
    }

    fn services(&self) -> LocalServices<'_> {
        LocalServices::new(&self.pool, &self.key)
    }
}

#[tokio::test]
async fn batt_prefix_search_ranks_shorter_prefix_above_newer_longer_entries() {
    let fx = Fixture::new().await;
    fx.insert_item(
        Uuid::from_u128(1),
        "Battle.net",
        "games/battle-net",
        "login",
        ts(10),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(2),
        "Battle.net (2)",
        "games/battle-net-2",
        "login",
        ts(20),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(3),
        "Battle.net Margo",
        "games/battle-net-margo",
        "login",
        ts(30),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(4),
        "battle.net друг марго",
        "games/battle-net-friend",
        "login",
        ts(40),
        None,
    )
    .await;

    let services = fx.services();
    let page = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: query("batt"),
                ..Default::default()
            },
        )
        .await
        .expect("list batt");
    let names: Vec<_> = page.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Battle.net",
            "Battle.net (2)",
            "Battle.net Margo",
            "battle.net друг марго",
        ]
    );

    let exact_page = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: query("Battle.net"),
                ..Default::default()
            },
        )
        .await
        .expect("list Battle.net");
    let exact_names: Vec<_> = exact_page
        .items
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(
        exact_names,
        vec![
            "Battle.net",
            "Battle.net (2)",
            "Battle.net Margo",
            "battle.net друг марго",
        ]
    );

    // Without a query, browsing still orders by updated_at DESC.
    let browse = services
        .list_items(fx.storage, fx.vault, ItemListParams::default())
        .await
        .expect("browse");
    let browse_names: Vec<_> = browse.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(
        browse_names,
        vec![
            "battle.net друг марго",
            "Battle.net Margo",
            "Battle.net (2)",
            "Battle.net",
        ]
    );
}

#[tokio::test]
async fn search_ranks_all_priority_tiers_notes_and_paginates_without_gaps() {
    let fx = Fixture::new().await;
    // Tier 0: exact name (oldest)
    fx.insert_item(
        Uuid::from_u128(1),
        "Margo",
        "accounts/m1",
        "login",
        ts(10),
        None,
    )
    .await;
    // Tier 1: prefix, shorter (older)
    fx.insert_item(
        Uuid::from_u128(2),
        "Margo TV",
        "accounts/m2",
        "login",
        ts(20),
        None,
    )
    .await;
    // Tier 1: prefix, equal length (newer -> beats Margo TV)
    fx.insert_item(
        Uuid::from_u128(3),
        "Margo PC",
        "accounts/m3",
        "login",
        ts(25),
        None,
    )
    .await;
    // Tier 1: prefix, longer (newest prefix)
    fx.insert_item(
        Uuid::from_u128(4),
        "Margo Backup",
        "accounts/m4",
        "login",
        ts(30),
        None,
    )
    .await;
    // Tier 2: word-start inside name (older vs newer)
    fx.insert_item(
        Uuid::from_u128(5),
        "Battle.net Margo",
        "accounts/m5",
        "login",
        ts(40),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(6),
        "Steam Margo",
        "accounts/m6",
        "login",
        ts(50),
        None,
    )
    .await;
    // Tier 3: secondary field match (path only)
    fx.insert_item(
        Uuid::from_u128(7),
        "Shared Mail",
        "margo/mail",
        "login",
        ts(60),
        None,
    )
    .await;
    // Tier 3: secondary note match (newest overall -> still below name matches, above older path match)
    let mut note_payload = EncryptedPayload::new("login");
    note_payload.fields.insert(
        "notes".into(),
        FieldValue {
            kind: FieldKind::Note,
            value: "Gift account for margo".into(),
            meta: None,
        },
    );
    fx.insert_item_with_payload(
        Uuid::from_u128(9),
        "Nintendo",
        "games/nintendo",
        "login",
        note_payload,
        ts(65),
        None,
    )
    .await;
    // Deleted match (excluded unless include_deleted = true)
    fx.insert_item(
        Uuid::from_u128(8),
        "Margo Deleted",
        "accounts/m8",
        "login",
        ts(70),
        Some(ts(70)),
    )
    .await;

    let expected = vec![
        "Margo",
        "Margo PC",
        "Margo TV",
        "Margo Backup",
        "Steam Margo",
        "Battle.net Margo",
        "Nintendo",
        "Shared Mail",
    ];

    let services = fx.services();
    let full = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: query("margo"),
                ..Default::default()
            },
        )
        .await
        .expect("full search");
    let full_names: Vec<_> = full.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(full_names, expected);
    assert_eq!(full.total_count, expected.len());
    assert_eq!(full.counts.trash, 1);

    // Walk with limit = 2 and verify exact pagination matches the full result.
    let mut paginated = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        pages += 1;
        let page = services
            .list_items(
                fx.storage,
                fx.vault,
                ItemListParams {
                    query: query("margo"),
                    updated: None,
                    limit: Some(2),
                    cursor: cursor.clone(),
                    include_deleted: false,
                },
            )
            .await
            .expect("paged search");
        paginated.extend(page.items.into_iter().map(|item| item.name));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 4);
    assert_eq!(paginated, expected);

    // Search cursor rejected on browse; browse cursor rejected on search.
    let first_search = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: query("margo"),
                limit: Some(2),
                ..Default::default()
            },
        )
        .await
        .expect("first search page");
    let search_cursor = first_search.next_cursor.expect("search cursor");
    assert_eq!(
        services
            .list_items(
                fx.storage,
                fx.vault,
                ItemListParams {
                    query: None,
                    updated: None,
                    limit: Some(2),
                    cursor: Some(search_cursor),
                    include_deleted: false,
                },
            )
            .await
            .expect_err("search cursor must not work for browse")
            .kind,
        "invalid_cursor"
    );

    let first_browse = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: None,
                limit: Some(2),
                ..Default::default()
            },
        )
        .await
        .expect("first browse page");
    let browse_cursor = first_browse.next_cursor.expect("browse cursor");
    assert_eq!(
        services
            .list_items(
                fx.storage,
                fx.vault,
                ItemListParams {
                    query: query("margo"),
                    updated: None,
                    limit: Some(2),
                    cursor: Some(browse_cursor),
                    include_deleted: false,
                },
            )
            .await
            .expect_err("browse cursor must not work for search")
            .kind,
        "invalid_cursor"
    );
}

#[tokio::test]
async fn cyrillic_case_insensitive_ranking() {
    let fx = Fixture::new().await;
    fx.insert_item(
        Uuid::from_u128(11),
        "Марго",
        "friends/margo",
        "login",
        ts(10),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(12),
        "Марго Почта",
        "friends/margo-mail",
        "login",
        ts(20),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(13),
        "battle.net друг марго",
        "friends/bnet",
        "login",
        ts(30),
        None,
    )
    .await;
    fx.insert_item(
        Uuid::from_u128(14),
        "Игровой аккаунт",
        "марго/steam",
        "login",
        ts(40),
        None,
    )
    .await;

    let services = fx.services();
    let page = services
        .list_items(
            fx.storage,
            fx.vault,
            ItemListParams {
                query: query("марго"),
                ..Default::default()
            },
        )
        .await
        .expect("cyrillic search");
    let names: Vec<_> = page.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Марго",
            "Марго Почта",
            "battle.net друг марго",
            "Игровой аккаунт",
        ]
    );
}

#[tokio::test]
async fn login_search_matches_only_unmasked_website_hosts_including_never_fill_links() {
    use zann_core::vault_search::SearchMatch;
    let fx = Fixture::new().await;
    let mut payload = EncryptedPayload::from_bytes(br#"{"v":1,"typeId":"login","fields":{
        "url":{"kind":"url","value":"https://auth.example.org/"},
        "autofill_url_2":{"kind":"url","value":"https://gitlab.example.net/privatepath?token=privatequery"},
        "autofill_rules_2":{"kind":"text","value":"{\"mode\":\"never\"}"},
        "autofill_url_3":{"kind":"url","value":"https://maskedhost.example.net","meta":{"masked":true}},
        "autofill_rules_3":{"kind":"text","value":"{\"mode\":\"regex\",\"pattern\":\"privatepattern\"}"},
        "custom":{"kind":"url","value":"https://arbitrary.example.org"}
    }}"#).unwrap();
    for n in 4..=32 {
        let site =
            zann_autofill::SiteUrl::parse(&format!("https://portal{n}.example.org/")).unwrap();
        zann_autofill::link_origin(&mut payload, &site, zann_autofill::MatchRules::Sso).unwrap();
    }
    fx.insert_item_with_payload(
        Uuid::from_u128(1),
        "Work",
        "Accounts/Work",
        "login",
        payload,
        ts(10),
        None,
    )
    .await;
    for (text, count) in [
        ("gitlab", 1),
        ("portal32", 1),
        ("sso", 0),
        ("work auth", 1),
        ("privatepath", 0),
        ("privatequery", 0),
        ("privatepattern", 0),
        ("maskedhost", 0),
        ("arbitrary", 0),
    ] {
        let page = fx
            .services()
            .list_items(
                fx.storage,
                fx.vault,
                ItemListParams {
                    query: query(text),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.items.len(), count, "{text}");
        if let Some(found) = page.items.first() {
            assert_eq!(
                found.search_match,
                Some(SearchMatch::Fields(vec!["url".into()]))
            );
        }
    }
}
