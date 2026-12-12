use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use serde_json::json;
use tower::ServiceExt;
use tracing_subscriber::EnvFilter;
use zann_core::{CachePolicy, VaultEncryptionType, VaultKind};
use zann_crypto::crypto::SecretKey;

#[path = "shared_plaintext/payload_versions.rs"]
mod payload_versions;
mod support;

use tokio::sync::Semaphore;
use zann_core::{Device, ServiceAccount, Session, User, UserStatus};
use zann_db::repo::{DeviceRepo, ServiceAccountRepo, SessionRepo, UserRepo};
use zann_db::PgPool;
use zann_server::app::{build_router, AppState};
use zann_server::config::{AuthMode, InternalRegistration, ServerConfig};
use zann_server::domains::access_control::policies::{PolicyRule, PolicySet};
use zann_server::domains::access_control::policy_store::PolicyStore;
use zann_server::infra::security_profiles::load_security_profiles;
use zann_server::infra::usage::UsageTracker;
use zann_server::oidc::OidcJwksCache;
use zann_server::passwords::{self, KdfParams};
use zann_server::tokens::hash_token;

struct TestApp {
    _guard: support::TestGuard,
    app: axum::Router,
    pool: PgPool,
    token_pepper: String,
    kdf_params: KdfParams,
    config: ServerConfig,
    master_key: std::sync::Arc<SecretKey>,
}

impl TestApp {
    async fn new_with_smk() -> Self {
        Self::new_with_auth(AuthMode::Internal, true).await
    }

    async fn new_with_auth(mode: AuthMode, internal_enabled: bool) -> Self {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::new("zann_server=debug"))
                .with_test_writer()
                .try_init();
        });

        let guard = support::test_guard().await;

        let pool = support::setup_shared_db().await;
        support::reset_db(&pool).await;

        let rules: Vec<PolicyRule> = support::load_policy_rules();

        let mut config = ServerConfig::default();

        support::tune_test_kdf(&mut config);
        config.auth.mode = mode;
        config.auth.internal.enabled = internal_enabled;
        config.auth.internal.registration = InternalRegistration::Open;
        let config_for_state = config.clone();

        let usage_tracker = std::sync::Arc::new(UsageTracker::new(pool.clone(), 100));
        let (secret_policies, secret_default_policy) = support::default_secret_policies();
        let token_pepper = "pepper".to_string();
        let kdf_params = KdfParams {
            algorithm: config.auth.kdf.algorithm.clone(),
            iterations: config.auth.kdf.iterations,
            memory_kb: config.auth.kdf.memory_kb,
            parallelism: config.auth.kdf.parallelism,
        };
        let master_key = std::sync::Arc::new(SecretKey::generate());
        let state = AppState {
            db: pool.clone(),
            db_tx_isolation: zann_server::settings::DbTxIsolation::ReadCommitted,
            started_at: std::time::Instant::now(),
            password_pepper: "pepper".to_string(),
            token_pepper: token_pepper.clone(),
            server_master_key: Some(master_key.clone()),

            identity_key: support::test_identity_key(),
            access_token_ttl_seconds: 3600,
            refresh_token_ttl_seconds: 3600,
            argon2_semaphore: std::sync::Arc::new(Semaphore::new(4)),
            account_access: Default::default(),
            oidc_jwks_cache: OidcJwksCache::new(),
            config: config_for_state,
            policy_store: PolicyStore::new(PolicySet::from_rules(rules)),
            usage_tracker,
            security_profiles: load_security_profiles(),
            secret_policies,
            secret_default_policy,
        };

        let app = build_router(state);
        Self {
            _guard: guard,
            app,
            pool,
            token_pepper,
            kdf_params,
            config,
            master_key,
        }
    }

    async fn send_json(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {}", token));
        }
        let request = builder
            .body(Body::from(serde_json::to_vec(&body).expect("encode json")))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, json)
    }

    async fn get_json(&self, uri: &str, token: Option<&str>) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {}", token));
        }
        let request = builder.body(Body::empty()).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, json)
    }

    async fn register(&self, email: &str, password: &str) -> serde_json::Value {
        let payload = json!({
            "email": email,
            "password": password,
            "device_name": "test",
            "device_platform": "tests",
        });
        let (status, json) = self
            .send_json(Method::POST, "/v1/auth/register", None, payload)
            .await;
        assert_eq!(status, StatusCode::CREATED, "register failed: {:?}", json);
        json
    }

    async fn create_user_session(&self, email: &str) -> String {
        let now = chrono::Utc::now();
        let user = User {
            id: uuid::Uuid::now_v7(),
            email: email.to_string(),
            full_name: None,
            password_hash: None,
            kdf_salt: "salt".to_string(),
            kdf_algorithm: self.config.auth.kdf.algorithm.clone(),
            kdf_iterations: i64::from(self.config.auth.kdf.iterations),
            kdf_memory_kb: i64::from(self.config.auth.kdf.memory_kb),
            kdf_parallelism: i64::from(self.config.auth.kdf.parallelism),
            recovery_key_hash: None,
            auth_epoch: 1,
            active_recovery_id: None,
            status: UserStatus::Active,
            deleted_at: None,
            deleted_by_user_id: None,
            deleted_by_device_id: None,
            row_version: 1,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };

        let user_repo = UserRepo::new(&self.pool);
        user_repo.create(&user).await.expect("create user");

        let device = Device {
            id: uuid::Uuid::now_v7(),
            user_id: user.id,
            name: "oidc-device".to_string(),
            fingerprint: "fingerprint".to_string(),
            os: None,
            os_version: None,
            app_version: None,
            last_seen_at: None,
            last_ip: None,
            revoked_at: None,
            created_at: now,
        };
        let device_repo = DeviceRepo::new(&self.pool);
        device_repo.create(&device).await.expect("create device");

        let access_token = format!("access-{}", uuid::Uuid::now_v7().simple());
        let refresh_token = format!("refresh-{}", uuid::Uuid::now_v7().simple());
        let session = Session {
            auth_epoch: 1,
            passkey_credential_id: None,
            passkey_session_epoch: None,
            id: uuid::Uuid::now_v7(),
            user_id: user.id,
            device_id: device.id,
            access_token_hash: hash_token(&access_token, &self.token_pepper),
            access_expires_at: now + chrono::Duration::seconds(3600),
            refresh_token_hash: hash_token(&refresh_token, &self.token_pepper),
            expires_at: now + chrono::Duration::seconds(3600),
            created_at: now,
        };
        let session_repo = SessionRepo::new(&self.pool);
        session_repo.create(&session).await.expect("create session");

        access_token
    }

    async fn create_shared_vault(&self, token: &str, slug: &str) -> serde_json::Value {
        let payload = json!({
            "slug": slug,
            "name": "Shared Vault",
            "kind": VaultKind::Shared.as_i32(),
            "cache_policy": CachePolicy::Full.as_i32(),
        });
        let (status, json) = self
            .send_json(Method::POST, "/v1/vaults", Some(token), payload)
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "shared vault create failed: {:?}",
            json
        );
        json
    }

    async fn create_item(
        &self,
        token: &str,
        vault_id: &str,
        path: &str,
        password: &str,
    ) -> serde_json::Value {
        let name = path.rsplit('/').next().unwrap_or(path);
        let payload = json!({
            "path": path,
            "name": name,
            "type_id": "login",
            "payload": {
                "v": 1,
                "typeId": "login",
                "fields": {
                    "password": { "kind": "password", "value": password }
                }
            }
        });
        let (status, json) = self
            .send_json(
                Method::POST,
                &format!("/v1/vaults/{}/items", vault_id),
                Some(token),
                payload,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "create item failed: {:?}",
            json
        );
        json
    }

    async fn update_item(
        &self,
        token: &str,
        vault_id: &str,
        item_id: &str,
        path: &str,
        password: &str,
    ) {
        let name = path.rsplit('/').next().unwrap_or(path);
        let payload = json!({
            "path": path,
            "name": name,
            "type_id": "login",
            "payload": {
                "v": 1,
                "typeId": "login",
                "fields": {
                    "password": { "kind": "password", "value": password }
                }
            }
        });
        let (status, json) = self
            .send_json(
                Method::PUT,
                &format!("/v1/vaults/{}/items/{}", vault_id, item_id),
                Some(token),
                payload,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "update item failed: {:?}", json);
    }

    async fn create_service_account(
        &self,
        owner_email: &str,
        scopes: Vec<String>,
    ) -> serde_json::Value {
        let owner = UserRepo::new(&self.pool)
            .get_by_email(owner_email)
            .await
            .expect("user lookup")
            .expect("user exists");
        let token = format!("zann_sa_{}", uuid::Uuid::now_v7().simple());
        let token_prefix: String = token.chars().take(12).collect();
        let token_hash =
            passwords::hash_service_token(&token, &self.token_pepper, &self.kdf_params)
                .expect("hash token");
        let account_id = uuid::Uuid::now_v7();
        let account = ServiceAccount {
            id: account_id,
            owner_user_id: owner.id,
            name: format!("shared-sa-{account_id}"),
            description: None,
            token_hash,
            token_prefix,
            scopes,
            allowed_ips: None,
            expires_at: None,
            last_used_at: None,
            last_used_ip: None,
            last_used_user_agent: None,
            use_count: 0,
            created_at: chrono::Utc::now(),
            revoked_at: None,
        };
        ServiceAccountRepo::new(&self.pool)
            .create(&account)
            .await
            .expect("create service account");
        json!({ "token": token })
    }

    async fn set_user_status(&self, email: &str, status: UserStatus) {
        let repo = UserRepo::new(&self.pool);
        let user = repo
            .get_by_email(email)
            .await
            .expect("user lookup")
            .expect("user exists");
        let updated = repo
            .update_status(user.id, user.row_version, status)
            .await
            .expect("update status");
        assert_eq!(updated, 1, "expected 1 row updated");
    }
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn shared_history_returns_plaintext_payload() {
    let app = TestApp::new_with_smk().await;
    let user = app.register("shared-plain@example.com", "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-plain").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let item = app.create_item(token, vault_id, "login", "pw-1").await;
    let item_id = item["id"].as_str().expect("item id");
    app.update_item(token, vault_id, item_id, "login", "pw-2")
        .await;

    let (status, versions) = app
        .get_json(
            &format!("/v1/shared/items/{}/history?limit=1", item_id),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let version = versions["versions"][0]["version"]
        .as_i64()
        .expect("version");

    let (status, detail) = app
        .get_json(
            &format!("/v1/shared/items/{}/history/{}", item_id, version),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let payload_value = detail["payload"]["fields"]["password"]["value"]
        .as_str()
        .expect("payload password");
    assert_eq!(payload_value, "pw-1");
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn shared_history_respects_service_account_scopes() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-history-scope@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-history-scope").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let item = app
        .create_item(token, vault_id, "allowed/one", "pw-1")
        .await;
    let item_id = item["id"].as_str().expect("item id");
    app.update_item(token, vault_id, item_id, "allowed/one", "pw-2")
        .await;

    let scopes = vec![format!("{slug}/prefix:allowed:read_history")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, versions) = app
        .get_json(
            &format!("/v1/shared/items/{}/history?limit=1", item_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "list failed: {:?}", versions);
    let version = versions["versions"][0]["version"]
        .as_i64()
        .expect("version");

    let (status, _) = app
        .get_json(
            &format!("/v1/shared/items/{}/history/{}", item_id, version),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let scopes = vec![format!("{slug}/prefix:allowed:read_previous")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, detail) = app
        .get_json(
            &format!("/v1/shared/items/{}/history/{}", item_id, version),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "version get failed: {:?}", detail);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn vault_versions_route_enforces_history_actions_and_roles() {
    let app = TestApp::new_with_smk().await;
    let owner_email = "vault-versions-owner@example.com";
    let owner = app.register(owner_email, "password").await;
    let owner_token = owner["access_token"].as_str().expect("owner token");

    let readonly_user = app
        .register("vault-versions-readonly@example.com", "password")
        .await;
    let readonly_token = readonly_user["access_token"]
        .as_str()
        .expect("readonly token");

    let operator_user = app
        .register("vault-versions-operator@example.com", "password")
        .await;
    let operator_token = operator_user["access_token"]
        .as_str()
        .expect("operator token");

    let vault = app
        .create_shared_vault(owner_token, "vault-versions-rbac")
        .await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let item = app
        .create_item(owner_token, vault_id, "allowed/one", "pw-1")
        .await;
    let item_id = item["id"].as_str().expect("item id");
    app.update_item(owner_token, vault_id, item_id, "allowed/one", "pw-2")
        .await;

    let vault_uuid = uuid::Uuid::parse_str(vault_id).expect("vault uuid");
    let user_repo = UserRepo::new(&app.pool);
    let member_repo = zann_db::repo::VaultMemberRepo::new(&app.pool);
    for (member_email, role) in [
        (
            "vault-versions-readonly@example.com",
            zann_core::VaultMemberRole::Readonly,
        ),
        (
            "vault-versions-operator@example.com",
            zann_core::VaultMemberRole::Operator,
        ),
    ] {
        let member_user = user_repo
            .get_by_email(member_email)
            .await
            .expect("user lookup")
            .expect("user exists");
        member_repo
            .create(&zann_core::VaultMember {
                vault_id: vault_uuid,
                user_id: member_user.id,
                role,
                created_at: chrono::Utc::now(),
            })
            .await
            .expect("member create");
    }

    // Readonly member may list history metadata, but must not read previous secret payloads.
    let (status, versions) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions"),
            Some(readonly_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "readonly list failed: {versions:?}");
    let version = versions["versions"][0]["version"]
        .as_i64()
        .expect("version");

    let (status, _) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions/{version}"),
            Some(readonly_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator member may read previous secret payloads.
    let (status, detail) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions/{version}"),
            Some(operator_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "operator get failed: {detail:?}");
    assert_eq!(
        detail["payload"]["fields"]["password"]["value"].as_str(),
        Some("pw-1")
    );

    // Plain read-scoped service account must not list or read item history.
    let read_sa = app
        .create_service_account(owner_email, vec![format!("{slug}/prefix:allowed:read")])
        .await;
    let read_sa_token = read_sa["token"].as_str().expect("read sa token");

    let (status, _) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions"),
            Some(read_sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions/{version}"),
            Some(read_sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // read_history service account may list versions, but must not read previous payloads.
    let history_sa = app
        .create_service_account(
            owner_email,
            vec![format!("{slug}/prefix:allowed:read_history")],
        )
        .await;
    let history_sa_token = history_sa["token"].as_str().expect("history sa token");

    let (status, _) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions"),
            Some(history_sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions/{version}"),
            Some(history_sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // read_previous service account may read previous payloads.
    let previous_sa = app
        .create_service_account(
            owner_email,
            vec![format!("{slug}/prefix:allowed:read_previous")],
        )
        .await;
    let previous_sa_token = previous_sa["token"].as_str().expect("previous sa token");

    let (status, detail) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items/{item_id}/versions/{version}"),
            Some(previous_sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "previous SA get failed: {detail:?}");
    assert_eq!(
        detail["payload"]["fields"]["password"]["value"].as_str(),
        Some("pw-1")
    );
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn download_item_file_enforces_service_account_prefix() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-file-prefix@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-file-prefix").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");

    let allowed_file_id = uuid::Uuid::now_v7().to_string();
    let other_file_id = uuid::Uuid::now_v7().to_string();
    let create_file_item = |path: &str, file_id: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        json!({
            "path": path,
            "name": name,
            "type_id": "file_secret",
            "payload": {
                "v": 1,
                "typeId": "file_secret",
                "fields": {},
                "extra": {
                    "file_id": file_id,
                    "upload_state": "pending",
                    "filename": "secret.bin",
                    "mime": "application/octet-stream"
                }
            }
        })
    };

    let (status, allowed_item) = app
        .send_json(
            Method::POST,
            &format!("/v1/vaults/{vault_id}/items"),
            Some(token),
            create_file_item("allowed/config", &allowed_file_id),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "allowed file item: {allowed_item:?}"
    );
    let allowed_item_id = allowed_item["id"].as_str().expect("allowed item id");

    let (status, other_item) = app
        .send_json(
            Method::POST,
            &format!("/v1/vaults/{vault_id}/items"),
            Some(token),
            create_file_item("other/payroll", &other_file_id),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "other file item: {other_item:?}"
    );
    let other_item_id = other_item["id"].as_str().expect("other item id");

    for (item_id, file_id, content) in [
        (
            allowed_item_id,
            allowed_file_id.as_str(),
            b"allowed-bytes".as_slice(),
        ),
        (
            other_item_id,
            other_file_id.as_str(),
            b"other-bytes".as_slice(),
        ),
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/vaults/{vault_id}/items/{item_id}/file?representation=plain&file_id={file_id}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/octet-stream")
            .body(Body::from(content.to_vec()))
            .expect("upload request");
        let resp = app.app.clone().oneshot(req).await.expect("upload response");
        assert_eq!(resp.status(), StatusCode::OK, "upload failed for {item_id}");
    }

    let sa = app
        .create_service_account(email, vec![format!("{slug}/prefix:allowed:read")])
        .await;
    let sa_token = sa["token"].as_str().expect("sa token");

    let allowed_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v1/vaults/{vault_id}/items/{allowed_item_id}/file?representation=plain"
        ))
        .header("authorization", format!("Bearer {sa_token}"))
        .body(Body::empty())
        .expect("allowed download req");
    let allowed_resp = app
        .app
        .clone()
        .oneshot(allowed_req)
        .await
        .expect("allowed download resp");
    assert_eq!(allowed_resp.status(), StatusCode::OK);
    let body = to_bytes(allowed_resp.into_body(), usize::MAX)
        .await
        .expect("allowed body");
    assert_eq!(body.as_ref(), b"allowed-bytes");

    let other_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v1/vaults/{vault_id}/items/{other_item_id}/file?representation=plain"
        ))
        .header("authorization", format!("Bearer {sa_token}"))
        .body(Body::empty())
        .expect("other download req");
    let other_resp = app
        .app
        .clone()
        .oneshot(other_req)
        .await
        .expect("other download resp");
    assert_eq!(other_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn shared_list_enforces_service_account_prefix() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-scope@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-scope").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(token, vault_id, "allowed/one", "pw-1")
        .await;
    app.create_item(token, vault_id, "other/two", "pw-2").await;

    let scopes = vec![format!(
        "{}/prefix:allowed:read",
        vault["slug"].as_str().expect("vault slug")
    )];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, json) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=allowed", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "list failed: {:?}", json);
    let items = json["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["path"].as_str().expect("path"), "allowed/one");

    let (status, _) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=other", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn shared_list_supports_cursor_pagination() {
    let app = TestApp::new_with_smk().await;
    let user = app.register("shared-cursor@example.com", "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-cursor").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(token, vault_id, "alpha/one", "pw-1").await;
    app.create_item(token, vault_id, "alpha/two", "pw-2").await;
    app.create_item(token, vault_id, "alpha/three", "pw-3")
        .await;

    let (status, first) = app
        .get_json(
            &format!(
                "/v1/shared/items?vault_id={}&prefix=alpha&limit=1",
                vault_id
            ),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("cursor")
        .replace('+', "%2B");

    let (status, second) = app
        .get_json(
            &format!(
                "/v1/shared/items?vault_id={}&prefix=alpha&limit=1&cursor={}",
                vault_id, cursor
            ),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = second["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn shared_list_rejects_malformed_cursor_and_caps_payload_pages() {
    let app = TestApp::new_with_smk().await;
    let user = app
        .register("shared-list-bounds@example.com", "password")
        .await;
    let token = user["access_token"].as_str().expect("token");
    let vault = app.create_shared_vault(token, "shared-list-bounds").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    for index in 0..5 {
        app.create_item(
            token,
            vault_id,
            &format!("bounded/item-{index}"),
            "password",
        )
        .await;
    }

    let (status, body) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={vault_id}&limit=500"),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bounded list failed: {body:?}");
    assert_eq!(body["items"].as_array().map(Vec::len), Some(4));
    assert!(body["next_cursor"].is_string());

    let (status, body) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={vault_id}&cursor=malformed"),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "cursor body: {body:?}");
    assert_eq!(body["error"], "invalid_cursor");
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn ordinary_item_summaries_are_explicitly_paginated() {
    let app = TestApp::new_with_smk().await;
    let user = app
        .register("ordinary-list-page@example.com", "password")
        .await;
    let token = user["access_token"].as_str().expect("token");
    let vault = app.create_shared_vault(token, "ordinary-list-page").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    for index in 0..3 {
        app.create_item(
            token,
            vault_id,
            &format!("ordinary/item-{index}"),
            "password",
        )
        .await;
    }

    let (status, first) = app
        .get_json(&format!("/v1/vaults/{vault_id}/items?limit=1"), Some(token))
        .await;
    assert_eq!(status, StatusCode::OK, "first page: {first:?}");
    assert_eq!(first["items"].as_array().map(Vec::len), Some(1));
    assert!(first["items"][0].get("payload").is_none());
    let cursor = first["next_cursor"]
        .as_str()
        .expect("next cursor")
        .replace('+', "%2B");

    let (status, second) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items?limit=1&cursor={cursor}"),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "second page: {second:?}");
    assert_eq!(second["items"].as_array().map(Vec::len), Some(1));
    assert_ne!(first["items"][0]["id"], second["items"][0]["id"]);

    let (status, body) = app
        .get_json(
            &format!("/v1/vaults/{vault_id}/items?cursor=malformed"),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "cursor body: {body:?}");
    assert_eq!(body["error"], "invalid_cursor");
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_token_allows_shared_access() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-direct@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-direct").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(token, vault_id, "allowed/one", "pw-1")
        .await;

    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![format!("{slug}:read")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, list) = app.get_json("/v1/vaults", Some(sa_token)).await;
    assert_eq!(status, StatusCode::OK, "vault list failed: {:?}", list);
    let vaults = list["vaults"].as_array().expect("vaults array");
    assert!(
        vaults
            .iter()
            .any(|vault| vault["id"].as_str() == Some(vault_id)),
        "expected vault in list"
    );

    let (status, items) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=allowed", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "shared list failed: {:?}", items);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_catalog_is_complete_or_fails_closed_at_lookahead() {
    let app = TestApp::new_with_smk().await;
    let email = "catalog-bound@example.com";
    let user = app.register(email, "password").await;
    let _token = user["access_token"].as_str().expect("token");
    let service_account = app
        .create_service_account(email, vec!["pattern:*:read".to_string()])
        .await;
    let sa_token = service_account["token"].as_str().expect("sa token");
    let created_at = chrono::Utc::now();
    let mut expected_ids = Vec::new();

    for index in 0..199 {
        let id = uuid::Uuid::now_v7();
        expected_ids.push(id.to_string());
        let vault_key_enc = if index == 0 {
            vec![7_u8; 65_536]
        } else {
            vec![7_u8]
        };
        sqlx_core::query::query::<sqlx_postgres::Postgres>(
            r#"
            INSERT INTO vaults (
                id, slug, name, kind, encryption_type, vault_key_enc,
                cache_policy, tags, row_version, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9)
            "#,
        )
        .bind(id)
        .bind(format!("catalog-{index:03}"))
        .bind(format!("Catalog {index:03}"))
        .bind(VaultKind::Shared.as_i32())
        .bind(VaultEncryptionType::Server.as_i32())
        .bind(vault_key_enc)
        .bind(CachePolicy::Full.as_i32())
        .bind(sqlx_core::types::Json(Vec::<String>::new()))
        .bind(created_at)
        .execute(&app.pool)
        .await
        .expect("insert catalog vault");
    }

    expected_ids.sort_unstable();
    let (status, body) = app.get_json("/v1/vaults", Some(sa_token)).await;
    assert_eq!(status, StatusCode::OK, "catalog body: {body:?}");
    let actual_ids = body["vaults"]
        .as_array()
        .expect("vault array")
        .iter()
        .map(|vault| vault["id"].as_str().expect("vault id").to_string())
        .collect::<Vec<_>>();
    assert_eq!(actual_ids, expected_ids, "stable created_at/id ordering");

    sqlx_core::query::query::<sqlx_postgres::Postgres>(
        r#"
        INSERT INTO vaults (
            id, slug, name, kind, encryption_type, vault_key_enc,
            cache_policy, tags, row_version, created_at
        )
        VALUES ($1, 'catalog-199', 'Catalog 199', $2, $3, $4, $5, $6, 1, $7)
        "#,
    )
    .bind(uuid::Uuid::now_v7())
    .bind(VaultKind::Shared.as_i32())
    .bind(VaultEncryptionType::Server.as_i32())
    .bind(vec![7_u8])
    .bind(CachePolicy::Full.as_i32())
    .bind(sqlx_core::types::Json(Vec::<String>::new()))
    .bind(created_at)
    .execute(&app.pool)
    .await
    .expect("insert lookahead vault");

    let (status, body) = app.get_json("/v1/vaults", Some(sa_token)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "catalog_too_large");
    assert!(
        body.get("vaults").is_none(),
        "must not return a partial catalog"
    );
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn vault_create_rejects_noncanonical_or_oversized_catalog_metadata() {
    let app = TestApp::new_with_smk().await;
    let user = app.register("vault-contract@example.com", "password").await;
    let token = user["access_token"].as_str().expect("token");

    for (slug, name, error) in [
        ("x".repeat(129), "Name".to_string(), "invalid_slug"),
        ("bad slug".to_string(), "Name".to_string(), "invalid_slug"),
        ("valid-slug".to_string(), "x".repeat(201), "invalid_name"),
        (
            "valid-slug".to_string(),
            " Name".to_string(),
            "invalid_name",
        ),
    ] {
        let (status, body) = app
            .send_json(
                Method::POST,
                "/v1/vaults",
                Some(token),
                json!({
                    "slug": slug,
                    "name": name,
                    "kind": VaultKind::Shared.as_i32(),
                    "cache_policy": CachePolicy::Full.as_i32(),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body:?}");
        assert_eq!(body["error"], error);
    }
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_token_allows_shared_access_in_oidc_mode() {
    let app = TestApp::new_with_auth(AuthMode::Oidc, false).await;
    let email = "shared-oidc@example.com";
    let token = app.create_user_session(email).await;

    let vault = app.create_shared_vault(&token, "shared-oidc").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(&token, vault_id, "allowed/one", "pw-1")
        .await;

    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![format!("{slug}:read")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, items) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=allowed", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "shared list failed: {:?}", items);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_login_allows_shared_access_in_oidc_mode() {
    let app = TestApp::new_with_auth(AuthMode::Oidc, false).await;
    let email = "shared-oidc-login@example.com";
    let token = app.create_user_session(email).await;

    let vault = app.create_shared_vault(&token, "shared-oidc-login").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(&token, vault_id, "allowed/one", "pw-1")
        .await;

    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![format!("{slug}:read")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, login) = app
        .send_json(
            Method::POST,
            "/v1/auth/service-account",
            None,
            json!({ "token": sa_token }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sa login failed: {:?}", login);
    let access_token = login["access_token"].as_str().expect("access token");

    let (status, items) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=allowed", vault_id),
            Some(access_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "shared list failed: {:?}", items);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_token_can_set_secret_without_device_id() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-secrets-direct@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app
        .create_shared_vault(token, "shared-secrets-direct")
        .await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![
        format!("{slug}/prefix:services/web:write"),
        format!("{slug}/prefix:services/web:read"),
    ];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, created) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{}/secrets/services/web/database", vault_id),
            Some(sa_token),
            json!({ "value": "pw-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret set failed: {:?}", created);
    assert_eq!(created["created"], true);
    assert_eq!(created["value"], "pw-1");

    let (status, fetched) = app
        .get_json(
            &format!("/v1/vaults/{}/secrets/services/web/database", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret get failed: {:?}", fetched);
    assert_eq!(fetched["value"], "pw-1");

    let (status, listed) = app
        .get_json(
            &format!("/v1/vaults/{}/secrets?prefix=services%2Fweb", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret list failed: {listed:?}");
    assert_eq!(listed["secrets"][0]["path"], "/services/web/database");
    assert!(listed["secrets"][0].get("value").is_none());

    for query in ["", "?prefix=services"] {
        let (status, _) = app
            .get_json(
                &format!("/v1/vaults/{vault_id}/secrets{query}"),
                Some(sa_token),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let (status, denied) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{}/secrets/services/web-old", vault_id),
            Some(sa_token),
            json!({ "value": "pw-2" }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "sibling prefix unexpectedly allowed: {:?}",
        denied
    );
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_access_token_can_set_secret_without_device_id() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-secrets-sa@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-secrets-sa").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![
        format!("{slug}/prefix:allowed:write"),
        format!("{slug}/prefix:allowed:read"),
    ];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, login) = app
        .send_json(
            Method::POST,
            "/v1/auth/service-account",
            None,
            json!({ "token": sa_token }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sa login failed: {:?}", login);
    let access_token = login["access_token"].as_str().expect("access token");

    let (status, created) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{}/secrets/allowed/one", vault_id),
            Some(access_token),
            json!({ "value": "pw-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret set failed: {:?}", created);
    assert_eq!(created["created"], true);
    assert_eq!(created["value"], "pw-1");

    let (status, fetched) = app
        .get_json(
            &format!("/v1/vaults/{}/secrets/allowed/one", vault_id),
            Some(access_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret get failed: {:?}", fetched);
    assert_eq!(fetched["value"], "pw-1");
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn coordinated_rotation_requires_explicit_service_account_rotate_scope() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-rotation-sa@example.com";
    let user = app.register(email, "password").await;
    let owner_token = user["access_token"].as_str().expect("token");
    let vault = app
        .create_shared_vault(owner_token, "shared-rotation-sa")
        .await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let (status, created) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{vault_id}/secrets/allowed/database"),
            Some(owner_token),
            json!({"value": "previous-password", "policy": "default"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret create failed: {created:?}");
    let item_id = created["item_id"].as_str().expect("item id");

    let rotate_account = app
        .create_service_account(
            email,
            vec![
                format!("{slug}/prefix:allowed:read"),
                format!("{slug}/prefix:allowed:rotate"),
            ],
        )
        .await;
    let rotate_token = rotate_account["token"].as_str().expect("rotate token");
    let (status, login) = app
        .send_json(
            Method::POST,
            "/v1/auth/service-account",
            None,
            json!({"token": rotate_token}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sa login failed: {login:?}");
    let access_token = login["access_token"].as_str().expect("access token");

    let (status, started) = app
        .send_json(
            Method::POST,
            &format!("/v1/shared/items/{item_id}/rotate/start"),
            Some(access_token),
            json!({"policy": "default"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "rotation start failed: {started:?}");
    assert_eq!(started["state"], "rotating");
    assert_eq!(started["previous_version"], created["version"]);
    assert_ne!(started["candidate"], "previous-password");

    let (status, _) = app
        .send_json(
            Method::POST,
            &format!("/v1/shared/items/{item_id}/rotate/abort"),
            Some(access_token),
            json!({"reason": "force must remain admin-only", "force": true}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, aborted) = app
        .send_json(
            Method::POST,
            &format!("/v1/shared/items/{item_id}/rotate/abort"),
            Some(access_token),
            json!({"reason": "test cleanup", "force": false}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "rotation abort failed: {aborted:?}");

    let write_account = app
        .create_service_account(email, vec![format!("{slug}/prefix:allowed:write")])
        .await;
    let write_token = write_account["token"].as_str().expect("write token");
    let (status, login) = app
        .send_json(
            Method::POST,
            "/v1/auth/service-account",
            None,
            json!({"token": write_token}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "write sa login failed: {login:?}");
    let write_access = login["access_token"].as_str().expect("write access");
    let (status, _) = app
        .send_json(
            Method::POST,
            &format!("/v1/shared/items/{item_id}/rotate/start"),
            Some(write_access),
            json!({"policy": "default"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_access_token_can_manage_shared_items_without_device_id() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-items-sa@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-items-sa").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![
        format!("{slug}/prefix:allowed:read"),
        format!("{slug}/prefix:allowed:write"),
    ];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    let (status, login) = app
        .send_json(
            Method::POST,
            "/v1/auth/service-account",
            None,
            json!({ "token": sa_token }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sa login failed: {:?}", login);
    let access_token = login["access_token"].as_str().expect("access token");

    let (status, created) = app
        .send_json(
            Method::POST,
            "/v1/shared/items",
            Some(access_token),
            json!({
                "vault_id": vault_id,
                "path": "allowed/one",
                "type_id": "database",
                "payload": {
                    "v": 1,
                    "typeId": "database",
                    "fields": {
                        "database_url": { "kind": "text", "value": "postgres://one" }
                    }
                }
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "shared create failed: {:?}",
        created
    );
    let item_id = created["id"].as_str().expect("item id");

    let (status, updated) = app
        .send_json(
            Method::PUT,
            &format!("/v1/shared/items/{}", item_id),
            Some(access_token),
            json!({
                "payload": {
                    "v": 1,
                    "typeId": "database",
                    "fields": {
                        "database_url": { "kind": "text", "value": "postgres://two" }
                    }
                }
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "shared update failed: {:?}",
        updated
    );
    assert_eq!(
        updated["payload"]["fields"]["database_url"]["value"],
        "postgres://two"
    );

    let (status, deleted) = app
        .send_json(
            Method::DELETE,
            &format!("/v1/shared/items/{}", item_id),
            Some(access_token),
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "shared delete failed: {:?}",
        deleted
    );
    assert!(deleted.is_null());

    let (status, direct_detail) = app
        .get_json(
            &format!("/v1/vaults/{}/items/{}", vault_id, item_id),
            Some(access_token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "direct current-item GET exposed tombstone payload: {:?}",
        direct_detail
    );

    let (status, shared_detail) = app
        .get_json(&format!("/v1/shared/items/{}", item_id), Some(access_token))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "shared current-item GET exposed tombstone payload: {:?}",
        shared_detail
    );
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn secret_created_via_secrets_endpoint_is_visible_via_shared_items_api() {
    let app = TestApp::new_with_smk().await;
    let user = app
        .register("shared-secrets-contract@example.com", "password")
        .await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app
        .create_shared_vault(token, "shared-secrets-contract")
        .await;
    let vault_id = vault["id"].as_str().expect("vault id");

    let (status, created) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{}/secrets/alpha/one", vault_id),
            Some(token),
            json!({ "value": "pw-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "secret set failed: {:?}", created);
    assert_eq!(created["path"], "/alpha/one");

    let (status, list) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=alpha", vault_id),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "shared list failed: {:?}", list);
    let items = list["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "expected exactly one shared item");
    assert_eq!(items[0]["path"], "alpha/one");
    assert_eq!(items[0]["payload"]["fields"]["value"]["value"], "pw-1");
    assert_eq!(items[0]["payload"]["fields"]["policy"]["value"], "default");

    let item_id = items[0]["id"].as_str().expect("item id");
    let (status, detail) = app
        .get_json(&format!("/v1/shared/items/{}", item_id), Some(token))
        .await;
    assert_eq!(status, StatusCode::OK, "shared detail failed: {:?}", detail);
    assert_eq!(detail["path"], "alpha/one");
    assert_eq!(detail["payload"]["fields"]["value"]["value"], "pw-1");
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn service_account_token_allows_shared_access_for_system_owner() {
    let app = TestApp::new_with_smk().await;
    let email = "shared-system@example.com";
    let user = app.register(email, "password").await;
    let token = user["access_token"].as_str().expect("token");

    let vault = app.create_shared_vault(token, "shared-system").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    app.create_item(token, vault_id, "allowed/one", "pw-1")
        .await;

    let slug = vault["slug"].as_str().expect("vault slug");
    let scopes = vec![format!("{slug}/prefix:allowed:read")];
    let service_account = app.create_service_account(email, scopes).await;
    let sa_token = service_account["token"].as_str().expect("sa token");

    app.set_user_status(email, UserStatus::System).await;

    let (status, items) = app
        .get_json(
            &format!("/v1/shared/items?vault_id={}&prefix=allowed", vault_id),
            Some(sa_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "shared list failed: {:?}", items);
}
