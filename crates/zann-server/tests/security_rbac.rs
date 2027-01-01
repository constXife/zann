use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use tower::ServiceExt;
use uuid::Uuid;
use zann_core::{CachePolicy, ChangeType, VaultKind};

use tracing_subscriber::EnvFilter;
mod support;

use tokio::sync::Semaphore;
use zann_db::repo::{UserRepo, VaultMemberRepo};
use zann_db::PgPool;
use zann_server::app::{build_router, AppState};
use zann_server::config::{AuthMode, InternalRegistration, ServerConfig};
use zann_server::domains::access_control::policies::{PolicyRule, PolicySet};
use zann_server::domains::access_control::policy_store::PolicyStore;
use zann_server::infra::security_profiles::load_security_profiles;
use zann_server::infra::usage::UsageTracker;
use zann_server::oidc::OidcJwksCache;

struct TestApp {
    _guard: support::TestGuard,
    app: axum::Router,
    pool: PgPool,
}

impl TestApp {
    async fn new(access_ttl_seconds: i64) -> Self {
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
        config.auth.mode = AuthMode::Internal;
        config.auth.internal.registration = InternalRegistration::Open;

        let usage_tracker = std::sync::Arc::new(UsageTracker::new(pool.clone(), 100));
        let (secret_policies, secret_default_policy) = support::default_secret_policies();
        let state = AppState {
            db: pool.clone(),
            db_tx_isolation: zann_server::settings::DbTxIsolation::ReadCommitted,
            started_at: std::time::Instant::now(),
            password_pepper: "pepper".to_string(),
            token_pepper: "pepper".to_string(),
            server_master_key: None,

            identity_key: support::test_identity_key(),
            access_token_ttl_seconds: access_ttl_seconds,
            refresh_token_ttl_seconds: 3600,
            argon2_semaphore: std::sync::Arc::new(Semaphore::new(4)),
            account_access: Default::default(),
            oidc_jwks_cache: OidcJwksCache::new(),
            config,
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

    async fn send_empty(&self, method: Method, uri: &str, token: Option<&str>) -> StatusCode {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {}", token));
        }
        let request = builder.body(Body::empty()).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        response.status()
    }

    async fn register(&self, email: &str, password: &str) -> serde_json::Value {
        let payload = serde_json::json!({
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

    async fn personal_vault(&self, token: &str, slug: &str) -> serde_json::Value {
        let (status, json) = self.get_json("/v1/vaults", Some(token)).await;
        assert_eq!(status, StatusCode::OK, "vault list failed: {:?}", json);
        if let Some(vaults) = json.get("vaults").and_then(|value| value.as_array()) {
            if let Some(vault) = vaults.iter().find(|vault| {
                vault
                    .get("kind")
                    .and_then(|value| value.as_i64())
                    .is_some_and(|value| value == i64::from(VaultKind::Personal.as_i32()))
            }) {
                return vault.clone();
            }
        }

        let payload = serde_json::json!({
            "slug": slug,
            "name": "Test Vault",
            "kind": VaultKind::Personal.as_i32(),
            "cache_policy": CachePolicy::Full.as_i32(),
            "vault_key_enc": [1, 2, 3],
        });
        let (status, json) = self
            .send_json(Method::POST, "/v1/vaults", Some(token), payload)
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "vault create failed: {:?}",
            json
        );
        json
    }
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn foreign_vault_access_is_forbidden() {
    let app = TestApp::new(3600).await;

    let user_a = app.register("user_a@example.com", "password-1").await;
    let user_b = app.register("user_b@example.com", "password-2").await;
    let token_a = user_a["access_token"].as_str().expect("token");
    let token_b = user_b["access_token"].as_str().expect("token");

    let vault = app.personal_vault(token_a, "vault-a").await;
    let vault_id = vault["id"].as_str().expect("vault id");

    let status = app
        .send_empty(
            Method::GET,
            &format!("/v1/vaults/{}", vault_id),
            Some(token_b),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn readonly_member_cannot_push_sync() {
    let app = TestApp::new(3600).await;

    let user_a = app.register("owner@example.com", "password-1").await;
    let user_b = app.register("readonly@example.com", "password-2").await;
    let token_a = user_a["access_token"].as_str().expect("token");
    let token_b = user_b["access_token"].as_str().expect("token");

    let vault = app.personal_vault(token_a, "vault-ro").await;
    let vault_id = Uuid::parse_str(vault["id"].as_str().expect("vault id")).expect("uuid");
    let (status, json) = app
        .send_json(
            Method::PUT,
            &format!("/v1/vaults/{vault_id}/key"),
            Some(token_a),
            serde_json::json!({ "vault_key_enc": [1, 2, 3] }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "vault key update failed: {json:?}"
    );

    let user_repo = UserRepo::new(&app.pool);
    let user_b_row = user_repo
        .get_by_email("readonly@example.com")
        .await
        .expect("user lookup")
        .expect("user");
    let member_repo = VaultMemberRepo::new(&app.pool);
    member_repo
        .create(&zann_core::VaultMember {
            vault_id,
            user_id: user_b_row.id,
            role: zann_core::VaultMemberRole::Readonly,
            created_at: Utc::now(),
        })
        .await
        .expect("member create");

    let payload = serde_json::json!({
        "vault_id": vault_id,
        "changes": [{
            "item_id": Uuid::now_v7(),
            "tags": null, "favorite": false,
            "operation": ChangeType::Update.as_i32(),
            "base_seq": 1,
        }],
    });

    let (status, _) = app
        .send_json(Method::POST, "/v1/sync/push", Some(token_b), payload)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn expired_access_token_is_rejected() {
    let app = TestApp::new(1).await;

    let user = app.register("expired@example.com", "password-1").await;
    let token = user["access_token"].as_str().expect("token");

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let status = app.send_empty(Method::GET, "/v1/vaults", Some(token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[cfg_attr(not(feature = "postgres-tests"), ignore = "requires TEST_DATABASE_URL")]
async fn foreign_vault_items_and_members_are_not_listable() {
    let app = TestApp::new(3600).await;

    let owner = app.register("owner-list@example.com", "password-1").await;
    let outsider = app
        .register("outsider-list@example.com", "password-2")
        .await;
    let owner_token = owner["access_token"].as_str().expect("token");
    let outsider_token = outsider["access_token"].as_str().expect("token");

    let vault = app.personal_vault(owner_token, "vault-list").await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let items = format!("/v1/vaults/{vault_id}/items");
    let members = format!("/v1/vaults/{vault_id}/members");

    // The member keeps access: it comes from the vault role, not from a policy rule.
    for path in [&items, &members] {
        let status = app.send_empty(Method::GET, path, Some(owner_token)).await;
        assert_eq!(status, StatusCode::OK, "owner must still list {path}");
    }

    // A non-member must not, even though `vaults` carries a `subject_type: any`
    // list rule and policy wildcards are not segment-bounded.
    for path in [&items, &members] {
        let status = app
            .send_empty(Method::GET, path, Some(outsider_token))
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "non-member must not list {path}"
        );
    }

    // Enumerating the vault collection still works; it only returns own vaults.
    let status = app
        .send_empty(Method::GET, "/v1/vaults", Some(outsider_token))
        .await;
    assert_eq!(status, StatusCode::OK, "vault collection listing regressed");
}
