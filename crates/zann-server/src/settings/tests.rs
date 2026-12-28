use super::*;
use crate::config::{AuthMode, InternalRegistration};
use base64::Engine;
use std::sync::Mutex;
use uuid::Uuid;

static ENV_LOCK: Mutex<()> = Mutex::new(());
const TEST_SMK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const TEST_IDENTITY_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

fn clear_auth_env() {
    env::remove_var("ZANN_AUTH_MODE");
    env::remove_var("ZANN_AUTH_INTERNAL_ENABLED");
    env::remove_var("ZANN_AUTH_INTERNAL_REGISTRATION");
    env::remove_var("ZANN_AUTH_OIDC_ENABLED");
    env::remove_var("ZANN_CONFIG_PATH");
}

fn clear_pepper_env() {
    env::remove_var("ZANN_PASSWORD_PEPPER");
    env::remove_var("ZANN_PASSWORD_PEPPER_FILE");
    env::remove_var("ZANN_TOKEN_PEPPER");
    env::remove_var("ZANN_TOKEN_PEPPER_FILE");
}

fn clear_metrics_env() {
    env::remove_var("ZANN_ENV");
    env::remove_var("ZANN_ALLOW_METRICS_DEBUG");
    env::remove_var("ZANN_METRICS_ENABLED");
    env::remove_var("ZANN_METRICS_ENDPOINT");
    env::remove_var("ZANN_METRICS_PROFILE");
    env::remove_var("ZANN_SMK");
    env::remove_var("ZANN_SMK_FILE");
    env::remove_var("ZANN_IDENTITY_KEY");
    env::remove_var("ZANN_IDENTITY_KEY_FILE");
}

fn set_policy_config_path() {
    let policy_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policies.default.yaml");
    let config_path =
        std::env::temp_dir().join(format!("zann-test-config-{}.yaml", Uuid::new_v4()));
    let contents = format!("policy:\n  file: {}\n", policy_path.display());
    std::fs::write(&config_path, contents).expect("write config");
    env::set_var("ZANN_CONFIG_PATH", config_path);
}

fn set_config_with_metrics(metrics_yaml: &str) {
    let policy_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policies.default.yaml");
    let config_path =
        std::env::temp_dir().join(format!("zann-test-config-{}.yaml", Uuid::new_v4()));
    let contents = format!(
        "policy:\n  file: {}\n{}\n",
        policy_path.display(),
        metrics_yaml.trim_end()
    );
    std::fs::write(&config_path, contents).expect("write config");
    env::set_var("ZANN_CONFIG_PATH", config_path);
}

fn set_config_with_tracing(tracing_yaml: &str) {
    let policy_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policies.default.yaml");
    let config_path =
        std::env::temp_dir().join(format!("zann-test-config-{}.yaml", Uuid::new_v4()));
    let contents = format!(
        "policy:\n  file: {}\n{}\n",
        policy_path.display(),
        tracing_yaml.trim_end()
    );
    std::fs::write(&config_path, contents).expect("write config");
    env::set_var("ZANN_CONFIG_PATH", config_path);
}

fn set_config_with_auth(auth_yaml: &str) {
    let policy_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policies.default.yaml");
    let config_path =
        std::env::temp_dir().join(format!("zann-test-config-{}.yaml", Uuid::new_v4()));
    let contents = format!(
        "policy:\n  file: {}\n{}\n",
        policy_path.display(),
        auth_yaml.trim_end()
    );
    std::fs::write(&config_path, contents).expect("write config");
    env::set_var("ZANN_CONFIG_PATH", config_path);
}

#[test]
fn default_auth_config_is_internal_disabled() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    set_policy_config_path();

    let settings = Settings::from_env_with_options(false).expect("settings");
    assert!(matches!(settings.config.auth.mode, AuthMode::Internal));
    assert!(matches!(
        settings.config.auth.internal.registration,
        InternalRegistration::Disabled
    ));
    assert!(!settings.config.auth.oidc.enabled);
}

#[test]
fn invalid_auth_config_fails_fast() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_config_with_auth(
        r#"auth:
  internal:
    registration: invite_only
"#,
    );

    let err = Settings::from_env_with_options(false).expect_err("config should fail");
    assert!(err.contains("config parse failed"));
    assert!(err.contains("line ") && err.contains("column "));
    assert!(!err.contains("invite_only"));
}

#[test]
fn duplicate_policy_keys_fail_without_disclosing_configuration() {
    let file = tempfile::NamedTempFile::new().expect("temporary policy file");
    std::fs::write(
        file.path(),
        "- name: private_marker\n  effect: allow\n  effect: deny\n",
    )
    .expect("write policy file");
    let mut config = ServerConfig::default();
    let path = file.path().to_str().expect("UTF-8 path");
    config.policy.file = Some(path.to_owned());
    let err = env_config::load_policies(&config).expect_err("duplicate effect");
    assert!(err.contains(path));
    assert!(err.contains("duplicate YAML key"));
    assert!(err.contains("line 3, column"));
    assert!(!err.contains("private_marker"));
}

#[test]
fn explicit_missing_config_path_fails_fast() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    env::set_var(
        "ZANN_CONFIG_PATH",
        std::env::temp_dir()
            .join(format!("zann-missing-config-{}.yaml", Uuid::new_v4()))
            .display()
            .to_string(),
    );

    let err = Settings::from_env_with_options(false).expect_err("config should fail");
    assert!(err.contains("config file not found"));
}

#[test]
fn auth_env_overrides_apply() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_policy_config_path();
    env::set_var("ZANN_AUTH_MODE", "oidc");
    env::set_var("ZANN_AUTH_INTERNAL_ENABLED", "false");
    env::set_var("ZANN_AUTH_INTERNAL_REGISTRATION", "disabled");
    env::set_var("ZANN_AUTH_OIDC_ENABLED", "true");

    let settings = Settings::from_env_with_options(false).expect("settings");
    assert!(matches!(settings.config.auth.mode, AuthMode::Oidc));
    assert!(!settings.config.auth.internal.enabled);
    assert!(matches!(
        settings.config.auth.internal.registration,
        InternalRegistration::Disabled
    ));
    assert!(settings.config.auth.oidc.enabled);
}

#[test]
fn internal_auth_requires_password_pepper() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_policy_config_path();
    env::set_var("ZANN_TOKEN_PEPPER", "test-token-pepper");
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);

    let settings = Settings::from_env_with_options(true).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing
        .iter()
        .any(|value| value.contains("ZANN_PASSWORD_PEPPER or ZANN_PASSWORD_PEPPER_FILE")));
}

#[test]
fn oidc_only_allows_missing_password_pepper() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_config_with_auth(
        r#"auth:
  mode: oidc
  internal:
    enabled: false
  oidc:
    enabled: true
"#,
    );
    env::set_var("ZANN_TOKEN_PEPPER", "test-token-pepper");
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);

    let settings = Settings::from_env_with_options(true).expect("settings");
    assert!(settings.password_pepper.is_empty());
    assert_eq!(settings.token_pepper, "test-token-pepper");
    assert!(preflight(&settings).is_ok());
}

#[test]
fn oidc_only_requires_token_pepper() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_config_with_auth(
        r#"auth:
  mode: oidc
  internal:
    enabled: false
  oidc:
    enabled: true
"#,
    );
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);

    let settings = Settings::from_env_with_options(true).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing
        .iter()
        .any(|value| value.contains("ZANN_TOKEN_PEPPER or ZANN_TOKEN_PEPPER_FILE")));
}
#[test]
fn metrics_enabled_requires_profile() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);
    set_config_with_metrics("metrics:\n  enabled: true\n");

    let settings = Settings::from_env_with_options(false).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing
        .iter()
        .any(|value| { value.contains("metrics.profile must be set when metrics.enabled=true") }));
}

#[test]
fn metrics_profile_prod_allowed_in_production() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);
    env::set_var("ZANN_ENV", "production");
    set_config_with_metrics("metrics:\n  enabled: true\n  profile: prod\n");

    let settings = Settings::from_env_with_options(false).expect("settings");
    assert!(preflight(&settings).is_ok());
}

#[test]
fn metrics_profile_non_prod_blocked_in_production() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);
    env::set_var("ZANN_ENV", "production");
    set_config_with_metrics("metrics:\n  enabled: true\n  profile: staging\n");

    let settings = Settings::from_env_with_options(false).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing
        .iter()
        .any(|value| value.contains("metrics.profile must be prod when ZANN_ENV=production")));
}

#[test]
fn metrics_profile_debug_requires_allow_flag() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);
    set_config_with_metrics("metrics:\n  enabled: true\n  profile: debug\n");

    let settings = Settings::from_env_with_options(false).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing.iter().any(|value| {
        value.contains("metrics.profile=debug requires ZANN_ALLOW_METRICS_DEBUG=true")
    }));
}

#[test]
fn metrics_profile_debug_allowed_with_flag() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    env::set_var("ZANN_SMK", TEST_SMK);
    env::set_var("ZANN_IDENTITY_KEY", TEST_IDENTITY_KEY);
    env::set_var("ZANN_ALLOW_METRICS_DEBUG", "true");
    set_config_with_metrics("metrics:\n  enabled: true\n  profile: debug\n");

    let settings = Settings::from_env_with_options(false).expect("settings");
    assert!(preflight(&settings).is_ok());
}

#[test]
fn tracing_otel_config_parses() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_metrics_env();
    set_config_with_tracing(
        r#"tracing:
  otel:
    enabled: true
    endpoint: "http://tempo:4318"
    service_name: "zann-server"
    sampling_ratio: 0.25
"#,
    );

    let settings = Settings::from_env_with_options(false).expect("settings");
    assert!(settings.config.tracing.otel.enabled);
    assert_eq!(
        settings.config.tracing.otel.endpoint.as_deref(),
        Some("http://tempo:4318")
    );
    assert_eq!(
        settings.config.tracing.otel.service_name.as_deref(),
        Some("zann-server")
    );
    assert_eq!(settings.config.tracing.otel.sampling_ratio, Some(0.25));
}

#[test]
fn bundled_server_configs_deserialize_with_the_runtime_schema() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    for name in ["ci.yaml", "dev.yaml", "config.example.yaml"] {
        let path = dir.join(name);
        env_config::load_config(path.to_str().expect("UTF-8 path")).expect("bundled config");
    }
}

#[test]
fn config_files_do_not_ship_a_master_key() {
    let config_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let entries = std::fs::read_dir(&config_dir).expect("read config dir");
    let mut checked = 0;
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|value| value.to_str()) != Some("yaml") {
            continue;
        }
        let contents = std::fs::read_to_string(&path).expect("read config file");
        let parsed: serde_json::Value = zann_yaml::from_str(&contents).expect("parse config file");
        assert!(
            parsed
                .get("server")
                .and_then(|server| server.get("master_key"))
                .is_none(),
            "{} must not set server.master_key: secrets must not ship in the repo",
            path.display()
        );
        checked += 1;
    }
    assert!(checked > 0, "expected config yaml files to check");
}

#[test]
fn smk_file_env_beats_inline_config_key() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    let smk_path = std::env::temp_dir().join(format!("zann-test-smk-{}.b64", Uuid::new_v4()));
    std::fs::write(&smk_path, TEST_SMK).expect("write smk file");
    set_config_with_auth(&format!(
        "server:\n  master_key: \"{}\"\n",
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    ));
    env::set_var("ZANN_SMK_FILE", &smk_path);

    let settings = Settings::from_env_with_options(false).expect("settings");
    let key = settings.server_master_key.expect("master key");
    let expected: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(TEST_SMK)
        .expect("decode expected key")
        .try_into()
        .expect("expected key length");
    assert!(key.as_bytes() == &expected);

    env::remove_var("ZANN_SMK_FILE");
    let _ = std::fs::remove_file(&smk_path);
}

#[test]
fn publicly_known_dev_master_key_fails_preflight() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_policy_config_path();
    env::set_var("ZANN_TOKEN_PEPPER", "test-token-pepper");
    env::set_var("ZANN_PASSWORD_PEPPER", "test-password-pepper");
    env::set_var("ZANN_SMK", "/xdJ8wIDGMQFwaChfY3k7qo1GlzYgR3peAMOFg/0u9w=");

    let settings = Settings::from_env_with_options(true).expect("settings");
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert!(missing
        .iter()
        .any(|value| value.contains("publicly known committed dev key")));
}

fn ready_for_preflight() {
    clear_auth_env();
    clear_pepper_env();
    clear_metrics_env();
    set_policy_config_path();
    env::set_var("ZANN_TOKEN_PEPPER", "test-token-pepper");
    env::set_var("ZANN_PASSWORD_PEPPER", "test-password-pepper");
    env::set_var("ZANN_SMK", TEST_SMK);
}

#[test]
fn missing_identity_key_fails_preflight() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    ready_for_preflight();

    let settings = Settings::from_env_with_options(true).expect("settings");
    assert!(settings.identity_key.is_none());
    let missing = preflight(&settings).expect_err("preflight should fail");
    assert_eq!(
        missing.len(),
        1,
        "only the identity key is missing: {missing:?}"
    );
    assert!(missing[0].contains("ZANN_IDENTITY_KEY_FILE or server.identity_key_file"));
}

#[test]
fn identity_key_file_keeps_server_id_across_restarts() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    ready_for_preflight();
    let dir = std::env::temp_dir().join(format!("zann-test-identity-{}", Uuid::new_v4()));
    let key_path = dir.join("state").join("identity-key");
    env::set_var("ZANN_IDENTITY_KEY_FILE", &key_path);

    let first = Settings::from_env_with_options(true).expect("first start");
    assert!(preflight(&first).is_ok());
    assert!(key_path.is_file(), "first start persists the generated key");
    let second = Settings::from_env_with_options(true).expect("restart");

    let public_key = |settings: &Settings| {
        settings
            .identity_key
            .as_ref()
            .expect("identity key")
            .verifying_key()
            .to_bytes()
    };
    assert_eq!(public_key(&first), public_key(&second));
    env::remove_var("ZANN_IDENTITY_KEY_FILE");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unreadable_identity_key_fails_settings_load() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    ready_for_preflight();

    env::set_var("ZANN_IDENTITY_KEY", "not base64");
    let err = Settings::from_env_with_options(true).expect_err("invalid inline key");
    assert!(err.contains("ZANN_IDENTITY_KEY invalid"), "{err}");

    env::remove_var("ZANN_IDENTITY_KEY");
    let key_path = std::env::temp_dir().join(format!("zann-test-identity-{}.b64", Uuid::new_v4()));
    std::fs::write(&key_path, "c2hvcnQ=").expect("write short key");
    env::set_var("ZANN_IDENTITY_KEY_FILE", &key_path);
    let err = Settings::from_env_with_options(true).expect_err("short key file");
    assert!(err.contains("identity key file invalid"), "{err}");
    env::remove_var("ZANN_IDENTITY_KEY_FILE");
    let _ = std::fs::remove_file(&key_path);
}
