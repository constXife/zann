use async_trait::async_trait;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{EncryptedPayload, ItemSubtitle, SyncStatus, VaultKind};

#[repr(i32)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(try_from = "i32", into = "i32")]
pub enum StorageKind {
    Remote = 2,
}

impl StorageKind {
    pub const REMOTE: i32 = Self::Remote as i32;

    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<StorageKind> for i32 {
    fn from(value: StorageKind) -> Self {
        value as i32
    }
}

impl TryFrom<i32> for StorageKind {
    type Error = crate::EnumParseError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            2 => Ok(Self::Remote),
            _ => Err(crate::EnumParseError::new(
                "storage_kind",
                value.to_string(),
            )),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(try_from = "i32", into = "i32")]
pub enum AuthMethod {
    Password = 1,
    Oidc = 2,
    ServiceAccount = 3,
    Passkey = 4,
}

impl AuthMethod {
    pub const PASSWORD: i32 = Self::Password as i32;
    pub const OIDC: i32 = Self::Oidc as i32;
    pub const SERVICE_ACCOUNT: i32 = Self::ServiceAccount as i32;
    pub const PASSKEY: i32 = Self::Passkey as i32;

    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<AuthMethod> for i32 {
    fn from(value: AuthMethod) -> Self {
        value as i32
    }
}

impl TryFrom<i32> for AuthMethod {
    type Error = crate::EnumParseError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Password),
            2 => Ok(Self::Oidc),
            3 => Ok(Self::ServiceAccount),
            4 => Ok(Self::Passkey),
            _ => Err(crate::EnumParseError::new("auth_method", value.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceError {
    pub kind: String,
    pub message: String,
}

impl ServiceError {
    #[must_use]
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ServiceError {}

pub type ServiceResult<T> = Result<T, ServiceError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSummary {
    pub id: Uuid,
    pub name: String,
    pub kind: StorageKind,
    pub server_url: Option<String>,
    pub server_name: Option<String>,
    pub account_subject: Option<String>,
    pub personal_vaults_enabled: bool,
    pub auth_method: Option<AuthMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: Uuid,
    pub storage_id: Uuid,
    pub name: String,
    pub kind: VaultKind,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemPreview {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub path: String,
    pub name: String,
    pub type_id: String,
    /// Who or where the item is for, from its payload; see `item_subtitle`.
    pub subtitle: Option<ItemSubtitle>,
    #[serde(skip)]
    pub search_match: Option<crate::vault_search::SearchMatch>,
    #[serde(skip)]
    pub custom_icon: Option<crate::ItemIcon>,
    #[serde(skip)]
    pub favicon_rgba: Option<Vec<u8>>,
    /// The payment network a card's owner chose, from its payload.
    #[serde(skip)]
    pub card_network: Option<crate::CardNetwork>,
    pub sync_status: SyncStatus,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ItemCounts {
    pub all: usize,
    pub trash: usize,
    pub by_type: std::collections::HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemPreviewPage {
    pub items: Vec<ItemPreview>,
    pub next_cursor: Option<String>,
    pub total_count: usize,
    pub counts: ItemCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemDetail {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub path: String,
    pub name: String,
    pub type_id: String,
    pub payload: EncryptedPayload,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatus {
    pub initialized: bool,
    pub locked: bool,
    pub storages_count: usize,
}

/// Half-open UTC interval for an item's last modification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdatedRange {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl UpdatedRange {
    pub fn from_unix_seconds(start: i64, end: i64) -> Option<Self> {
        if start >= end {
            return None;
        }
        Some(Self {
            start: DateTime::from_timestamp(start, 0)?,
            end: DateTime::from_timestamp(end, 0)?,
        })
    }

    pub fn start(self) -> DateTime<Utc> {
        self.start
    }
    pub fn end(self) -> DateTime<Utc> {
        self.end
    }
}

#[derive(Debug, Clone, Default)]
pub struct ItemListParams {
    pub updated: Option<UpdatedRange>,
    pub query: Option<crate::vault_search::VaultQuery>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub include_deleted: bool,
}

#[async_trait]
pub trait StoragesService {
    async fn list_storages(&self) -> ServiceResult<Vec<StorageSummary>>;
    async fn get_storage(&self, storage_id: Uuid) -> ServiceResult<StorageSummary>;
}

#[async_trait]
pub trait AppService {
    async fn status(&self, locked: bool) -> ServiceResult<AppStatus>;
    async fn initialize_master_password(&self) -> ServiceResult<()>;
}

#[async_trait]
pub trait VaultsService {
    async fn list_vaults(&self, storage_id: Uuid) -> ServiceResult<Vec<VaultSummary>>;
    async fn get_vault_by_name(
        &self,
        storage_id: Uuid,
        name: &str,
    ) -> ServiceResult<Option<VaultSummary>>;
}

#[async_trait]
pub trait ItemsService {
    async fn list_items(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        params: ItemListParams,
    ) -> ServiceResult<ItemPreviewPage>;
    async fn get_item_by_path(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        path: &str,
    ) -> ServiceResult<Option<ItemDetail>>;
    async fn get_item(&self, storage_id: Uuid, item_id: Uuid) -> ServiceResult<ItemDetail>;
    async fn put_item(
        &self,
        storage_id: Uuid,
        vault_id: Uuid,
        path: String,
        type_id: String,
        payload: EncryptedPayload,
    ) -> ServiceResult<Uuid>;
    async fn delete_item(&self, storage_id: Uuid, item_id: Uuid) -> ServiceResult<()>;
}
