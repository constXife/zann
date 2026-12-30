//! Local vault read models and commands.

pub use zann_core::vault_search::{SearchMatch, VaultQuery};
pub use zann_core::{ItemSubtitle, UpdatedRange, VaultKind};

#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub unlocked: bool,
}

#[derive(Debug, Clone)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub kind: VaultKind,
    pub is_default: bool,
    pub item_count: u64,
}

#[derive(Debug, Clone)]
pub struct ItemsFilter {
    pub updated: Option<UpdatedRange>,
    pub query: Option<VaultQuery>,
    pub include_deleted: bool,
}

#[derive(Debug, Clone)]
pub struct Page {
    pub limit: u32,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ItemSummary {
    pub revision: String,
    pub id: String,
    pub title: String,
    pub path: String,
    pub type_id: String,
    /// Who or where the item is for; see `zann_core::item_subtitle`.
    pub subtitle: Option<ItemSubtitle>,
    pub search_match: Option<SearchMatch>,
    pub custom_icon: Option<zann_core::ItemIcon>,
    pub favicon_rgba: Option<Vec<u8>>,
    pub card_network: Option<zann_core::CardNetwork>,
    pub deleted: bool,
}

#[derive(Debug, Clone)]
pub struct ItemCountsView {
    pub all: u64,
    pub trash: u64,
    pub by_type: Vec<ItemTypeCount>,
}

#[derive(Debug, Clone)]
pub struct ItemTypeCount {
    pub type_id: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct ItemPage {
    pub items: Vec<ItemSummary>,
    pub next_cursor: Option<String>,
    pub total_count: u64,
    pub counts: ItemCountsView,
}

#[derive(Clone)]
pub struct ItemDetail {
    pub id: String,
    pub title: String,
    pub path: String,
    pub type_id: String,
    pub payload_json: String,
}

impl std::fmt::Debug for ItemDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemDetail(<redacted>)")
    }
}

#[derive(Clone)]
pub struct ItemCreate {
    pub title: String,
    pub path: String,
    pub type_id: String,
    pub payload_json: String,
}

impl std::fmt::Debug for ItemCreate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemCreate(<redacted>)")
    }
}

#[derive(Clone)]
pub struct ItemUpdate {
    pub title: String,
    pub path: String,
    pub type_id: String,
    pub payload_json: String,
}

impl std::fmt::Debug for ItemUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemUpdate(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct ItemHistorySummary {
    pub id: String,
    pub version: i64,
    pub checksum: String,
    pub change_type: zann_core::ChangeType,
    pub changed_by_name: Option<String>,
    pub changed_by_email: String,
    pub created_at: String,
    pub pending: bool,
}

#[derive(Clone)]
pub struct ItemHistoryDetail {
    pub version: i64,
    pub checksum: String,
    pub payload_json: String,
}

impl std::fmt::Debug for ItemHistoryDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemHistoryDetail(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct BackupImportOptions {
    /// Explicit destination server storage. A missing target is rejected;
    /// backup never selects another account or creates standalone storage.
    pub target_storage_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BackupExportReport {
    pub path: String,
    pub storages_count: u64,
    pub vaults_count: u64,
    pub items_count: u64,
}

#[derive(Debug, Clone)]
pub struct BackupImportReport {
    pub imported_items: u64,
    pub skipped_existing: u64,
    pub skipped_missing_storage: u64,
    pub skipped_missing_vault: u64,
    pub skipped_deleted: u64,
}

#[derive(Debug, Clone)]
pub struct ApplePasswordsPreflight {
    pub total_rows: u64,
    pub importable_items: u64,
    pub duplicate_rows: u64,
    pub invalid_rows: u64,
}

#[derive(Debug, Clone)]
pub struct ApplePasswordsImportReport {
    pub imported_items: u64,
    pub renamed_items: u64,
    pub skipped_invalid: u64,
}

/// A point-in-time copy of the vault database. Still encrypted — unlike the
/// plaintext JSON an export produces — so it is only good for going back, not
/// for leaving.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub path: String,
    /// RFC 3339.
    pub created_at: String,
    pub size_bytes: u64,
}

/// What a restore did. Both paths are shown to the user: the one that was put
/// back, and the one holding what it displaced, which is how the restore is
/// undone.
#[derive(Debug, Clone)]
pub struct SnapshotRestore {
    pub restored_from: String,
    pub replaced_saved_to: String,
}

/// One fault found by [`LocalVault::verify`].
#[derive(Debug, Clone)]
pub struct VerifyProblem {
    /// `database`, `vault_key_unusable`, `checksum_mismatch` or
    /// `decrypt_failed`. Stable identifier for the UI to translate; the detail
    /// text is not.
    pub kind: String,
    pub vault_name: Option<String>,
    pub item_path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub database_ok: bool,
    pub vaults_checked: u64,
    pub vaults_skipped: u64,
    pub items_checked: u64,
    pub items_ok: u64,
    pub problems: Vec<VerifyProblem>,
}

/// How many snapshots to keep. `None` on either field disables that limit.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    pub max_count: Option<u32>,
    pub max_age_days: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct StorageSummary {
    pub id: String,
    pub name: String,
    /// Canonical authenticated account label, independently of endpoint trust.
    pub account_name: Option<String>,
    pub kind: String, // "remote"
    pub server_url: Option<String>,
}

/// Whether a server syncs a storage, from the client config rather than the
/// storage row: a server storage keeps its row, and its unsent changes, after
/// its connection is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageLink {
    /// A server connection syncs the storage.
    Connected,
    /// A server storage no connection syncs: its server was forgotten, or its
    /// sign-in never reached this client's config. Nothing syncs it until the
    /// user connects to its server again with the same account, which takes
    /// the storage and its pending changes over.
    Disconnected,
}

/// Everything a client shows about one storage's sync, read in one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSyncState {
    pub link: StorageLink,
    /// The server address the storage belongs to; `None` for a local one.
    pub server_url: Option<String>,
    /// Local changes no server has confirmed yet.
    pub pending_changes: u64,
    /// RFC 3339 UTC time, to the second, any of its vaults last finished a
    /// sync.
    pub last_synced_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AppStatus {
    pub initialized: bool, // master password has been set (vaults exist)
    pub locked: bool,
    pub storages_count: u64,
    /// A server is configured, so `remote_sync(None)` has a target.
    pub server_connected: bool,
}

/// One enrolled authenticator, as the UI needs to show it. The wrapped master
/// key is deliberately absent: clients list and label keys, they do not handle
/// key material.
#[derive(Debug, Clone)]
pub struct HardwareKey {
    pub label: String,
    pub credential_id: String,
    pub enrolled_at: String,
}

#[derive(Debug, Clone)]
pub struct RememberedUnlock {
    /// Whether this device can unlock without the master password.
    pub armed: bool,
    /// "keystore" or "hardware_key".
    pub source: String,
    pub hardware_keys: Vec<HardwareKey>,
    /// Whether hardware keys work on this platform at all.
    pub hardware_supported: bool,
}

#[derive(Debug, Clone)]
pub struct LocalSyncOutcome {
    pub status: String,
    pub vaults_reconciled: u32,
    pub pages_committed: u32,
    pub changes_committed: u32,
}

use crate::app::{SyncOutcome, SyncOutcomeStatus};
impl From<SyncOutcome> for LocalSyncOutcome {
    fn from(outcome: SyncOutcome) -> Self {
        let status = match outcome.status() {
            SyncOutcomeStatus::Complete => "complete",
            SyncOutcomeStatus::CancelledPartial => "cancelled_partial",
            SyncOutcomeStatus::DeadlinePartial => "deadline_partial",
        };
        Self {
            status: status.to_string(),
            vaults_reconciled: u32::try_from(outcome.vaults_reconciled()).unwrap_or(u32::MAX),
            pages_committed: u32::try_from(outcome.pages_committed()).unwrap_or(u32::MAX),
            changes_committed: u32::try_from(outcome.changes_committed()).unwrap_or(u32::MAX),
        }
    }
}

/// Identifies the exact row shown when a trash action was requested.
pub struct TrashTarget {
    pub id: String,
    pub revision: String,
}

pub enum TrashAction {
    Move(Vec<TrashTarget>),
    Restore(Vec<TrashTarget>),
    Purge(Vec<TrashTarget>),
}
