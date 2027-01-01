//! Native settings screen backed by shared semantics and platform capabilities.
//!
//! The sections and choices match the product contract, while libcosmic owns
//! the actual controls. Unsupported workflows are omitted instead of exposing
//! inert desktop controls.

use std::path::PathBuf;

use cosmic::dialog::file_chooser::{self, FileFilter};
use cosmic::iced::{Alignment, Length, Task};
use cosmic::{theme, widget, Element};
use zann_client::app::local::{
    ApplePasswordsImportReport, ApplePasswordsPreflight, BackupExportReport, RememberedUnlock,
    Snapshot, SnapshotRestore, StorageSummary, VerifyReport,
};
use zann_ui_core::settings::{AUTO_LOCK_MINUTES, CLIPBOARD_SECONDS, REVEAL_SECONDS};
use zann_ui_core::{DevicePreferences, SettingsSection, LANGUAGES};

use crate::backend::local;
use crate::backend::off_thread;
use crate::i18n::{t, t_args};
use crate::preferences::Change;
use crate::session::Session;

const DOCS_URL: &str = "https://docs.zann.app";
const SOURCE_URL: &str = "https://github.com/constxife/zann";

pub struct State {
    password: password::State,
    export: export::State,
    encrypted_backup: encrypted_backup::State,
    passkeys: passkey::State,
    account_keys: account_access::AccountKeys,
    browser_pairings: Option<zann_daemon::PairingSettings>,
    browser_code: Option<browser::ActiveCode>,
    browser_confirm_revoke: Option<String>,
    confirm_remove_key: Option<String>,
    section: SettingsSection,
    preferences: DevicePreferences,
    close_to_tray: bool,
    remembered: Option<RememberedUnlock>,
    storages: Vec<StorageSummary>,
    data_root: PathBuf,
    enrolling: bool,
    unlock_busy: bool,
    syncing: bool,
    busy: bool,
    error: Option<String>,
    /// Result of the last export, kept on screen so the path can be read off
    /// and the file found.
    exported: Option<BackupExportReport>,
    import_open: bool,
    import_format: ImportFormat,
    apple_selection: Option<AppleSelection>,
    apple_imported: Option<ApplePasswordsImportReport>,
    import_target_storage_id: String,
    refresh_vault_on_close: bool,
    snapshots: Vec<Snapshot>,
    /// The snapshot a restore has been asked for but not yet confirmed.
    /// Restoring throws away everything since it was taken, so it is never one
    /// click away from a list of dates.
    confirming: Option<Snapshot>,
    verified: Option<Box<VerifyReport>>,
    /// A server that refused to sync because its identity changed.
    stale_server: Option<StaleServer>,
    /// A server storage no connection syncs any more.
    disconnected: Option<Disconnected>,
}

/// A server storage whose connection is gone: its items and unsent changes
/// stay here, and reach the server again once the user connects to the same
/// address and account, which takes the storage over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disconnected {
    pub storage_id: String,
    pub server_url: Option<String>,
    pub pending_changes: u64,
}

/// A server whose identity changed, and what forgetting it leaves behind.
///
/// Forgetting removes only the pinned identity and the stored sign-in; the
/// storage's items and its unsynced changes stay on this device. Those
/// changes reach the server again only through the same server and account,
/// so the user sees how many there are and confirms before forgetting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleServer {
    pub storage_id: String,
    /// Unconfirmed local changes; `None` while still being counted, and the
    /// server cannot be forgotten before the count is known.
    pub pending_changes: Option<u64>,
    pub confirming: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportFormat {
    #[default]
    ApplePasswordsCsv,
    PasskeyCxf,
    PasskeyBitwarden,
    PasskeyKeepassXc,
    PasskeyKeepassXml,
}

impl ImportFormat {
    pub(super) const ALL: [Self; 5] = [
        Self::ApplePasswordsCsv,
        Self::PasskeyCxf,
        Self::PasskeyBitwarden,
        Self::PasskeyKeepassXc,
        Self::PasskeyKeepassXml,
    ];

    pub(super) fn index(self) -> usize {
        match self {
            Self::ApplePasswordsCsv => 0,
            Self::PasskeyCxf => 1,
            Self::PasskeyBitwarden => 2,
            Self::PasskeyKeepassXc => 3,
            Self::PasskeyKeepassXml => 4,
        }
    }

    pub(super) fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or_default()
    }

    pub(super) fn passkey_format_index(self) -> Option<usize> {
        match self {
            Self::ApplePasswordsCsv => None,
            Self::PasskeyCxf => Some(0),
            Self::PasskeyBitwarden => Some(1),
            Self::PasskeyKeepassXc => Some(2),
            Self::PasskeyKeepassXml => Some(3),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AppleSelection {
    path: String,
    preflight: ApplePasswordsPreflight,
}

#[derive(Clone, Debug)]
pub struct Loaded {
    remembered: RememberedUnlock,
    storages: Vec<StorageSummary>,
    current_storage_id: String,
}

#[derive(Clone, Debug)]
pub enum Message {
    Browser(browser::Message),
    AccountKeys(account_access::Message),
    Password(password::Message),
    Select(SettingsSection),
    Set(Change),
    Loaded(Result<Loaded, String>),
    RememberedLoaded(Result<RememberedUnlock, String>),
    Enroll,
    AskRemove(String),
    CancelRemove,
    Remove(String),
    UseKeystore,
    Forget,
    Export,
    ExportPasskeys,
    ExportStepUp(export::Message),
    EncryptedBackup(encrypted_backup::Message),
    OpenImport,
    CloseImport,
    SelectImportFormat(usize),
    SelectImportStorage(usize),
    Passkey(passkey::Message),
    ChooseApplePasswords,
    ApplePrepared(Result<Option<AppleSelection>, String>),
    ImportApplePasswords,
    AppleImported(Result<ApplePasswordsImportReport, String>),
    Snapshot,
    Snapshots(Result<Vec<Snapshot>, String>),
    /// Ask for a restore. Shows the confirmation; does not touch anything.
    AskRestore(Box<Snapshot>),
    CancelRestore,
    ConfirmRestore(String),
    Restored(Result<Box<SnapshotRestore>, String>),
    Verify,
    Verified(Result<VerifyReport, String>),
    SyncNow(String),
    Synced(String, Result<(), local::SyncFailure>),
    PendingCounted(String, Result<u64, String>),
    /// Ask to forget the stale server. Shows the confirmation only.
    AskForget,
    CancelForget,
    ConfirmForget,
    Forgotten(String, Result<Option<String>, String>),
    /// Connect again to the disconnected storage's server.
    Reconnect,
    AddServer,
    Open(String),
    Close,
    CloseLoaded(Result<local::ItemsPage, String>),
}

pub enum Outcome {
    None,
    Task(Task<Message>),
    Changed(Change),
    /// Clipboard effects use the native shell's generation and clear policy.
    Copy(String),
    Sync(String),
    AddServer,
    /// The stale server is forgotten, or the storage's connection is gone;
    /// connect again, starting from its address when there is one.
    Reconnect {
        storage_id: String,
        server_url: Option<String>,
    },
    Open(String),
    Close {
        page: Option<local::ItemsPage>,
    },
    /// A restore replaced the database, so the vault is locked and the screens
    /// behind this one are showing rows that no longer exist.
    Restored {
        notice: String,
    },
}

impl State {
    pub fn new(preferences: DevicePreferences, close_to_tray: bool, data_root: PathBuf) -> Self {
        Self {
            password: password::State::default(),
            export: export::State::default(),
            encrypted_backup: encrypted_backup::State::default(),
            passkeys: passkey::State::default(),
            account_keys: account_access::AccountKeys::default(),
            browser_pairings: None,
            browser_code: None,
            browser_confirm_revoke: None,
            confirm_remove_key: None,
            section: SettingsSection::General,
            preferences,
            close_to_tray,
            remembered: None,
            storages: Vec::new(),
            data_root,
            enrolling: false,
            unlock_busy: false,
            syncing: false,
            busy: false,
            error: None,
            exported: None,
            import_open: false,
            import_format: ImportFormat::default(),
            apple_selection: None,
            apple_imported: None,
            import_target_storage_id: String::new(),
            refresh_vault_on_close: false,
            snapshots: Vec::new(),
            confirming: None,
            verified: None,
            stale_server: None,
            disconnected: None,
        }
    }

    pub fn disconnected(&self) -> Option<&Disconnected> {
        self.disconnected.as_ref()
    }

    pub fn stale_server(&self) -> Option<&StaleServer> {
        self.stale_server.as_ref()
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn load(session: &Session) -> Task<Message> {
        let facade = session.facade();
        let snapshots = session.facade();
        let passkeys = session.facade();
        Task::batch([
            browser::load(session.browser_control(), None),
            cosmic::task::future(async move {
                Message::Loaded(
                    off_thread(move || {
                        Ok(Loaded {
                            remembered: local::remembered_unlock(&facade)?,
                            storages: local::storages(&facade)?,
                            current_storage_id: local::current_storage_id(&facade)?,
                        })
                    })
                    .await,
                )
            }),
            cosmic::task::future(async move {
                Message::Snapshots(off_thread(move || local::snapshots(&snapshots)).await)
            }),
            cosmic::task::future(async move {
                Message::Passkey(passkey::Message::Targets(
                    0,
                    off_thread(move || passkeys.passkey_targets().map_err(|e| e.to_string())).await,
                ))
            }),
        ])
    }

    fn cancel_backup_flows(&mut self) {
        self.export.cancel();
        self.encrypted_backup.cancel();
        self.passkeys.cancel();
        self.import_open = false;
        self.apple_selection = None;
        self.confirming = None;
    }

    pub fn preferences_changed(&mut self, preferences: DevicePreferences) {
        self.preferences = preferences;
    }

    pub fn close_to_tray_changed(&mut self, close_to_tray: bool) {
        self.close_to_tray = close_to_tray;
    }

    pub fn update(&mut self, message: Message, session: &Session) -> Outcome {
        match message {
            Message::Password(message) => {
                return Outcome::Task(
                    self.password
                        .update(message, session)
                        .map(Message::Password),
                )
            }
            Message::EncryptedBackup(message) => {
                if matches!(
                    message,
                    encrypted_backup::Message::Export | encrypted_backup::Message::Restore
                ) {
                    self.export.cancel();
                    self.passkeys.cancel();
                    self.import_open = false;
                    self.apple_selection = None;
                    self.confirming = None;
                }
                if matches!(
                    &message,
                    encrypted_backup::Message::Finished(
                        _,
                        _,
                        Ok(encrypted_backup::Effect::Imported(_))
                    )
                ) {
                    self.refresh_vault_on_close = true;
                }
                return Outcome::Task(
                    self.encrypted_backup
                        .update(message, session)
                        .map(Message::EncryptedBackup),
                );
            }
            Message::OpenImport => {
                if !self.busy {
                    self.cancel_backup_flows();
                    self.import_open = true;
                    self.apple_imported = None;
                    self.passkeys.clear_report();
                    if let Some(index) = self.import_format.passkey_format_index() {
                        self.passkeys.set_format(index);
                    }
                    return Outcome::Task(
                        self.passkeys.ensure_targets(session).map(Message::Passkey),
                    );
                }
            }
            Message::CloseImport => {
                if !self.busy && !self.passkeys.is_busy() {
                    self.passkeys.cancel();
                    self.import_open = false;
                    self.apple_selection = None;
                }
            }
            Message::SelectImportFormat(index) => {
                if !self.busy && !self.passkeys.is_busy() {
                    self.import_format = ImportFormat::from_index(index);
                    self.apple_selection = None;
                    self.passkeys.cancel();
                    if let Some(pk_index) = self.import_format.passkey_format_index() {
                        self.passkeys.set_format(pk_index);
                        return Outcome::Task(
                            self.passkeys.ensure_targets(session).map(Message::Passkey),
                        );
                    }
                }
            }
            Message::SelectImportStorage(index) => {
                if !self.busy {
                    if let Some(storage) = self.storages.get(index) {
                        self.import_target_storage_id = storage.id.clone();
                    }
                }
            }
            Message::Passkey(message) => {
                if matches!(&message, passkey::Message::Imported(_, Ok(_))) {
                    self.refresh_vault_on_close = true;
                    self.import_open = false;
                }
                return Outcome::Task(self.passkeys.update(message, session).map(Message::Passkey));
            }
            Message::AccountKeys(message) => return self.update_account_keys(message, session),
            Message::Browser(message) => return self.update_browser(message, session),
            Message::Select(section) => {
                if self.busy {
                    return Outcome::None;
                }
                self.cancel_backup_flows();
                self.section = section;
                if section == SettingsSection::Backups {
                    return Outcome::Task(
                        self.passkeys.ensure_targets(session).map(Message::Passkey),
                    );
                }
            }
            Message::Set(change) => return Outcome::Changed(change),
            Message::Loaded(Ok(loaded)) => {
                self.remembered = Some(loaded.remembered);
                self.storages = loaded.storages;
                self.import_target_storage_id = loaded.current_storage_id;
            }
            Message::Loaded(Err(err)) => self.error = Some(err),
            Message::RememberedLoaded(result) => {
                self.unlock_busy = false;
                self.enrolling = false;
                match result {
                    Ok(remembered) => self.remembered = Some(remembered),
                    Err(err) => self.error = Some(err),
                }
            }
            Message::Enroll => {
                if self.unlock_busy {
                    return Outcome::None;
                }
                self.unlock_busy = true;
                self.enrolling = true;
                self.error = None;
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::RememberedLoaded(
                        off_thread(move || {
                            local::enroll_hardware_key(&facade, String::new())?;
                            local::remembered_unlock(&facade)
                        })
                        .await,
                    )
                }));
            }
            Message::AskRemove(credential_id) => {
                if !self.unlock_busy {
                    self.confirm_remove_key = Some(credential_id);
                }
            }
            Message::CancelRemove => {
                self.confirm_remove_key = None;
            }
            Message::Remove(credential_id) => {
                if self.unlock_busy {
                    return Outcome::None;
                }
                self.confirm_remove_key = None;
                self.unlock_busy = true;
                self.error = None;
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::RememberedLoaded(
                        off_thread(move || {
                            local::remove_hardware_key(&facade, credential_id)?;
                            local::remembered_unlock(&facade)
                        })
                        .await,
                    )
                }));
            }
            Message::UseKeystore => {
                if self.unlock_busy {
                    return Outcome::None;
                }
                self.unlock_busy = true;
                self.error = None;
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::RememberedLoaded(
                        off_thread(move || {
                            facade
                                .remember_with_keystore()
                                .map_err(|err| err.to_string())?;
                            local::remembered_unlock(&facade)
                        })
                        .await,
                    )
                }));
            }
            Message::Forget => {
                if self.unlock_busy {
                    return Outcome::None;
                }
                self.unlock_busy = true;
                self.error = None;
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::RememberedLoaded(
                        off_thread(move || {
                            facade.forget_remembered().map_err(|err| err.to_string())?;
                            local::remembered_unlock(&facade)
                        })
                        .await,
                    )
                }));
            }
            Message::Export => {
                if !self.busy {
                    self.cancel_backup_flows();
                    return Outcome::Task(
                        self.export.open(session, None).map(Message::ExportStepUp),
                    );
                }
            }
            Message::ExportPasskeys => {
                if !self.busy && !self.passkeys.targets().is_empty() {
                    self.cancel_backup_flows();
                    let targets = self.passkeys.targets().to_vec();
                    let selected = self.passkeys.selected_target_index();
                    return Outcome::Task(
                        self.export
                            .open_cxf(session, targets, selected)
                            .map(Message::ExportStepUp),
                    );
                }
            }
            Message::ExportStepUp(message) => {
                let (task, report) = self.export.update(message, session);
                if let Some(report) = report {
                    self.exported = Some(report);
                }
                return Outcome::Task(task.map(Message::ExportStepUp));
            }

            Message::ChooseApplePasswords => {
                if self.busy {
                    return Outcome::None;
                }
                self.busy = true;
                self.error = None;
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    let result = match file_chooser::open::Dialog::new()
                        .title(t("settings.backups.importAppleAction"))
                        .filter(FileFilter::new("Apple Passwords CSV").glob("*.csv"))
                        .open_file()
                        .await
                    {
                        Ok(response) => match response.url().to_file_path() {
                            Ok(path) => {
                                let path = path.display().to_string();
                                let worker_path = path.clone();
                                off_thread(move || {
                                    local::apple_passwords_preflight(&facade, worker_path)
                                })
                                .await
                                .map(|preflight| Some(AppleSelection { path, preflight }))
                            }
                            Err(()) => Err(t("settings.backups.importApplePickerLocalOnly")),
                        },
                        Err(file_chooser::Error::Cancelled) => Ok(None),
                        Err(err) => Err(t_args(
                            "settings.backups.importApplePickerFailed",
                            &[("error", &err.to_string())],
                        )),
                    };
                    Message::ApplePrepared(result)
                }));
            }

            Message::ApplePrepared(Ok(Some(selection))) => {
                self.busy = false;
                self.apple_selection = Some(selection);
                self.apple_imported = None;
            }

            Message::ApplePrepared(Ok(None)) => self.busy = false,

            Message::ApplePrepared(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }

            Message::ImportApplePasswords => {
                if self.busy {
                    return Outcome::None;
                }
                let Some(selection) = self.apple_selection.clone() else {
                    return Outcome::None;
                };
                if self.import_target_storage_id.is_empty() {
                    self.error = Some(t("settings.backups.importAppleTargetMissing"));
                    return Outcome::None;
                }
                let facade = session.facade();
                let target_storage_id = self.import_target_storage_id.clone();
                self.busy = true;
                self.error = None;
                return Outcome::Task(cosmic::task::future(async move {
                    Message::AppleImported(
                        off_thread(move || {
                            local::import_apple_passwords(
                                &facade,
                                selection.path,
                                target_storage_id,
                            )
                        })
                        .await,
                    )
                }));
            }

            Message::AppleImported(Ok(report)) => {
                self.busy = false;
                self.apple_selection = None;
                self.apple_imported = Some(report);
                self.import_open = false;
                self.refresh_vault_on_close = true;
                let target_is_remote = self.storages.iter().any(|storage| {
                    storage.id == self.import_target_storage_id && storage.kind == "remote"
                });
                if target_is_remote && !self.syncing {
                    self.syncing = true;
                    return Outcome::Sync(self.import_target_storage_id.clone());
                }
            }

            Message::AppleImported(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }

            Message::Snapshot => {
                if self.busy {
                    return Outcome::None;
                }
                let facade = session.facade();
                self.busy = true;
                self.error = None;
                return Outcome::Task(cosmic::task::future(async move {
                    Message::Snapshots(
                        off_thread(move || {
                            local::snapshot_now(&facade)?;
                            local::snapshots(&facade)
                        })
                        .await,
                    )
                }));
            }

            Message::Snapshots(Ok(snapshots)) => {
                self.busy = false;
                self.snapshots = snapshots;
            }

            Message::Snapshots(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }

            Message::AskRestore(snapshot) => {
                if self.busy {
                    return Outcome::None;
                }
                self.cancel_backup_flows();
                self.error = None;
                self.confirming = Some(*snapshot);
            }

            Message::CancelRestore => self.confirming = None,

            Message::ConfirmRestore(path) => {
                if self.busy {
                    return Outcome::None;
                }
                let facade = session.facade();
                self.busy = true;
                self.error = None;
                self.confirming = None;
                return Outcome::Task(cosmic::task::future(async move {
                    Message::Restored(
                        off_thread(move || local::restore_snapshot(&facade, path))
                            .await
                            .map(Box::new),
                    )
                }));
            }

            Message::Restored(Ok(_outcome)) => {
                self.busy = false;
                // The vault is locked and everything on screen behind this is
                // stale, so the shell takes over rather than this screen trying
                // to refresh itself.
                let notice =
                    "Restored. Unlock with the Zann password saved in that snapshot.".to_string();
                return Outcome::Restored { notice };
            }

            Message::Restored(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }

            Message::Verify => {
                if self.busy {
                    return Outcome::None;
                }
                let facade = session.facade();
                self.busy = true;
                self.error = None;
                self.verified = None;
                return Outcome::Task(cosmic::task::future(async move {
                    Message::Verified(off_thread(move || local::verify(&facade)).await)
                }));
            }

            Message::Verified(Ok(report)) => {
                self.busy = false;
                self.verified = Some(Box::new(report));
            }

            Message::Verified(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }
            Message::SyncNow(storage_id) => {
                if self.syncing {
                    return Outcome::None;
                }
                self.syncing = true;
                self.error = None;
                return Outcome::Sync(storage_id);
            }
            Message::Synced(storage_id, result) => {
                self.syncing = false;
                if self
                    .disconnected
                    .as_ref()
                    .is_some_and(|gone| gone.storage_id == storage_id)
                {
                    self.disconnected = None;
                }
                match result {
                    Ok(()) => {
                        if self
                            .stale_server
                            .as_ref()
                            .is_some_and(|stale| stale.storage_id == storage_id)
                        {
                            self.stale_server = None;
                        }
                    }
                    Err(local::SyncFailure::Disconnected {
                        server_url,
                        pending_changes,
                    }) => {
                        self.disconnected = Some(Disconnected {
                            storage_id,
                            server_url,
                            pending_changes,
                        });
                    }
                    Err(local::SyncFailure::IdentityChanged) => {
                        self.stale_server = Some(StaleServer {
                            storage_id: storage_id.clone(),
                            pending_changes: None,
                            confirming: false,
                        });
                        let facade = session.facade();
                        return Outcome::Task(cosmic::task::future(async move {
                            let counted = storage_id.clone();
                            Message::PendingCounted(
                                storage_id,
                                off_thread(move || local::pending_change_count(&facade, counted))
                                    .await,
                            )
                        }));
                    }
                    Err(local::SyncFailure::Other(err)) => self.error = Some(err),
                }
            }
            Message::PendingCounted(storage_id, result) => match result {
                Ok(count) => {
                    if let Some(stale) = self
                        .stale_server
                        .as_mut()
                        .filter(|stale| stale.storage_id == storage_id)
                    {
                        stale.pending_changes = Some(count);
                    }
                }
                // Without the count nothing can be forgotten; the account
                // falls back to its sync control so the user can try again.
                Err(err) => {
                    if self
                        .stale_server
                        .as_ref()
                        .is_some_and(|stale| stale.storage_id == storage_id)
                    {
                        self.stale_server = None;
                    }
                    self.error = Some(err);
                }
            },
            Message::AskForget => {
                if let Some(stale) = self
                    .stale_server
                    .as_mut()
                    .filter(|stale| stale.pending_changes.is_some())
                {
                    self.error = None;
                    stale.confirming = true;
                }
            }
            Message::CancelForget => {
                if let Some(stale) = self.stale_server.as_mut() {
                    stale.confirming = false;
                }
            }
            Message::ConfirmForget => {
                if self.busy || self.syncing {
                    return Outcome::None;
                }
                let Some(storage_id) = self
                    .stale_server
                    .as_ref()
                    .filter(|stale| stale.confirming)
                    .map(|stale| stale.storage_id.clone())
                else {
                    return Outcome::None;
                };
                let facade = session.facade();
                self.busy = true;
                self.error = None;
                return Outcome::Task(cosmic::task::future(async move {
                    let selected = storage_id.clone();
                    Message::Forgotten(
                        selected,
                        off_thread(move || local::forget_server(&facade, storage_id)).await,
                    )
                }));
            }
            Message::Forgotten(storage_id, Ok(server_url)) => {
                self.busy = false;
                self.stale_server = None;
                return Outcome::Reconnect {
                    storage_id,
                    server_url,
                };
            }
            Message::Forgotten(_, Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }
            Message::Reconnect => {
                if let Some(gone) = self.disconnected.take() {
                    return Outcome::Reconnect {
                        storage_id: gone.storage_id,
                        server_url: gone.server_url,
                    };
                }
            }
            Message::AddServer => return Outcome::AddServer,
            Message::Open(target) => return Outcome::Open(target),
            Message::Close => {
                self.cancel_backup_flows();
                if !self.refresh_vault_on_close {
                    return Outcome::Close { page: None };
                }
                if self.busy || self.syncing {
                    return Outcome::None;
                }
                let facade = session.facade();
                self.busy = true;
                self.error = None;
                return Outcome::Task(cosmic::task::future(async move {
                    Message::CloseLoaded(
                        off_thread(move || local::items(&facade, None, None)).await,
                    )
                }));
            }
            Message::CloseLoaded(Ok(page)) => {
                self.busy = false;
                return Outcome::Close { page: Some(page) };
            }
            Message::CloseLoaded(Err(err)) => {
                self.busy = false;
                self.error = Some(err);
            }
        }
        Outcome::None
    }
}

mod account_access;
mod accounts;
mod backups_view;
mod browser;
mod device_unlock;
mod encrypted_backup;
mod export;
mod passkey;
mod password;
mod view;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_format_roundtrip_and_passkey_mapping() {
        for (idx, fmt) in ImportFormat::ALL.iter().enumerate() {
            assert_eq!(fmt.index(), idx);
            assert_eq!(ImportFormat::from_index(idx), *fmt);
        }
        assert_eq!(ImportFormat::ApplePasswordsCsv.passkey_format_index(), None);
        assert_eq!(ImportFormat::PasskeyCxf.passkey_format_index(), Some(0));
        assert_eq!(
            ImportFormat::PasskeyKeepassXml.passkey_format_index(),
            Some(3)
        );
    }

    #[test]
    fn cancel_backup_flows_resets_all_inline_states() {
        let mut state = State::new(
            DevicePreferences::default(),
            false,
            PathBuf::from("/tmp/zann-test"),
        );
        state.import_open = true;
        state.confirming = Some(Snapshot {
            path: "/tmp/snap.db".into(),
            created_at: "2026-12-12".into(),
            size_bytes: 1024,
        });

        state.cancel_backup_flows();

        assert!(!state.import_open);
        assert!(state.confirming.is_none());
        assert!(!state.export.is_export_open());
    }
}
