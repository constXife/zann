//! Database-free application facade for authenticated, existing-target flows.
//!
//! This module composes the internal session owner with a caller-injected sync
//! persistence factory. It deliberately exposes neither that owner nor the sync
//! engine, so shells cannot extract bearer material or bypass target policy.

use std::fmt;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use uuid::Uuid;
pub use zann_core::AuthMethod;

pub use zann_crypto::SecretKey;

pub use crate::config::{
    ClientId, ClientPaths, ConfigIdentity, ConfigKdfParams, ConnectionId, CredentialId,
    CredentialPortError, CredentialPortErrorKind, CredentialSecret, CredentialStore,
    LegacyCredentialSource,
};
use crate::config::{ConfigError, ConfigRepository};
use crate::remote::auth::AuthHttpTransport;
use crate::session::AppSession;
pub use crate::session::{
    AccessSource, LegacySessionImport, LocalLogoutStatus, LoginPassword, LogoutOutcome,
    OidcLoginInput, OidcLoginInputError, OidcToken, OperationCompletion, PasskeyVaultBootstrap,
    PasskeyVaultRequirement, PasswordLoginInputError, PasswordLoginRequest,
    PasswordRegistrationRequest, RemoteLogoutStatus, SessionAccess, SessionCancellationHandle,
    SessionClient, SessionError, SessionErrorKind, SessionOperation, SessionOperationId,
    SessionTarget, SessionTargetError,
};
pub use crate::sync::{
    AccountKeyCheck, AccountKeyOrigin, SyncError, SyncErrorKind, SyncOutcome, SyncOutcomeStatus,
    SyncProgress, SyncProgressPhase, SyncProgressSink, SyncStage,
};
use crate::sync::{SyncEngine, SyncFuture};

mod account_authentication;
/// Narrow persistence-adapter SPI. It contains bounded plans, opaque proofs
/// and the transactional local-store port, but no session or sync owner.
mod connections;

pub mod spi {
    pub use crate::config::AuthorizedTargetGeneration;
    pub use crate::sync::{
        CatalogSnapshot, CatalogVault, ContentChecksum, GeneratedVaultKeyCommit, HistoryAuthority,
        HistoryProjection, ItemProjection, ItemProof, ItemState, PendingExpectation, PendingProof,
        ProjectionReset, PullCommitChange, PullCommitReceipt, PullPageCommit, PushCommitChange,
        PushCommitPlan, PushCommitReceipt, ReconciledCatalog, ResolvedSyncTarget,
        ResolvedSyncVault, StorageBindingProof, SyncCheckpoint, SyncCursor, SyncLocalStore,
        SyncModelError, SyncScope, SyncSeq, SyncStoreError, SyncStoreErrorKind, SyncStoreFuture,
        VaultPayloadKey, VaultPlane,
    };
}

use spi::{
    AuthorizedTargetGeneration, CatalogSnapshot, GeneratedVaultKeyCommit, ItemState,
    ProjectionReset, PullCommitReceipt, PullPageCommit, PushCommitPlan, PushCommitReceipt,
    ReconciledCatalog, ResolvedSyncTarget, SyncCheckpoint, SyncLocalStore, SyncScope,
    SyncStoreError, SyncStoreErrorKind, SyncStoreFuture,
};

mod admission;
pub use admission::AppMaintenanceLease;
use admission::AppSyncPermit;

/// Creates one operation-scoped local sync store for an explicit target.
///
/// This is a trusted, security-sensitive SPI: implementations can retain the
/// supplied key and must therefore be selected by the application composition
/// root, never from untrusted plugin code.
///
/// Implementations receive owned, exact inputs and must not consult ambient
/// paths, active-profile state or mutable key maps. Opening is read-only: any
/// migration, projection creation or binding belongs to a separate explicit
/// workflow. Implementations must remain lazy and perform no I/O before the
/// returned future is polled.
#[derive(Clone, Debug)]
pub struct ReplicaAccount {
    pub storage_id: Uuid,
    pub address: String,
    pub account_subject: String,
    pub server_fingerprint: String,
}

pub trait AppSyncStoreFactory: Send + Sync {
    fn open_existing(
        self: Arc<Self>,
        paths: ClientPaths,
        target: SessionTarget,
        master_key: Arc<SecretKey>,
    ) -> SyncStoreFuture<'static, Arc<dyn SyncLocalStore>>;

    /// Removes one target's complete local projection (items, history,
    /// cursors, pending rows, vaults) in a single terminal transaction.
    ///
    /// Unlike [`Self::open_existing`] this is a local maintenance mutation,
    /// not an operation-scoped open: it must refuse while any pending or
    /// otherwise unconfirmed local state would be discarded, and it must not
    /// require remote authorization. Implementations must remain lazy and
    /// perform no I/O before the returned future is polled.
    fn reset_projection(
        self: Arc<Self>,
        paths: ClientPaths,
        target: SessionTarget,
        master_key: Arc<SecretKey>,
    ) -> SyncStoreFuture<'static, ()>;

    /// Read one explicitly selected replica's authenticated metadata.
    fn replica_at(
        self: Arc<Self>,
        paths: ClientPaths,
        storage_id: Uuid,
    ) -> SyncStoreFuture<'static, Option<ReplicaAccount>>;

    /// Voids the claim of the connection generation that synced
    /// `storage_id`, keeping its projection and unsent changes. The caller
    /// guarantees no connection syncs the storage any more. A sync claims it
    /// again only when its server proves the same address and account and
    /// the master key opens the vault keys the projection already bound.
    /// Releasing an absent or released storage is a no-op.
    fn release_storage(
        self: Arc<Self>,
        paths: ClientPaths,
        storage_id: Uuid,
    ) -> SyncStoreFuture<'static, ()>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedConnection {
    target: SessionTarget,
    auth_methods: Vec<AuthMethod>,
    registration_available: bool,
    server_name: Option<String>,
    storage_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonalVaultStatus {
    personal_vaults_present: bool,
    personal_key_envelopes_present: bool,
    personal_vault_id: Option<Uuid>,
}

impl PersonalVaultStatus {
    #[must_use]
    pub fn personal_vaults_present(&self) -> bool {
        self.personal_vaults_present
    }

    #[must_use]
    pub fn personal_key_envelopes_present(&self) -> bool {
        self.personal_key_envelopes_present
    }

    #[must_use]
    pub fn personal_vault_id(&self) -> Option<Uuid> {
        self.personal_vault_id
    }
}

impl PreparedConnection {
    #[must_use]
    pub fn target(&self) -> &SessionTarget {
        &self.target
    }

    #[must_use]
    pub fn auth_methods(&self) -> &[AuthMethod] {
        &self.auth_methods
    }

    #[must_use]
    pub fn registration_available(&self) -> bool {
        self.registration_available
    }

    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    #[must_use]
    pub fn storage_id(&self) -> &str {
        &self.storage_id
    }
}

pub struct ConnectionTrustChallenge {
    expected_revision: u64,
    connection_id: ConnectionId,
    expected_old_fingerprint: String,
    verified: crate::remote::trust::VerifiedSystemInfo,
    prepared: PreparedConnection,
    expected_subject: Option<String>,
    expected_connection_pin: Option<String>,
    connection_name: String,
    reuse_pending: bool,
}

impl fmt::Debug for ConnectionTrustChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionTrustChallenge")
            .field("connection_id", &self.connection_id)
            .field("old_fingerprint", &self.expected_old_fingerprint)
            .field(
                "new_fingerprint",
                &self.verified.binding().server_fingerprint(),
            )
            .finish_non_exhaustive()
    }
}

impl ConnectionTrustChallenge {
    #[must_use]
    pub fn old_fingerprint(&self) -> &str {
        &self.expected_old_fingerprint
    }

    #[must_use]
    pub fn new_fingerprint(&self) -> &str {
        self.verified.binding().server_fingerprint()
    }

    #[must_use]
    pub fn prepared(&self) -> &PreparedConnection {
        &self.prepared
    }
}

#[derive(Debug)]
pub enum PrepareConnectionOutcome {
    Ready(PreparedConnection),
    FingerprintChanged(Box<ConnectionTrustChallenge>),
}

/// Application policy facade over session and bidirectional sync owners.
#[derive(Clone)]
pub struct AppClient {
    paths: ClientPaths,
    client_id: ClientId,
    pub(crate) repository: ConfigRepository,
    credential_store: Arc<dyn CredentialStore>,
    session: AppSession,
    sync_store_factory: Arc<dyn AppSyncStoreFactory>,
    sync_progress: Option<Arc<dyn SyncProgressSink>>,
}

impl AppClient {
    #[must_use]
    pub fn new(
        paths: ClientPaths,
        credential_store: Arc<dyn CredentialStore>,
        client: SessionClient,
        sync_store_factory: Arc<dyn AppSyncStoreFactory>,
    ) -> Self {
        let client_id = client.client_id().clone();
        let repository = ConfigRepository::new(paths.clone());
        Self {
            session: AppSession::for_client(paths.clone(), Arc::clone(&credential_store), client),
            paths,
            client_id,
            repository,
            credential_store,
            sync_store_factory,
            sync_progress: None,
        }
    }

    pub fn initialize(
        &self,
        legacy_credentials: &dyn LegacyCredentialSource,
    ) -> Result<(), crate::config::ConfigError> {
        self.repository
            .initialize(
                &self.client_id,
                self.credential_store.as_ref(),
                legacy_credentials,
            )
            .map(|_| ())
    }

    /// Resolves one configured remote target without consulting ambient
    /// "current context" state. An explicit storage id wins; otherwise the
    /// calling client's active connection must be unambiguous.
    pub fn configured_target(
        &self,
        storage_id: Option<&str>,
    ) -> Result<SessionTarget, SessionError> {
        let operation_id = SessionOperationId::new();
        let snapshot = self
            .repository
            .snapshot()
            .map_err(|_| SessionError::for_app(operation_id, SessionErrorKind::Configuration))?;
        let config = snapshot.config();
        let connection_id = if let Some(storage_id) = storage_id {
            let (connection, profile) = config
                .replica_profile(storage_id)
                .map_err(|_| SessionError::for_app(operation_id, SessionErrorKind::Configuration))?
                .ok_or_else(|| {
                    SessionError::for_app(operation_id, SessionErrorKind::Configuration)
                })?;
            return SessionTarget::new(connection, profile)
                .map_err(|_| SessionError::for_app(operation_id, SessionErrorKind::Configuration));
        } else if let Some(active) = config
            .clients
            .get(&self.client_id)
            .and_then(crate::config::ClientConfig::active_connection)
        {
            active.clone()
        } else if config.connections.len() == 1 {
            config.connections.keys().next().cloned().ok_or_else(|| {
                SessionError::for_app(operation_id, SessionErrorKind::Configuration)
            })?
        } else {
            return Err(SessionError::for_app(
                operation_id,
                SessionErrorKind::Configuration,
            ));
        };
        let connection = config
            .connections
            .get(&connection_id)
            .ok_or_else(|| SessionError::for_app(operation_id, SessionErrorKind::Configuration))?;
        let profile = connection
            .active_credential()
            .ok_or_else(|| SessionError::for_app(operation_id, SessionErrorKind::Configuration))?;
        SessionTarget::new(connection_id, profile)
            .map_err(|_| SessionError::for_app(operation_id, SessionErrorKind::Configuration))
    }

    /// Installs a metadata-only progress observer for subsequent sync calls.
    #[must_use]
    pub fn with_sync_progress(mut self, progress: Arc<dyn SyncProgressSink>) -> Self {
        self.sync_progress = Some(progress);
        self
    }

    /// Delegates an explicit password login to the session owner.
    pub async fn password_login(
        &self,
        request: PasswordLoginRequest,
        operation: SessionOperation,
    ) -> Result<SessionAccess, SessionError> {
        let access = self.session.password_login(request, operation).await?;
        self.finish_account_authentication(access).await
    }

    pub async fn password_register(
        &self,
        request: PasswordRegistrationRequest,
        operation: SessionOperation,
    ) -> Result<SessionAccess, SessionError> {
        let access = self.session.password_register(request, operation).await?;
        self.finish_account_authentication(access).await
    }

    /// Exchanges one external OIDC token with the verified server and commits
    /// the resulting account-bound session without exposing bearer material.
    pub async fn oidc_login(
        &self,
        request: OidcLoginInput,
        operation: SessionOperation,
    ) -> Result<SessionAccess, SessionError> {
        let access = self.session.oidc_login(request, operation).await?;
        self.finish_account_authentication(access).await
    }

    /// Commits an already-authenticated legacy session (live tokens, known
    /// storage) as a Config v2 connection without any login call.
    pub async fn import_legacy_session(
        &self,
        request: LegacySessionImport,
        operation: SessionOperation,
    ) -> Result<SessionAccess, SessionError> {
        let access = self
            .session
            .import_session_tokens(request, operation)
            .await?;
        self.finish_account_authentication(access).await
    }

    /// Checks a master key against the account's published personal vault
    /// key before a new device keeps anything derived from it: the first sync
    /// binds the key's fingerprint to the account profile for good.
    pub async fn verify_account_key(
        &self,
        target: &SessionTarget,
        master_key: &SecretKey,
        operation: SessionOperation,
    ) -> Result<AccountKeyCheck, SyncError> {
        crate::sync::verify_with_session(&self.session, target, master_key, operation).await
    }

    /// Reads the server's personal-vault initialization state using an opaque
    /// session capability; bearer material remains crate-owned.
    pub async fn personal_vault_status(
        &self,
        access: &SessionAccess,
    ) -> Result<PersonalVaultStatus, SessionError> {
        let transport = AuthHttpTransport::new(access.endpoint())
            .map_err(|error| SessionError::from_http_for_app(access.operation_id(), &error))?;
        let status = transport
            .personal_vault_status(access.bearer())
            .await
            .map_err(|error| SessionError::from_http_for_app(access.operation_id(), &error))?;
        Ok(PersonalVaultStatus {
            personal_vaults_present: status.personal_vaults_present,
            personal_key_envelopes_present: status.personal_key_envelopes_present,
            personal_vault_id: status.personal_vault_id,
        })
    }

    /// Delegates an explicit profile logout to the session owner.
    pub async fn logout(
        &self,
        target: &SessionTarget,
        operation: SessionOperation,
    ) -> Result<LogoutOutcome, SessionError> {
        self.session.logout(target, operation).await
    }

    /// Synchronizes one target using an owned, non-cloneable operation key and
    /// one freshly opened local-store lease.
    ///
    /// The local store must exist before authorization or network dispatch.
    /// Factory opening is raced against the same cancellation/deadline context
    /// used by the session and sync owners. Only one facade pull may be active
    /// in the process; a contender fails before opening local state. The
    /// returned future must be polled on a Tokio runtime with its time driver
    /// enabled.
    ///
    /// An account profile binds its master key's fingerprint for good, so one that
    /// has not bound it yet binds it only after the server's catalog proves
    /// the key: it opens every published personal vault key, or this device
    /// publishes the account's first one. A key the catalog refuses fails the
    /// sync with nothing bound and no catalog state kept. The sync itself then
    /// runs on a fresh store lease under the newly bound config generation.
    pub fn sync(
        &self,
        target: SessionTarget,
        master_key: SecretKey,
        origin: AccountKeyOrigin,
        operation: SessionOperation,
    ) -> SyncFuture<'static, SyncOutcome> {
        let operation_id = operation.operation_id();
        if let Some(kind) = operation.pre_dispatch_error() {
            return ready_sync_error(operation_id, map_operation_error(kind));
        }
        let permit = match AppSyncPermit::try_acquire() {
            Ok(permit) => Arc::new(permit),
            Err(()) => {
                return ready_sync_error(operation_id, SyncErrorKind::Local);
            }
        };

        let master_key = Arc::new(master_key);
        let client = self.clone();
        Box::pin(async move {
            ensure_operation_dispatchable(&operation)?;
            let local = client
                .proven_sync_store(&target, &master_key, origin, permit, &operation)
                .await?;
            let engine = SyncEngine::new(client.session.clone(), local, origin);
            let engine = match &client.sync_progress {
                Some(progress) => engine.with_progress(Arc::clone(progress)),
                None => engine,
            };
            engine.pull(&target, operation).await
        })
    }

    /// Removes the target's complete local projection through the persistence
    /// factory. This is the explicit recovery path for a rebuilt or re-trusted
    /// server: no remote authorization is attempted, and the factory must
    /// refuse the reset while any unconfirmed local state would be discarded.
    /// The same single-flight admission as [`Self::sync`] applies.
    pub fn reset_sync(
        &self,
        target: SessionTarget,
        master_key: SecretKey,
    ) -> SyncFuture<'static, ()> {
        let operation_id = SessionOperationId::new();
        let permit = match AppSyncPermit::try_acquire() {
            Ok(permit) => permit,
            Err(()) => {
                return Box::pin(async move {
                    Err(SyncError::new(
                        operation_id,
                        SyncErrorKind::Local,
                        SyncStage::ResolveTarget,
                    ))
                });
            }
        };

        let paths = self.paths.clone();
        let factory = Arc::clone(&self.sync_store_factory);
        Box::pin(async move {
            let _permit = permit;
            factory
                .reset_projection(paths, target, Arc::new(master_key))
                .await
                .map_err(|error| {
                    SyncError::new(
                        operation_id,
                        map_reset_store_error(error),
                        SyncStage::ResolveTarget,
                    )
                })
        })
    }
}

impl fmt::Debug for AppClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("AppClient").finish_non_exhaustive()
    }
}

/// Keeps process-wide facade admission alive in every owned terminal local
/// mutation, even after the caller drops the outer [`AppClient`] future.
struct AppOperationStore {
    // Field order is intentional: release the underlying operation store and
    // its key before reopening process-wide facade admission.
    inner: Arc<dyn SyncLocalStore>,
    _permit: Arc<AppSyncPermit>,
}

impl SyncLocalStore for AppOperationStore {
    fn resolve_target<'a>(
        &'a self,
        target: &'a SessionTarget,
        generation: Arc<AuthorizedTargetGeneration>,
        personal_vaults_enabled: bool,
    ) -> SyncStoreFuture<'a, ResolvedSyncTarget> {
        self.inner
            .resolve_target(target, generation, personal_vaults_enabled)
    }

    fn reconcile_catalog(
        self: Arc<Self>,
        target: Arc<ResolvedSyncTarget>,
        catalog: Arc<CatalogSnapshot>,
    ) -> SyncStoreFuture<'static, ReconciledCatalog> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.reconcile_catalog(target, catalog).await
        })
    }

    fn load_checkpoint<'a>(&'a self, scope: SyncScope) -> SyncStoreFuture<'a, SyncCheckpoint> {
        self.inner.load_checkpoint(scope)
    }

    fn prepare_site_icons<'a>(
        &'a self,
        scope: SyncScope,
        fingerprint: &'a str,
    ) -> SyncStoreFuture<'a, zann_core::api::site_icons::SiteIconBatch> {
        self.inner.prepare_site_icons(scope, fingerprint)
    }

    fn commit_site_icons(
        self: Arc<Self>,
        scope: SyncScope,
        fingerprint: String,
        commit: zann_core::api::site_icons::SiteIconCommit,
    ) -> SyncStoreFuture<'static, ()> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.commit_site_icons(scope, fingerprint, commit).await
        })
    }

    fn load_item_states<'a>(
        &'a self,
        scope: SyncScope,
        item_ids: &'a [uuid::Uuid],
    ) -> SyncStoreFuture<'a, Vec<ItemState>> {
        self.inner.load_item_states(scope, item_ids)
    }

    fn prepare_generated_key(
        self: Arc<Self>,
        scope: SyncScope,
        expected_remote_envelope: Vec<u8>,
    ) -> SyncStoreFuture<'static, GeneratedVaultKeyCommit> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner
                .prepare_generated_key(scope, expected_remote_envelope)
                .await
        })
    }

    fn commit_generated_key(
        self: Arc<Self>,
        commit: GeneratedVaultKeyCommit,
    ) -> SyncStoreFuture<'static, ()> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.commit_generated_key(commit).await
        })
    }

    fn commit_push(
        self: Arc<Self>,
        commit: PushCommitPlan,
    ) -> SyncStoreFuture<'static, PushCommitReceipt> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.commit_push(commit).await
        })
    }

    fn commit_pull_page(
        self: Arc<Self>,
        commit: PullPageCommit,
    ) -> SyncStoreFuture<'static, PullCommitReceipt> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.commit_pull_page(commit).await
        })
    }

    fn reset_projection_if_clean(
        self: Arc<Self>,
        reset: ProjectionReset,
    ) -> SyncStoreFuture<'static, ()> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _operation_guard = self;
            inner.reset_projection_if_clean(reset).await
        })
    }
}

impl fmt::Debug for AppOperationStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppOperationStore")
            .finish_non_exhaustive()
    }
}

/// Binds the fingerprint of a master key the catalog has just proved for
/// `access`. The anchor is read afresh because authorizing the proof may have
/// rotated the profile's credentials, and the connection must still be the
/// account and storage the key was proved for.
fn bind_proven_master_key(
    repository: &ConfigRepository,
    target: &SessionTarget,
    access: &SessionAccess,
    fingerprint: &str,
) -> Result<(), SyncError> {
    let error = |kind| SyncError::new(access.operation_id(), kind, SyncStage::ResolveTarget);
    let anchor = repository
        .resolve_credential_profile_anchor(target.connection_id(), target.profile_name())
        .map_err(|_| error(SyncErrorKind::Local))?;
    if anchor.storage_id() != access.storage_id()
        || anchor.server_fingerprint() != Some(access.server_fingerprint())
        || anchor.account_subject() != access.account_subject()
        || anchor.auth_method() != access.auth_method()
    {
        return Err(error(SyncErrorKind::ConcurrentLocalChange));
    }
    repository
        .bind_expected_master_key_fingerprint_if_profile_matches(&anchor, fingerprint)
        .map(|_| ())
        .map_err(|bind| error(map_bind_error(&bind)))
}

/// Only another key already bound is a key problem; a connection that
/// changed under the bind is a local race, anything else a local failure.
const fn map_bind_error(error: &ConfigError) -> SyncErrorKind {
    match error {
        ConfigError::MasterKeyFingerprintRebindRequired { .. } => SyncErrorKind::Crypto,
        ConfigError::CredentialProfileAnchorConflict { .. } => SyncErrorKind::ConcurrentLocalChange,
        _ => SyncErrorKind::Local,
    }
}

/// Opens one operation-scoped store lease, raced against the operation's
/// cancellation and deadline, that keeps facade admission alive.
async fn open_operation_store(
    factory: Arc<dyn AppSyncStoreFactory>,
    paths: ClientPaths,
    target: SessionTarget,
    master_key: Arc<SecretKey>,
    permit: Arc<AppSyncPermit>,
    operation: &SessionOperation,
) -> Result<Arc<dyn SyncLocalStore>, SyncError> {
    let operation_id = operation.operation_id();
    let open = factory.open_existing(paths, target, master_key);
    tokio::pin!(open);
    let deadline = tokio::time::sleep_until(operation.deadline().into());
    tokio::pin!(deadline);
    let inner = tokio::select! {
        biased;
        () = operation.cancelled() => {
            return Err(SyncError::new(
                operation_id,
                SyncErrorKind::Cancelled,
                SyncStage::ResolveTarget,
            ));
        }
        () = &mut deadline => {
            return Err(SyncError::new(
                operation_id,
                SyncErrorKind::DeadlineExceeded,
                SyncStage::ResolveTarget,
            ));
        }
        result = &mut open => result.map_err(|error| map_factory_error(operation_id, error))?,
    };
    ensure_operation_dispatchable(operation)?;
    Ok(Arc::new(AppOperationStore {
        inner,
        _permit: permit,
    }))
}

fn ensure_operation_dispatchable(operation: &SessionOperation) -> Result<(), SyncError> {
    operation.pre_dispatch_error().map_or(Ok(()), |kind| {
        Err(SyncError::new(
            operation.operation_id(),
            map_operation_error(kind),
            SyncStage::ResolveTarget,
        ))
    })
}

const fn map_operation_error(kind: SessionErrorKind) -> SyncErrorKind {
    match kind {
        SessionErrorKind::Cancelled => SyncErrorKind::Cancelled,
        SessionErrorKind::DeadlineExceeded => SyncErrorKind::DeadlineExceeded,
        _ => SyncErrorKind::Internal,
    }
}

fn map_factory_error(
    operation_id: crate::session::SessionOperationId,
    error: SyncStoreError,
) -> SyncError {
    let kind = match error.kind() {
        SyncStoreErrorKind::CommitOutcomeUnknown => SyncErrorKind::CommitOutcomeUnknown,
        SyncStoreErrorKind::StaleCheckpoint
        | SyncStoreErrorKind::StaleKeyBinding
        | SyncStoreErrorKind::StaleItem
        | SyncStoreErrorKind::PendingChanged
        | SyncStoreErrorKind::PendingPresent => SyncErrorKind::ConcurrentLocalChange,
        _ => SyncErrorKind::Local,
    };
    SyncError::new(operation_id, kind, SyncStage::ResolveTarget)
}

fn ready_sync_error(
    operation_id: crate::session::SessionOperationId,
    kind: SyncErrorKind,
) -> SyncFuture<'static, SyncOutcome> {
    Box::pin(async move { Err(SyncError::new(operation_id, kind, SyncStage::ResolveTarget)) })
}

/// Factory reset failures keep the same shape as engine store failures:
/// unconfirmed local state blocking the reset is a local conflict, everything
/// else is a local persistence problem.
fn map_reset_store_error(error: SyncStoreError) -> SyncErrorKind {
    match error.kind() {
        SyncStoreErrorKind::PendingPresent => SyncErrorKind::ConcurrentLocalChange,
        _ => SyncErrorKind::Local,
    }
}

#[cfg(test)]
mod tests {
    mod account_replicas;
    mod recovery_plan;
    use std::future::pending;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;
    use uuid::Uuid;
    use zann_core::AuthMethod;

    use super::*;
    use crate::sync::{StorageBindingProof, SyncCursor, SyncSeq};

    static APP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EmptyCredentials;

    impl CredentialStore for EmptyCredentials {
        fn put(
            &self,
            _credential_id: &CredentialId,
            _secret: &CredentialSecret,
        ) -> Result<(), CredentialPortError> {
            Ok(())
        }

        fn get(
            &self,
            _credential_id: &CredentialId,
        ) -> Result<Option<CredentialSecret>, CredentialPortError> {
            Ok(None)
        }

        fn delete(&self, _credential_id: &CredentialId) -> Result<(), CredentialPortError> {
            Ok(())
        }
    }

    struct ErrorFactory {
        calls: AtomicUsize,
        kind: SyncStoreErrorKind,
    }

    impl ErrorFactory {
        fn new(kind: SyncStoreErrorKind) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                kind,
            }
        }
    }

    impl AppSyncStoreFactory for ErrorFactory {
        fn open_existing(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, Arc<dyn SyncLocalStore>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let error = SyncStoreError::new(self.kind);
            Box::pin(async move { Err(error) })
        }

        fn reset_projection(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, ()> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let error = SyncStoreError::new(self.kind);
            Box::pin(async move { Err(error) })
        }

        fn replica_at(
            self: Arc<Self>,
            _paths: ClientPaths,
            _storage_id: Uuid,
        ) -> SyncStoreFuture<'static, Option<ReplicaAccount>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let error = SyncStoreError::new(self.kind);
            Box::pin(async move { Err(error) })
        }

        fn release_storage(
            self: Arc<Self>,
            _paths: ClientPaths,
            _storage_id: Uuid,
        ) -> SyncStoreFuture<'static, ()> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let error = SyncStoreError::new(self.kind);
            Box::pin(async move { Err(error) })
        }
    }

    /// A database that keeps at most one remote storage and opens nothing,
    /// for flows that only pin connections.
    #[derive(Default)]
    struct StorageDatabase {
        kept: Option<ReplicaAccount>,
        released: std::sync::Mutex<Vec<Uuid>>,
    }

    impl AppSyncStoreFactory for StorageDatabase {
        fn open_existing(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, Arc<dyn SyncLocalStore>> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn reset_projection(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, ()> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn replica_at(
            self: Arc<Self>,
            _paths: ClientPaths,
            _storage_id: Uuid,
        ) -> SyncStoreFuture<'static, Option<ReplicaAccount>> {
            Box::pin(async move { Ok(self.kept.clone()) })
        }

        fn release_storage(
            self: Arc<Self>,
            _paths: ClientPaths,
            storage_id: Uuid,
        ) -> SyncStoreFuture<'static, ()> {
            Box::pin(async move {
                self.released
                    .lock()
                    .expect("released storages")
                    .push(storage_id);
                Ok(())
            })
        }
    }

    struct PendingFactory {
        calls: AtomicUsize,
        started: Notify,
        dropped: Arc<AtomicBool>,
    }

    struct DropMarker(Arc<AtomicBool>);

    impl Drop for DropMarker {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    impl AppSyncStoreFactory for PendingFactory {
        fn open_existing(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, Arc<dyn SyncLocalStore>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let _drop_marker = DropMarker(Arc::clone(&self.dropped));
                self.started.notify_one();
                pending::<Result<Arc<dyn SyncLocalStore>, SyncStoreError>>().await
            })
        }

        fn reset_projection(
            self: Arc<Self>,
            _paths: ClientPaths,
            _target: SessionTarget,
            _master_key: Arc<SecretKey>,
        ) -> SyncStoreFuture<'static, ()> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let _drop_marker = DropMarker(Arc::clone(&self.dropped));
                self.started.notify_one();
                pending::<Result<(), SyncStoreError>>().await
            })
        }

        fn replica_at(
            self: Arc<Self>,
            _paths: ClientPaths,
            _storage_id: Uuid,
        ) -> SyncStoreFuture<'static, Option<ReplicaAccount>> {
            Box::pin(pending())
        }

        fn release_storage(
            self: Arc<Self>,
            _paths: ClientPaths,
            _storage_id: Uuid,
        ) -> SyncStoreFuture<'static, ()> {
            Box::pin(pending())
        }
    }

    struct TerminalStore {
        catalog_started: Notify,
        catalog_release: Notify,
        pull_started: Notify,
        pull_release: Notify,
    }

    impl TerminalStore {
        fn new() -> Self {
            Self {
                catalog_started: Notify::new(),
                catalog_release: Notify::new(),
                pull_started: Notify::new(),
                pull_release: Notify::new(),
            }
        }
    }

    impl SyncLocalStore for TerminalStore {
        fn resolve_target<'a>(
            &'a self,
            _target: &'a SessionTarget,
            _generation: Arc<AuthorizedTargetGeneration>,
            _personal_vaults_enabled: bool,
        ) -> SyncStoreFuture<'a, ResolvedSyncTarget> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn reconcile_catalog(
            self: Arc<Self>,
            _target: Arc<ResolvedSyncTarget>,
            _catalog: Arc<CatalogSnapshot>,
        ) -> SyncStoreFuture<'static, ReconciledCatalog> {
            Box::pin(async move {
                self.catalog_started.notify_one();
                self.catalog_release.notified().await;
                Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable))
            })
        }

        fn load_checkpoint<'a>(&'a self, _scope: SyncScope) -> SyncStoreFuture<'a, SyncCheckpoint> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn load_item_states<'a>(
            &'a self,
            _scope: SyncScope,
            _item_ids: &'a [Uuid],
        ) -> SyncStoreFuture<'a, Vec<ItemState>> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn commit_generated_key(
            self: Arc<Self>,
            _commit: GeneratedVaultKeyCommit,
        ) -> SyncStoreFuture<'static, ()> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn commit_push(
            self: Arc<Self>,
            _commit: PushCommitPlan,
        ) -> SyncStoreFuture<'static, PushCommitReceipt> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }

        fn commit_pull_page(
            self: Arc<Self>,
            _commit: PullPageCommit,
        ) -> SyncStoreFuture<'static, PullCommitReceipt> {
            Box::pin(async move {
                self.pull_started.notify_one();
                self.pull_release.notified().await;
                Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable))
            })
        }

        fn reset_projection_if_clean(
            self: Arc<Self>,
            _reset: ProjectionReset,
        ) -> SyncStoreFuture<'static, ()> {
            Box::pin(async { Err(SyncStoreError::new(SyncStoreErrorKind::Unavailable)) })
        }
    }

    fn target() -> SessionTarget {
        SessionTarget::new(
            ConnectionId::deterministic("app-client-test", "https://app-client.test/"),
            "profile",
        )
        .expect("valid target")
    }

    fn client(suffix: &str, factory: Arc<dyn AppSyncStoreFactory>) -> AppClient {
        AppClient::new(
            ClientPaths::new(PathBuf::from(format!("/app-client-test-{suffix}"))),
            Arc::new(EmptyCredentials),
            SessionClient::new(ClientId::new("app-client-test").expect("valid client id")),
            factory,
        )
    }

    fn operation_after(
        duration: Duration,
    ) -> (SessionOperation, crate::session::SessionCancellationHandle) {
        SessionOperation::new(Instant::now() + duration)
    }

    fn resolved_target() -> Arc<ResolvedSyncTarget> {
        Arc::new(ResolvedSyncTarget::new(
            StorageBindingProof::new(
                Uuid::now_v7(),
                "App terminal test",
                "https://app-client.test",
                None,
                "app-terminal-fingerprint",
                Some(Uuid::now_v7().to_string()),
                true,
                Some(AuthMethod::Password),
            )
            .expect("valid terminal target binding"),
        ))
    }

    fn empty_pull_commit() -> PullPageCommit {
        let scope = SyncScope::new(Uuid::now_v7(), Uuid::now_v7()).expect("valid sync scope");
        PullPageCommit::validated(
            scope,
            "001122aabbcc".to_string(),
            None,
            None,
            SyncCursor::new("eyJzZXEiOjF9").expect("valid sequence-one cursor"),
            Some(SyncSeq::new(1).expect("valid sequence")),
            chrono::Utc::now(),
            Vec::new(),
        )
        .expect("valid empty pull commit")
    }

    #[tokio::test]
    async fn facade_preflights_factory_and_bounds_all_instances() {
        let _test_lock = APP_TEST_LOCK.lock().await;
        let first_factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let second_factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let first_client = client("first", first_factory.clone());
        let second_client = client("second", second_factory.clone());
        assert_eq!(format!("{first_client:?}"), "AppClient { .. }");

        let (first_operation, _) = operation_after(Duration::from_secs(30));
        let first = first_client.sync(
            target(),
            SecretKey::from_bytes([7_u8; 32]),
            AccountKeyOrigin::AccountPassword,
            first_operation,
        );
        let (busy_operation, _) = operation_after(Duration::from_secs(30));
        let busy_id = busy_operation.operation_id();
        let busy = second_client
            .sync(
                target(),
                SecretKey::from_bytes([7_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                busy_operation,
            )
            .await
            .expect_err("a second facade must fail before opening local state");
        assert_eq!(busy.operation_id(), busy_id);
        assert_eq!(busy.kind(), SyncErrorKind::Local);
        assert_eq!(busy.stage(), SyncStage::ResolveTarget);
        assert_eq!(first_factory.calls.load(Ordering::Acquire), 0);
        assert_eq!(second_factory.calls.load(Ordering::Acquire), 0);
        drop(first);

        let (factory_operation, _) = operation_after(Duration::from_secs(30));
        let factory_id = factory_operation.operation_id();
        let factory_error = second_client
            .sync(
                target(),
                SecretKey::from_bytes([7_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                factory_operation,
            )
            .await
            .expect_err("factory failure must remain local and operation-scoped");
        assert_eq!(factory_error.operation_id(), factory_id);
        assert_eq!(factory_error.kind(), SyncErrorKind::Local);
        assert_eq!(factory_error.stage(), SyncStage::ResolveTarget);
        assert_eq!(second_factory.calls.load(Ordering::Acquire), 1);

        let (expired_operation, _) = SessionOperation::new(Instant::now());
        let expired_id = expired_operation.operation_id();
        let expired = second_client
            .sync(
                target(),
                SecretKey::from_bytes([7_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                expired_operation,
            )
            .await
            .expect_err("expired operation must not call the factory");
        assert_eq!(expired.operation_id(), expired_id);
        assert_eq!(expired.kind(), SyncErrorKind::DeadlineExceeded);
        assert_eq!(second_factory.calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn cancellation_drops_factory_open_and_releases_process_admission() {
        let _test_lock = APP_TEST_LOCK.lock().await;
        let pending_factory = Arc::new(PendingFactory {
            calls: AtomicUsize::new(0),
            started: Notify::new(),
            dropped: Arc::new(AtomicBool::new(false)),
        });
        let app = client("pending", pending_factory.clone());
        let (operation, cancellation) = operation_after(Duration::from_secs(30));
        let operation_id = operation.operation_id();
        let task = tokio::spawn(app.sync(
            target(),
            SecretKey::from_bytes([8_u8; 32]),
            AccountKeyOrigin::AccountPassword,
            operation,
        ));
        tokio::time::timeout(Duration::from_secs(2), pending_factory.started.notified())
            .await
            .expect("factory open must begin");
        cancellation.cancel();
        let error = task
            .await
            .expect("facade task must not panic")
            .expect_err("cancellation must stop the read-only factory open");
        assert_eq!(error.operation_id(), operation_id);
        assert_eq!(error.kind(), SyncErrorKind::Cancelled);
        assert_eq!(error.stage(), SyncStage::ResolveTarget);
        assert!(pending_factory.dropped.load(Ordering::Acquire));

        let recovery_factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let recovery = client("recovery", recovery_factory.clone());
        let (recovery_operation, _) = operation_after(Duration::from_secs(30));
        recovery
            .sync(
                target(),
                SecretKey::from_bytes([9_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                recovery_operation,
            )
            .await
            .expect_err("released admission reaches the scripted factory error");
        assert_eq!(recovery_factory.calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn detached_catalog_and_pull_keep_facade_admission_until_terminal_completion() {
        let _test_lock = APP_TEST_LOCK.lock().await;

        let catalog_inner = Arc::new(TerminalStore::new());
        let catalog_store = Arc::new(AppOperationStore {
            inner: catalog_inner.clone(),
            _permit: Arc::new(AppSyncPermit::try_acquire().expect("acquire catalog operation")),
        });
        let catalog_task = tokio::spawn(catalog_store.clone().reconcile_catalog(
            resolved_target(),
            Arc::new(CatalogSnapshot::validated(Vec::new())),
        ));
        drop(catalog_store);
        tokio::time::timeout(
            Duration::from_secs(2),
            catalog_inner.catalog_started.notified(),
        )
        .await
        .expect("catalog terminal mutation must start");

        let catalog_contender_factory =
            Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let catalog_contender = client("catalog-contender", catalog_contender_factory.clone());
        let (catalog_contender_operation, _) = operation_after(Duration::from_secs(30));
        catalog_contender
            .sync(
                target(),
                SecretKey::from_bytes([10_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                catalog_contender_operation,
            )
            .await
            .expect_err("catalog terminal mutation must retain facade admission");
        assert_eq!(catalog_contender_factory.calls.load(Ordering::Acquire), 0);
        catalog_inner.catalog_release.notify_one();
        catalog_task
            .await
            .expect("catalog terminal task must not panic")
            .expect_err("scripted catalog terminal result");

        let pull_inner = Arc::new(TerminalStore::new());
        let pull_store = Arc::new(AppOperationStore {
            inner: pull_inner.clone(),
            _permit: Arc::new(
                AppSyncPermit::try_acquire().expect("catalog completion releases admission"),
            ),
        });
        let pull_task = tokio::spawn(pull_store.clone().commit_pull_page(empty_pull_commit()));
        drop(pull_store);
        tokio::time::timeout(Duration::from_secs(2), pull_inner.pull_started.notified())
            .await
            .expect("pull terminal mutation must start");

        let pull_contender_factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let pull_contender = client("pull-contender", pull_contender_factory.clone());
        let (pull_contender_operation, _) = operation_after(Duration::from_secs(30));
        pull_contender
            .sync(
                target(),
                SecretKey::from_bytes([11_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                pull_contender_operation,
            )
            .await
            .expect_err("pull terminal mutation must retain facade admission");
        assert_eq!(pull_contender_factory.calls.load(Ordering::Acquire), 0);
        pull_inner.pull_release.notify_one();
        pull_task
            .await
            .expect("pull terminal task must not panic")
            .expect_err("scripted pull terminal result");

        let released = AppSyncPermit::try_acquire().expect("pull completion releases admission");
        drop(released);
    }

    #[test]
    fn only_another_bound_key_fails_a_proven_bind_as_crypto() {
        let connection_id = target().connection_id().clone();
        assert_eq!(
            map_bind_error(&ConfigError::MasterKeyFingerprintRebindRequired {
                connection_id: connection_id.clone(),
            }),
            SyncErrorKind::Crypto
        );
        assert_eq!(
            map_bind_error(&ConfigError::CredentialProfileAnchorConflict {
                connection_id,
                profile_name: "profile".to_string(),
                field: "credentials",
            }),
            SyncErrorKind::ConcurrentLocalChange
        );
        assert_eq!(
            map_bind_error(&ConfigError::RevisionOverflow),
            SyncErrorKind::Local
        );
    }

    #[tokio::test]
    async fn reset_sync_maps_unconfirmed_local_state_to_a_local_conflict() {
        let _test_lock = APP_TEST_LOCK.lock().await;
        let factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::PendingPresent));
        let client = client("reset-pending", factory.clone());

        let error = client
            .reset_sync(target(), SecretKey::from_bytes([12_u8; 32]))
            .await
            .expect_err("scripted pending-present reset failure");
        assert_eq!(error.kind(), SyncErrorKind::ConcurrentLocalChange);
        assert_eq!(error.stage(), SyncStage::ResolveTarget);
        assert_eq!(factory.calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn reset_sync_maps_other_store_failures_to_local() {
        let _test_lock = APP_TEST_LOCK.lock().await;
        let factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::InvalidData));
        let client = client("reset-invalid", factory.clone());

        let error = client
            .reset_sync(target(), SecretKey::from_bytes([13_u8; 32]))
            .await
            .expect_err("scripted invalid-data reset failure");
        assert_eq!(error.kind(), SyncErrorKind::Local);
        assert_eq!(error.stage(), SyncStage::ResolveTarget);
        assert_eq!(factory.calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn reset_sync_is_bounded_by_the_facade_single_flight() {
        let _test_lock = APP_TEST_LOCK.lock().await;
        let pending_factory = Arc::new(PendingFactory {
            calls: AtomicUsize::new(0),
            started: Notify::new(),
            dropped: Arc::new(AtomicBool::new(false)),
        });
        let pending_client = client("reset-in-flight", pending_factory.clone());
        let first =
            tokio::spawn(pending_client.reset_sync(target(), SecretKey::from_bytes([14_u8; 32])));
        tokio::time::timeout(Duration::from_secs(2), pending_factory.started.notified())
            .await
            .expect("scripted reset must start");

        let contender_factory = Arc::new(ErrorFactory::new(SyncStoreErrorKind::Unavailable));
        let contender = client("reset-contender", contender_factory.clone());
        let (contender_operation, _) = operation_after(Duration::from_secs(30));
        let sync_error = contender
            .sync(
                target(),
                SecretKey::from_bytes([14_u8; 32]),
                AccountKeyOrigin::AccountPassword,
                contender_operation,
            )
            .await
            .expect_err("a concurrent sync must fail before opening local state");
        assert_eq!(sync_error.kind(), SyncErrorKind::Local);
        let reset_error = contender
            .reset_sync(target(), SecretKey::from_bytes([14_u8; 32]))
            .await
            .expect_err("a concurrent reset must fail before opening local state");
        assert_eq!(reset_error.kind(), SyncErrorKind::Local);
        assert_eq!(contender_factory.calls.load(Ordering::Acquire), 0);
        assert_eq!(pending_factory.calls.load(Ordering::Acquire), 1);
        first.abort();
        first.await.expect_err("aborted reset task");
        assert!(pending_factory.dropped.load(Ordering::Acquire));
    }

    struct NoLegacyCredentials;

    impl LegacyCredentialSource for NoLegacyCredentials {
        fn get(
            &self,
            _locator: &crate::config::LegacyCredentialLocator,
        ) -> Result<Option<CredentialSecret>, CredentialPortError> {
            Ok(None)
        }
    }

    const CONNECTION_NAME: &str = "Remote";

    fn trusting_client(dir: &tempfile::TempDir) -> AppClient {
        trusting_client_over(dir, Arc::new(StorageDatabase::default()))
    }

    fn trusting_client_over(dir: &tempfile::TempDir, database: Arc<StorageDatabase>) -> AppClient {
        let app = AppClient::new(
            ClientPaths::new(dir.path()),
            Arc::new(EmptyCredentials),
            SessionClient::new(ClientId::new("app-client-test").expect("valid client id")),
            database,
        );
        app.initialize(&NoLegacyCredentials)
            .expect("initialize config");
        app
    }

    async fn serve_identity(
        server: &mut mockito::ServerGuard,
        identity_key: &ed25519_dalek::SigningKey,
        fingerprint: &str,
    ) -> mockito::Mock {
        let info = crate::remote::trust::signed_system_info_for_test(identity_key, fingerprint);
        server
            .mock("GET", "/v1/system/info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_string(&info).expect("system info json"))
            .create_async()
            .await
    }

    fn pinned_identity(app: &AppClient, endpoint: &str) -> (Option<String>, Option<String>) {
        let snapshot = app.repository.snapshot().expect("config snapshot");
        let metadata = snapshot
            .config()
            .connections
            .get(&ConnectionId::deterministic(CONNECTION_NAME, endpoint))
            .expect("pinned connection")
            .metadata()
            .clone();
        (metadata.server_id, metadata.server_fingerprint)
    }

    async fn first_connect(app: &AppClient, server: &mut mockito::ServerGuard) -> String {
        let endpoint = server.url();
        let mock = serve_identity(
            server,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            "fingerprint-1",
        )
        .await;
        let outcome = app
            .prepare_connection(&endpoint, CONNECTION_NAME, "default")
            .await
            .expect("first connect");
        assert!(matches!(outcome, PrepareConnectionOutcome::Ready(_)));
        mock.remove_async().await;
        endpoint
    }

    #[tokio::test]
    async fn an_explicit_reconnect_reserves_its_subject_without_releasing_before_authentication() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut server = mockito::Server::new_async().await;
        let kept = Uuid::now_v7();
        let subject = Uuid::now_v7().to_string();
        let database = Arc::new(StorageDatabase {
            kept: Some(ReplicaAccount {
                storage_id: kept,
                address: server.url(),
                account_subject: subject.clone(),
                server_fingerprint: "fingerprint-1".into(),
            }),
            ..StorageDatabase::default()
        });
        let app = trusting_client_over(&dir, database.clone());
        let _identity = serve_identity(
            &mut server,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            "fingerprint-1",
        )
        .await;
        let prepared = app
            .prepare_account_connection(&server.url(), CONNECTION_NAME, Some(&kept.to_string()))
            .await
            .expect("reconnect");
        let PrepareConnectionOutcome::Ready(prepared) = prepared else {
            panic!("ready")
        };
        assert_eq!(prepared.storage_id(), kept.to_string());
        assert!(
            database.released.lock().expect("released").is_empty(),
            "no release before authenticated account proof"
        );
        let config = app.repository.snapshot().expect("snapshot");
        let profile = &config.config().connections[prepared.target().connection_id()]
            .credential_profiles()[prepared.target().profile_name()];
        assert!(profile.account_subject().is_none());
        assert_eq!(
            serde_json::to_value(profile).expect("profile JSON")["expected_account_subject"],
            subject
        );
        assert_eq!(profile.storage_id(), Some(kept.to_string().as_str()));
    }

    #[tokio::test]
    async fn changed_server_id_is_refused_and_keeps_the_pin() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = trusting_client(&dir);
        let mut server = mockito::Server::new_async().await;
        let endpoint = first_connect(&app, &mut server).await;
        let pinned = pinned_identity(&app, &endpoint);
        assert!(pinned.0.is_some(), "first connect pins server_id");

        // A lost identity key and an impostor holding its own key look the same.
        let _replaced = serve_identity(
            &mut server,
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
            "fingerprint-1",
        )
        .await;
        let error = app
            .prepare_connection(&endpoint, CONNECTION_NAME, "default")
            .await
            .expect_err("a different server_id must be refused");

        assert_eq!(error.kind(), SessionErrorKind::ServerIdentityChanged);
        assert_eq!(pinned_identity(&app, &endpoint), pinned);
    }

    #[tokio::test]
    async fn changed_fingerprint_under_the_pinned_server_id_asks_for_trust() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = trusting_client(&dir);
        let mut server = mockito::Server::new_async().await;
        let endpoint = first_connect(&app, &mut server).await;
        let (server_id, _) = pinned_identity(&app, &endpoint);

        let _rotated = serve_identity(
            &mut server,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            "fingerprint-2",
        )
        .await;
        let outcome = app
            .prepare_connection(&endpoint, CONNECTION_NAME, "default")
            .await
            .expect("same identity proves itself");
        let PrepareConnectionOutcome::FingerprintChanged(challenge) = outcome else {
            panic!("a fingerprint change under the same server_id needs a trust decision");
        };
        assert_eq!(challenge.old_fingerprint(), "fingerprint-1");
        assert_eq!(challenge.new_fingerprint(), "fingerprint-2");
        assert_eq!(
            pinned_identity(&app, &endpoint),
            (server_id.clone(), Some("fingerprint-1".to_string())),
            "nothing is re-pinned before the user decides"
        );

        app.trust_connection(*challenge)
            .expect("explicit trust replaces the fingerprint");
        assert_eq!(
            pinned_identity(&app, &endpoint),
            (server_id, Some("fingerprint-2".to_string()))
        );
    }

    #[tokio::test]
    async fn forgetting_the_server_of_a_storage_returns_its_address_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = trusting_client(&dir);
        let mut server = mockito::Server::new_async().await;
        let endpoint = first_connect(&app, &mut server).await;
        let storage_id = app
            .repository
            .snapshot()
            .expect("config snapshot")
            .config()
            .connections
            .get(&ConnectionId::deterministic(CONNECTION_NAME, &endpoint))
            .expect("pinned connection")
            .profile_storage_id("default")
            .map(str::to_owned)
            .expect("first connect pins the storage");

        assert!(app.syncs_storage(&storage_id).expect("synced storage"));
        assert!(!app
            .syncs_storage("another-storage")
            .expect("unsynced storage"));
        assert_eq!(
            app.remove_storage_connection("another-storage")
                .expect("no connection syncs another storage"),
            None
        );
        assert_eq!(
            app.remove_storage_connection(&storage_id)
                .expect("forget the storage's server"),
            Some(endpoint.clone())
        );
        assert!(
            app.repository
                .snapshot()
                .expect("config snapshot")
                .config()
                .connections
                .is_empty(),
            "explicit whole-server recovery clears trust"
        );
        assert!(!app.syncs_storage(&storage_id).expect("forgotten storage"));
        assert_eq!(
            app.remove_storage_connection(&storage_id)
                .expect("forgetting twice is a no-op"),
            None
        );
    }

    #[tokio::test]
    async fn forgetting_a_changed_server_lets_it_be_pinned_again() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = trusting_client(&dir);
        let mut server = mockito::Server::new_async().await;
        let endpoint = first_connect(&app, &mut server).await;
        let (old_server_id, _) = pinned_identity(&app, &endpoint);
        let _replaced = serve_identity(
            &mut server,
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
            "fingerprint-1",
        )
        .await;
        let refused = app
            .prepare_connection(&endpoint, CONNECTION_NAME, "default")
            .await
            .expect_err("a different server_id must be refused");
        assert_eq!(refused.kind(), SessionErrorKind::ServerIdentityChanged);

        assert_eq!(
            app.remove_connection(&endpoint).expect("forget the server"),
            ConnectionRemoval::Removed {
                cleanup_deferred: false
            }
        );
        assert!(app
            .repository
            .snapshot()
            .expect("config snapshot")
            .config()
            .connections
            .is_empty());
        assert_eq!(
            app.remove_connection(&endpoint)
                .expect("forgetting twice is a no-op"),
            ConnectionRemoval::AlreadyAbsent
        );

        let outcome = app
            .prepare_connection(&endpoint, CONNECTION_NAME, "default")
            .await
            .expect("a forgotten server is pinned as on first use");
        assert!(matches!(outcome, PrepareConnectionOutcome::Ready(_)));
        let (new_server_id, _) = pinned_identity(&app, &endpoint);
        assert!(new_server_id.is_some());
        assert_ne!(new_server_id, old_server_id);
    }
}

mod connection_removal;
pub use connection_removal::{AccountRemovalPlan, ConnectionRemoval};
mod account_keys;
/// Local vault services, independent of SQLite and native adapters.
mod kdf_identity;
pub use account_keys::AccountKeyEnrollment;
pub mod local;
pub mod unlock;
#[cfg(feature = "website-icons")]
pub mod website_icons;

mod backup;
pub use backup::{BackupImportSession, BackupVaultSpec, BACKUP_MAX_VAULTS};

mod account_access;
pub use account_access::{
    AccountRecoveryCode, AccountRecoveryHandle, AccountRecoveryPreparation,
    PasskeyAccountEnrollment, PasskeyEnrollmentAuthorization,
};
