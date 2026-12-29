use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncStage {
    Authorization,
    ResolveTarget,
    Catalog,
    ReconcileCatalog,
    LoadCheckpoint,
    Pull,
    LoadItemStates,
    CommitPullPage,
    Push,
    SiteIcons,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SyncErrorKind {
    Cancelled,
    DeadlineExceeded,
    Session,
    /// The server at the pinned address proves a different `server_id`.
    /// Retrying cannot help; the recovery is forgetting the server.
    ServerIdentityChanged,
    NoLocalTarget,
    AccountBindingRequired,
    AccountBindingMismatch,
    ServerCapabilityMismatch,
    AccountKeyEnrollmentRequired,
    AuthenticationBindingRequired,
    AuthenticationBindingMismatch,
    Timeout,
    TransportUnavailable,
    TransportRejected,
    SessionExpired,
    Protocol,
    BodyTooLarge,
    Crypto,
    MetadataRefreshRequired,
    Local,
    ConcurrentLocalChange,
    ConcurrentRemoteChange,
    CommitOutcomeUnknown,
    PushUnavailable,
    InitialSharedSnapshotUnavailable,
    LimitExceeded,
    Internal,
}

pub struct SyncError {
    pub(super) operation_id: SessionOperationId,
    pub(super) kind: SyncErrorKind,
    pub(super) stage: SyncStage,
    pub(super) status: Option<u16>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl SyncError {
    pub(crate) const fn new(
        operation_id: SessionOperationId,
        kind: SyncErrorKind,
        stage: SyncStage,
    ) -> Self {
        Self {
            operation_id,
            kind,
            stage,
            status: None,
            source: None,
        }
    }

    pub(crate) const fn with_status(mut self, status: Option<u16>) -> Self {
        self.status = status;
        self
    }

    pub(crate) fn with_source(
        mut self,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    #[must_use]
    pub fn operation_id(&self) -> SessionOperationId {
        self.operation_id
    }

    #[must_use]
    pub fn kind(&self) -> SyncErrorKind {
        self.kind
    }

    #[must_use]
    pub fn stage(&self) -> SyncStage {
        self.stage
    }

    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.status
    }
}

impl fmt::Debug for SyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SyncError")
            .field("operation_id", &self.operation_id)
            .field("kind", &self.kind)
            .field("stage", &self.stage)
            .field("status", &self.status)
            .finish()
    }
}

impl fmt::Display for SyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "sync:{}:{:?}:{:?}",
            self.operation_id, self.stage, self.kind
        )
    }
}

impl std::error::Error for SyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncOutcomeStatus {
    Complete,
    CancelledPartial,
    DeadlinePartial,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncOutcome {
    pub(super) operation_id: SessionOperationId,
    pub(super) status: SyncOutcomeStatus,
    pub(super) completion: OperationCompletion,
    pub(super) vaults_reconciled: usize,
    pub(super) pages_committed: usize,
    pub(super) changes_committed: usize,
}

impl SyncOutcome {
    pub(crate) fn new(
        operation_id: SessionOperationId,
        status: SyncOutcomeStatus,
        completion: OperationCompletion,
        vaults_reconciled: usize,
        pages_committed: usize,
        changes_committed: usize,
    ) -> Self {
        Self {
            operation_id,
            status,
            completion,
            vaults_reconciled,
            pages_committed,
            changes_committed,
        }
    }

    #[must_use]
    pub fn operation_id(&self) -> SessionOperationId {
        self.operation_id
    }

    #[must_use]
    pub fn status(&self) -> SyncOutcomeStatus {
        self.status
    }

    #[must_use]
    pub fn completion(&self) -> OperationCompletion {
        self.completion
    }

    #[must_use]
    pub fn vaults_reconciled(&self) -> usize {
        self.vaults_reconciled
    }

    #[must_use]
    pub fn pages_committed(&self) -> usize {
        self.pages_committed
    }

    #[must_use]
    pub fn changes_committed(&self) -> usize {
        self.changes_committed
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncProgressPhase {
    Authorizing,
    Catalog,
    /// Catalog reconciliation has durably completed and been validated.
    CatalogCommitted,
    Pushing,
    Pulling,
    Committing,
    /// A pull page and its checkpoint have durably completed and been validated.
    PageCommitted,
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncProgress {
    pub(super) operation_id: SessionOperationId,
    pub(super) phase: SyncProgressPhase,
    pub(super) vault_index: usize,
    pub(super) vault_count: usize,
    pub(super) pages_committed: usize,
    pub(super) changes_committed: usize,
    storage_id: Option<Uuid>,
}

impl SyncProgress {
    pub(crate) fn new(
        operation_id: SessionOperationId,
        phase: SyncProgressPhase,
        vault_index: usize,
        vault_count: usize,
        pages_committed: usize,
        changes_committed: usize,
    ) -> Self {
        Self {
            operation_id,
            phase,
            vault_index,
            vault_count,
            pages_committed,
            changes_committed,
            storage_id: None,
        }
    }

    pub(crate) fn with_storage(mut self, storage_id: Uuid) -> Self {
        self.storage_id = Some(storage_id);
        self
    }

    /// Local replica identity; present on durable catalog/page notifications.
    #[must_use]
    pub fn storage_id(&self) -> Option<Uuid> {
        self.storage_id
    }

    #[must_use]
    pub fn operation_id(&self) -> SessionOperationId {
        self.operation_id
    }

    #[must_use]
    pub fn phase(&self) -> SyncProgressPhase {
        self.phase
    }

    #[must_use]
    pub fn vault_index(&self) -> usize {
        self.vault_index
    }

    #[must_use]
    pub fn vault_count(&self) -> usize {
        self.vault_count
    }

    #[must_use]
    pub fn pages_committed(&self) -> usize {
        self.pages_committed
    }

    #[must_use]
    pub fn changes_committed(&self) -> usize {
        self.changes_committed
    }
}

pub trait SyncProgressSink: Send + Sync {
    fn report(&self, progress: SyncProgress);
}
